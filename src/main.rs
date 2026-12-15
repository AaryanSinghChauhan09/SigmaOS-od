//! od — write an unambiguous representation of files.
//! CLI faithful to coreutils `od`: getopt_long emulation, modern vs
//! traditional operand-offset forms, pseudo-start labels, size strings.
#![forbid(unsafe_code)]

use sigmaos_od::{compute_block, decode_format_string, dump, dump_strings, quotef, Addr};
use std::env;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::process;

const VERSION: &str = "od (SigmaOS) 9.4\n\
Copyright (C) 2025 SigmaOS contributors.\n\
License GPLv3+: GNU GPL version 3 or later <https://www.gnu.org/licenses/gpl.html>.\n\
This is free software: you are free to change and redistribute it.\n\
There is NO WARRANTY, to the extent permitted by law.\n\n\
Written by Jim Meyering.\n";

const HELP: &str = "Usage: od [OPTION]... [FILE]...\n  \
  or:  od [-abcdfilosx]... [FILE] [[+]OFFSET[.][b]]\n  \
  or:  od --traditional [OPTION]... [FILE] [[+]OFFSET[.][b] [+][LABEL][.][b]]\n\n\
Write an unambiguous representation, octal bytes by default,\n\
of FILE to standard output.  With more than one FILE argument,\n\
concatenate them in the listed order to form the input.\n\n\
With no FILE, or when FILE is -, read standard input.\n\n\
If first and second call formats both apply, the second format is assumed\n\
if the last operand begins with + or (if there are 2 operands) a digit.\n\
An OFFSET operand means -j OFFSET.  LABEL is the pseudo-address\n\
at first byte printed, incremented when dump is progressing.\n\
For OFFSET and LABEL, a 0x or 0X prefix indicates hexadecimal;\n\
suffixes may be . for octal and b for multiply by 512.\n\n\
Mandatory arguments to long options are mandatory for short options too.\n  \
  -A, --address-radix=RADIX   output format for file offsets; RADIX is one\n                                \
                                of [doxn], for Decimal, Octal, Hex or None\n      \
                                --endian={big|little}   swap input bytes according the specified order\n  \
  -j, --skip-bytes=BYTES      skip BYTES input bytes first\n  \
  -N, --read-bytes=BYTES      limit dump to BYTES input bytes\n  \
  -S BYTES, --strings[=BYTES]  show only NUL terminated strings\n                                \
                                of at least BYTES (3) printable characters\n  \
  -t, --format=TYPE           select output format or formats\n  \
  -v, --output-duplicates     do not use * to mark line suppression\n  \
  -w[BYTES], --width[=BYTES]  output BYTES bytes per output line;\n                                \
                                32 is implied when BYTES is not specified\n      \
                                --traditional           accept arguments in third form above\n      \
                                --help        display this help and exit\n      \
                                --version     output version information and exit\n\n\n\
Traditional format specifications may be intermixed; they accumulate:\n  \
  -a   same as -t a,  select named characters, ignoring high-order bit\n  \
  -b   same as -t o1, select octal bytes\n  \
  -c   same as -t c,  select printable characters or backslash escapes\n  \
  -d   same as -t u2, select unsigned decimal 2-byte units\n  \
  -f   same as -t fF, select floats\n  \
  -i   same as -t dI, select decimal ints\n  \
  -l   same as -t dL, select decimal longs\n  \
  -o   same as -t o2, select octal 2-byte units\n  \
  -s   same as -t d2, select decimal 2-byte units\n  \
  -x   same as -t x2, select hexadecimal 2-byte units\n\n\n\
TYPE is made up of one or more of these specifications:\n  \
  a          named character, ignoring high-order bit\n  \
  c          printable character or backslash escape\n  \
  d[SIZE]    signed decimal, SIZE bytes per integer\n  \
  f[SIZE]    floating point, SIZE bytes per float\n  \
  o[SIZE]    octal, SIZE bytes per integer\n  \
  u[SIZE]    unsigned decimal, SIZE bytes per integer\n  \
  x[SIZE]    hexadecimal, SIZE bytes per integer\n\n\
SIZE is a number.  For TYPE in [doux], SIZE may also be C for\n\
sizeof(char), S for sizeof(short), I for sizeof(int) or L for\n\
sizeof(long).  If TYPE is f, SIZE may also be F for sizeof(float), D\n\
for sizeof(double) or L for sizeof(long double).\n\n\
Adding a z suffix to any type displays printable characters at the end of\n\
each output line.\n\n\n\
BYTES is hex with 0x or 0X prefix, and may have a multiplier suffix:\n  \
  b    512\n  \
  KB   1000\n  \
  K    1024\n  \
  MB   1000*1000\n  \
  M    1024*1024\n\
and so on for G, T, P, E, Z, Y, R, Q.\n\
Binary prefixes can be used, too: KiB=K, MiB=M, and so on.\n\n\
GNU coreutils online help: <https://www.gnu.org/software/coreutils/>\n\
Full documentation <https://www.gnu.org/software/coreutils/od>\n\
or available locally via: info '(coreutils) od invocation'\n";

fn prog() -> String {
    env::args().next().unwrap_or_else(|| "od".to_string())
}

fn try_help() -> ! {
    eprintln!("Try '{} --help' for more information.", prog());
    process::exit(1);
}

fn die(msg: &str) -> ! {
    eprintln!("{}: {}", prog(), msg);
    process::exit(1);
}

fn die_try(msg: &str) -> ! {
    eprintln!("{}: {}", prog(), msg);
    try_help();
}

fn lquote(s: &str) -> String {
    // gnulib quote(): ‘’ under a UTF-8 locale charset, 'x' otherwise.
    static UTF8: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let utf8 = *UTF8.get_or_init(|| {
        std::process::Command::new("locale")
            .arg("charmap")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "UTF-8")
            .unwrap_or(false)
    });
    if utf8 {
        format!("‘{}’", s)
    } else {
        format!("'{}'", s)
    }
}

// ------------------------------------------------------------------
// size strings: xstrtoumax base-0 with multipliers "bEGKkMmPQRTYZ0"
// ------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SzErr {
    Invalid,
    InvalidSuffix,
    Overflow,
}

fn is_space_b(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r')
}

/// Parse [ws][+|-]digits[.digits][suffix] per strtoumax base-0 then
/// gnulib suffix rules. Returns (value, bytes_consumed).
fn parse_size_full(s: &str) -> Result<u64, SzErr> {
    let b = s.as_bytes();
    let mut i = 0usize;
    while i < b.len() && is_space_b(b[i]) {
        i += 1;
    }
    let mut neg = false;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        neg = b[i] == b'-';
        i += 1;
    }
    if neg {
        return Err(SzErr::Invalid); // xstrtol rejects '-' for unsigned
    }
    // base detection (strtoumax base 0, glibc: 0x hex, 0b binary, 0 octal)
    let mut val: u128 = 0;
    let mut any_digits = false;
    let mut overflow = false;
    let mut idx = i;
    if b.len() >= idx + 2 && b[idx] == b'0' && (b[idx + 1] == b'x' || b[idx + 1] == b'X') {
        // 0x: hex if at least one hex digit follows, else fall back to '0'
        let mut j = idx + 2;
        let mut any = false;
        while j < b.len() && b[j].is_ascii_hexdigit() {
            any = true;
            val = val * 16 + (b[j] as char).to_digit(16).unwrap() as u128;
            if val > u64::MAX as u128 {
                overflow = true;
            }
            j += 1;
        }
        if any {
            idx = j;
            any_digits = true;
        } else {
            // "0" parsed, 'x' becomes suffix-start
            val = 0;
            idx += 1; // consume '0'
            any_digits = true;
        }
    } else if b.len() >= idx + 2 && b[idx] == b'0' && (b[idx + 1] == b'b' || b[idx + 1] == b'B') {
        let mut j = idx + 2;
        let mut any = false;
        while j < b.len() && (b[j] == b'0' || b[j] == b'1') {
            any = true;
            val = val * 2 + (b[j] - b'0') as u128;
            if val > u64::MAX as u128 {
                overflow = true;
            }
            j += 1;
        }
        if any {
            idx = j;
            any_digits = true;
        } else {
            val = 0;
            idx += 1;
            any_digits = true;
        }
    } else if idx < b.len() && b[idx] == b'0' {
        // octal: leading 0 counts as a digit
        idx += 1;
        any_digits = true;
        while idx < b.len() && (b'0'..=b'7').contains(&b[idx]) {
            val = val * 8 + (b[idx] - b'0') as u128;
            if val > u64::MAX as u128 {
                overflow = true;
            }
            idx += 1;
        }
    } else {
        while idx < b.len() && b[idx].is_ascii_digit() {
            val = val * 10 + (b[idx] - b'0') as u128;
            if val > u64::MAX as u128 {
                overflow = true;
            }
            any_digits = true;
            idx += 1;
        }
    }
    if !any_digits {
        return Err(SzErr::Invalid);
    }
    // suffix parsing: one char from "bEGKkMmPQRTYZ" then optional
    // "iB" (1024^n) or "B"/"D" (1000^n). 'b' has no exponent form.
    if idx >= b.len() {
        if overflow {
            return Err(SzErr::Overflow);
        }
        return Ok(val as u64);
    }
    let c0 = b[idx] as char;
    let (power, is_b512): (i32, bool) = match c0 {
        'b' => (0, true),
        'E' => (6, false),
        'G' => (3, false),
        'K' | 'k' => (1, false),
        'M' | 'm' => (2, false),
        'P' => (5, false),
        'Q' => (10, false),
        'R' => (9, false),
        'T' => (4, false),
        'Y' => (8, false),
        'Z' => (7, false),
        _ => return Err(SzErr::InvalidSuffix),
    };
    idx += 1;
    let mut mult: u128 = if is_b512 { 512 } else { 1u128 << (10 * power) };
    // optional second part
    if idx + 1 < b.len() && b[idx] == b'i' && b[idx + 1] == b'B' && !is_b512 {
        idx += 2; // KiB == 1024^n, already applied
    } else if idx < b.len() && (b[idx] == b'B' || b[idx] == b'D') && !is_b512 {
        idx += 1;
        // rescale 1024^power → 1000^power: val * 1024^p * 1000^p / 1024^p
        // gnulib applies 1000^p INSTEAD — but 'b' can't reach here.
        mult = 1000u128.pow(power as u32);
    }
    if idx != b.len() {
        return Err(SzErr::InvalidSuffix);
    }
    let v = val.saturating_mul(mult);
    if overflow || v > u64::MAX as u128 {
        return Err(SzErr::Overflow);
    }
    Ok(v as u64)
}

/// -w parse: xstrtoimax base 10, NO suffixes allowed.
fn parse_width(s: &str) -> Result<i64, SzErr> {
    let b = s.as_bytes();
    let mut i = 0usize;
    while i < b.len() && is_space_b(b[i]) {
        i += 1;
    }
    let mut neg = false;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        neg = b[i] == b'-';
        i += 1;
    }
    let mut val: i128 = 0;
    let mut any = false;
    while i < b.len() && b[i].is_ascii_digit() {
        val = val * 10 + (b[i] - b'0') as i128;
        any = true;
        i += 1;
    }
    if !any {
        return Err(SzErr::Invalid);
    }
    if neg {
        val = -val;
    }
    if i != b.len() {
        return Err(SzErr::InvalidSuffix);
    }
    if val > i64::MAX as i128 || val < i64::MIN as i128 {
        return Err(SzErr::Overflow);
    }
    Ok(val as i64)
}

/// xstrtol_fatal message for -j/-N/-S style opts.
/// `disp` is the option display ("-j" or "--skip-bytes").
fn size_arg_error(disp: &str, arg: &str, err: SzErr) -> String {
    match err {
        SzErr::Invalid => format!("invalid {} argument '{}'", disp, arg),
        SzErr::InvalidSuffix => format!("invalid suffix in {} argument '{}'", disp, arg),
        SzErr::Overflow => format!("{} argument '{}' too large", disp, arg),
    }
}

// ------------------------------------------------------------------
// parse_old_offset: ['][+]digits with radix by '.', 0x, else octal;
// suffixes "Bb" → 'b'×512, 'B'×1024 (gnulib multipliers "Bb").
// ------------------------------------------------------------------

fn parse_old_offset(s: &str) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let t = s.strip_prefix('+').unwrap_or(s);
    if t.is_empty() || t.starts_with('-') {
        return None;
    }
    let has_dot = t.contains('.');
    let (radix, digits_start) = if has_dot {
        (10u32, 0usize)
    } else if t.len() > 2 && t.starts_with("0x") || t.len() > 2 && t.starts_with("0X") {
        // require a hex digit after 0x for radix 16? C: s[0]=='0'&&s[1]x → 16
        // then strtoumax base16 on "0x10" → parses 0 then 'x' junk → invalid
        // UNLESS strtoumax skips the 0x itself (base16 does NOT skip 0x!)
        // base-16 strtoumax("0x10") parses "0" stops at 'x' → invalid suffix!
        // So 0x only works because... wait C radix=16 for "0x10":
        // strtoumax("0x10",16) → '0' parsed, 'x' invalid → endptr at 'x'
        // → suffix 'x' not in "Bb" → INVALID?! But empirically +0x10 worked!
        // gnulib xstrtoumax must strip the 0x prefix itself. Handle:
        // strip "0x"/"0X" and parse rest as hex.
        (16u32, 2usize)
    } else {
        (8u32, 0usize)
    };
    let _ = digits_start;
    // For 0x: digits start after prefix; strtoumax base16 semantics —
    // gnulib xstrtol calls strtoumax which for base16 does NOT consume 0x;
    // but observed +0x10 → 16 worked, so gnulib must handle prefix.
    // We'll strip prefix manually.
    let digit_str: &str = if radix == 16 { &t[2..] } else { t };
    let db = digit_str.as_bytes();
    let mut val: u128 = 0;
    let mut any = false;
    let mut idx = 0usize;
    while idx < db.len() {
        match (db[idx] as char).to_digit(radix) {
            Some(d) => {
                val = val * radix as u128 + d as u128;
                any = true;
                idx += 1;
            }
            None => break,
        }
    }
    if !any {
        return None;
    }
    // suffix: 'b' → ×512, 'B' → ×1024; exactly one allowed
    if idx < db.len() {
        let mult = match db[idx] {
            b'b' => 512u128,
            b'B' => 1024u128,
            _ => return None,
        };
        idx += 1;
        val = val.saturating_mul(mult);
    }
    if idx != db.len() || val > u64::MAX as u128 {
        return None;
    }
    Some(val as u64)
}

// ------------------------------------------------------------------
// getopt_long emulation
// ------------------------------------------------------------------

#[derive(Default)]
struct Opts {
    traditional: bool,
    modern: bool,
    radix: Option<u8>, // b'd' | b'o' | b'x' | b'n'
    skip: u64,
    limit: Option<u64>,
    strings_min: Option<Option<u64>>, // Some(None) = bare -S/--strings → 3
    width_specified: bool,
    width: u64,
    output_dups: bool, // -v
    swap: bool,        // --endian=big on little-endian host
    specs: Vec<sigmaos_od::Spec>,
    operands: Vec<String>,
    ok: bool, // decode_format_string accumulator
}

const LONG_OPTS: &[(&str, u8, char)] = &[
    // (name, has_arg: 0/1/2, short-equiv or 0)
    ("skip-bytes", 1, 'j'),
    ("address-radix", 1, 'A'),
    ("read-bytes", 1, 'N'),
    ("format", 1, 't'),
    ("output-duplicates", 0, 'v'),
    ("strings", 2, 'S'),
    ("traditional", 0, '\0'),
    ("width", 2, 'w'),
    ("endian", 1, '\0'),
    ("help", 0, '\0'),
    ("version", 0, '\0'),
];

fn short_arg_kind(c: char) -> u8 {
    match c {
        'A' | 'j' | 'N' | 'S' | 't' => 1,
        'w' => 2,
        _ => 0,
    }
}

/// Decode a -t/legacy format string eagerly (C does ok &= decode...).
fn add_format(o: &mut Opts, s: &str) {
    match decode_format_string(s) {
        Ok(mut v) => o.specs.append(&mut v),
        Err(e) => {
            eprintln!("{}: {}", prog(), e);
            o.ok = false;
        }
    }
}

fn legacy_format(c: char) -> Option<&'static str> {
    Some(match c {
        'a' => "a",
        'b' => "o1",
        'c' => "c",
        'D' => "u4",
        'd' => "u2",
        'e' | 'F' => "fD",
        'f' => "fF",
        'H' | 'X' => "x4",
        'h' | 'x' => "x2",
        'I' | 'L' | 'l' => "dL",
        'i' => "dI",
        'O' => "o4",
        'B' | 'o' => "o2",
        's' => "d2",
        _ => return None,
    })
}

/// Apply one option. `disp` is the display name for arg errors
/// ("-j" for short, "--skip-bytes" for long).
fn apply(o: &mut Opts, c: char, arg: Option<&str>, disp: &str) -> Result<(), String> {
    match c {
        'A' => {
            o.modern = true;
            let a = arg.unwrap_or("");
            let r = a.as_bytes().first().copied().unwrap_or(0);
            match r {
                b'd' => o.radix = Some(b'd'),
                b'o' => o.radix = Some(b'o'),
                b'x' => o.radix = Some(b'x'),
                b'n' => o.radix = Some(b'n'),
                _ => {
                    let ch = if r == 0 {
                        String::new()
                    } else {
                        (r as char).to_string()
                    };
                    return Err(format!(
                        "invalid output address radix '{}'; it must be one character from [doxn]",
                        ch
                    ));
                }
            }
        }
        'j' => {
            o.modern = true;
            match parse_size_full(arg.unwrap_or("")) {
                Ok(v) => o.skip = v,
                Err(e) => return Err(size_arg_error(disp, arg.unwrap_or(""), e)),
            }
        }
        'N' => {
            o.modern = true;
            o.limit = Some(match parse_size_full(arg.unwrap_or("")) {
                Ok(v) => v,
                Err(e) => return Err(size_arg_error(disp, arg.unwrap_or(""), e)),
            });
        }
        'S' => {
            o.modern = true;
            match arg {
                None => o.strings_min = Some(None),
                Some(a) => match parse_size_full(a) {
                    Ok(v) => o.strings_min = Some(Some(v)),
                    Err(e) => return Err(size_arg_error(disp, a, e)),
                },
            }
        }
        't' => {
            o.modern = true;
            add_format(o, arg.unwrap_or(""));
        }
        'v' => {
            o.modern = true;
            o.output_dups = true;
        }
        'w' => {
            o.modern = true;
            o.width_specified = true;
            match arg {
                None => o.width = 32,
                Some(a) => match parse_width(a) {
                    Ok(v) => {
                        if v <= 0 {
                            // xstrtol_fatal(LONGINT_OK) with w<=0 → abort()
                            process::abort();
                        }
                        o.width = v as u64;
                    }
                    Err(e) => return Err(size_arg_error(disp, a, e)),
                },
            }
        }
        _ => {
            if let Some(f) = legacy_format(c) {
                add_format(o, f);
            } else {
                return Err(format!("invalid option -- '{}'", c));
            }
        }
    }
    Ok(())
}

fn parse_args(args: &[OsString]) -> Opts {
    let mut o = Opts {
        ok: true,
        ..Default::default()
    };
    let mut i = 1usize;
    let mut end_opts = false;
    while i < args.len() {
        let a = args[i].to_string_lossy().into_owned();
        if end_opts || a == "-" || !a.starts_with('-') {
            o.operands.push(a);
            i += 1;
            continue;
        }
        if a == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if let Some(body) = a.strip_prefix("--") {
            // long option
            let (name, attached) = match body.find('=') {
                Some(p) => (&body[..p], Some(body[p + 1..].to_string())),
                None => (body, None),
            };
            let matches: Vec<(&str, u8, char)> = LONG_OPTS
                .iter()
                .copied()
                .filter(|(n, _, _)| n.starts_with(name))
                .collect();
            if matches.is_empty() {
                eprintln!("{}: unrecognized option '--{}'", prog(), body);
                try_help();
            }
            let lo = if matches.len() == 1 {
                matches[0]
            } else if let Some(ex) = matches.iter().find(|(n, _, _)| *n == name) {
                *ex
            } else {
                let poss: Vec<String> = matches
                    .iter()
                    .map(|(n, _, _)| format!("'--{}'", n))
                    .collect();
                eprintln!(
                    "{}: option '--{}' is ambiguous; possibilities: {}",
                    prog(),
                    name,
                    poss.join(" ")
                );
                try_help();
            };
            let (lname, has_arg, equiv) = lo;
            // --endian and --traditional/--help/--version are long-only
            match lname {
                "traditional" => {
                    if attached.is_some() {
                        eprintln!(
                            "{}: option '--traditional' doesn't allow an argument",
                            prog()
                        );
                        try_help();
                    }
                    o.traditional = true;
                }
                "endian" => {
                    let arg = match attached {
                        Some(x) => x,
                        None => {
                            if i + 1 < args.len() {
                                i += 1;
                                args[i].to_string_lossy().into_owned()
                            } else {
                                eprintln!("{}: option '--endian' requires an argument", prog());
                                try_help();
                            }
                        }
                    };
                    // argmatch: unique prefix of little|big
                    let lits = ["little", "big"];
                    let m: Vec<&str> = lits
                        .iter()
                        .copied()
                        .filter(|l| l.starts_with(arg.as_str()))
                        .collect();
                    let val = if m.len() == 1 {
                        Some(m[0])
                    } else if arg == "little" || arg == "big" {
                        Some(arg.as_str())
                    } else {
                        None
                    };
                    match val {
                        Some("little") => o.swap = false,
                        Some("big") => o.swap = true,
                        _ => {
                            eprintln!(
                                "{}: invalid argument {} for {}\nValid arguments are:\n  - {}\n  - {}",
                                prog(),
                                lquote(&arg),
                                lquote("--endian"),
                                lquote("little"),
                                lquote("big")
                            );
                            try_help();
                        }
                    }
                }
                "help" => {
                    if attached.is_some() {
                        eprintln!("{}: option '--help' doesn't allow an argument", prog());
                        try_help();
                    }
                    let p = prog();
                    let h = HELP
                        .replacen("Usage: od", &format!("Usage: {}", p), 1)
                        .replacen("or:  od", &format!("or:  {}", p), 2);
                    print!("{}", with_translation_line(&h));
                    process::exit(0);
                }
                "version" => {
                    if attached.is_some() {
                        eprintln!("{}: option '--version' doesn't allow an argument", prog());
                        try_help();
                    }
                    print!("{}", VERSION);
                    process::exit(0);
                }
                _ => {
                    // regular long opt with short equiv
                    let disp = format!("--{}", lname);
                    match has_arg {
                        0 => {
                            if attached.is_some() {
                                eprintln!(
                                    "{}: option '{}' doesn't allow an argument",
                                    prog(),
                                    disp
                                );
                                try_help();
                            }
                            if let Err(e) = apply(&mut o, equiv, None, &disp) {
                                die_try(&e);
                            }
                        }
                        1 => {
                            let arg = match attached {
                                Some(x) => x,
                                None => {
                                    if i + 1 < args.len() {
                                        i += 1;
                                        args[i].to_string_lossy().into_owned()
                                    } else {
                                        eprintln!(
                                            "{}: option '{}' requires an argument",
                                            prog(),
                                            disp
                                        );
                                        try_help();
                                    }
                                }
                            };
                            if let Err(e) = apply(&mut o, equiv, Some(&arg), &disp) {
                                // xstrtol_fatal / -A errors: no Try line
                                if e.starts_with("invalid option") {
                                    die_try(&e);
                                } else {
                                    die(&e);
                                }
                            }
                        }
                        _ => {
                            // optional arg: only via '='
                            if let Err(e) = apply(&mut o, equiv, attached.as_deref(), &disp) {
                                if e.starts_with("invalid option") {
                                    die_try(&e);
                                } else {
                                    die(&e);
                                }
                            }
                        }
                    }
                }
            }
            i += 1;
            continue;
        }
        // short option cluster
        let chars: Vec<char> = a[1..].chars().collect();
        let mut j = 0usize;
        while j < chars.len() {
            let c = chars[j];
            let kind = short_arg_kind(c);
            if kind == 1 {
                // required arg: rest of cluster or next argv
                let arg: String = if j + 1 < chars.len() {
                    chars[j + 1..].iter().collect()
                } else if i + 1 < args.len() {
                    i += 1;
                    args[i].to_string_lossy().into_owned()
                } else {
                    eprintln!("{}: option requires an argument -- '{}'", prog(), c);
                    try_help();
                };
                let disp = format!("-{}", c);
                if let Err(e) = apply(&mut o, c, Some(&arg), &disp) {
                    if e.starts_with("invalid option") {
                        die_try(&e);
                    } else {
                        die(&e);
                    }
                }
                break;
            } else if kind == 2 {
                // optional arg: rest of cluster only
                let arg = if j + 1 < chars.len() {
                    Some(chars[j + 1..].iter().collect::<String>())
                } else {
                    None
                };
                let disp = "-w".to_string();
                if let Err(e) = apply(&mut o, c, arg.as_deref(), &disp) {
                    if e.starts_with("invalid option") {
                        die_try(&e);
                    } else {
                        die(&e);
                    }
                }
                break;
            } else {
                let disp = format!("-{}", c);
                if let Err(e) = apply(&mut o, c, None, &disp) {
                    if e.starts_with("invalid option") {
                        die_try(&e);
                    } else {
                        die(&e);
                    }
                }
                j += 1;
            }
        }
        i += 1;
    }
    o
}

// ------------------------------------------------------------------
// file reading
// ------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum InKind {
    /// regular file: skip consumes min(skip, size)
    Reg,
    /// seekable non-regular (e.g. /dev/null): fseek absorbs ALL remaining skip
    SeekOther,
    /// non-seekable (pipe/socket): skip consumes min(skip, bytes available)
    NonSeek,
}

fn stdin_kind() -> InKind {
    // /dev/stdin mirrors fd 0; metadata gives the target type.
    let md = std::fs::metadata("/dev/stdin");
    match md {
        Ok(m) if m.is_file() => InKind::Reg,
        Ok(_) => {
            // non-regular: seekable? (char devices like /dev/null are)
            match File::open("/dev/stdin") {
                Ok(mut f) => {
                    use std::io::Seek;
                    if f.stream_position().is_ok() {
                        InKind::SeekOther
                    } else {
                        InKind::NonSeek
                    }
                }
                Err(_) => InKind::NonSeek,
            }
        }
        Err(_) => InKind::NonSeek,
    }
}

fn file_kind(mut f: File) -> (InKind, File) {
    use std::io::Seek;
    let kind = match f.metadata() {
        Ok(m) if m.is_file() => InKind::Reg,
        Ok(_) => {
            if f.stream_position().is_ok() {
                InKind::SeekOther
            } else {
                InKind::NonSeek
            }
        }
        Err(_) => InKind::NonSeek,
    };
    (kind, f)
}

/// Where dump-phase bytes come from.
enum Item {
    /// already-read bytes (tail of a non-seekable input consumed during skip)
    Bytes(Vec<u8>),
    /// read during dump phase: regular/seekable file from byte offset `off`
    File { path: String, off: u64 },
    /// stdin from byte offset `off`
    Stdin { off: u64 },
}

enum Src {
    Stdin,
    File(File),
}

fn os_msg(e: &std::io::Error) -> String {
    let msg = e.to_string();
    msg.split(" (os error").next().unwrap_or(&msg).to_string()
}

/// Try to open one input operand. `Err` carries the diagnostic body.
fn open_one(f: &str) -> Result<(InKind, Src, u64), Vec<u8>> {
    if f == "-" {
        return Ok((stdin_kind(), Src::Stdin, stdin_len()));
    }
    match File::open(f) {
        Ok(fh) => {
            let (kind, fh) = file_kind(fh);
            let len = fh.metadata().map(|m| m.len()).unwrap_or(0);
            Ok((kind, Src::File(fh), len))
        }
        Err(e) => {
            let mut m = quotef(f.as_bytes());
            m.extend_from_slice(b": ");
            m.extend_from_slice(os_msg(&e).as_bytes());
            Err(m)
        }
    }
}

fn stdin_len() -> u64 {
    std::fs::metadata("/dev/stdin")
        .map(|m| m.len())
        .unwrap_or(0)
}

fn read_src(src: &mut Src) -> std::io::Result<Vec<u8>> {
    match src {
        Src::Stdin => {
            let mut v = Vec::new();
            io::stdin().read_to_end(&mut v)?;
            Ok(v)
        }
        Src::File(f) => {
            let mut v = Vec::new();
            f.read_to_end(&mut v)?;
            Ok(v)
        }
    }
}

/// Skip phase: faithful to od.c `open_next_file` + `skip()`. Opens inputs
/// in order (printing open errors immediately — these precede any width
/// warning), consumes `skip` bytes across them, and returns the ordered
/// list of dump-phase sources. `opened` is false when every input failed
/// to open (caller exits 1 before producing output).
fn phase_skip(files: &[String], skip: u64) -> (Vec<Item>, bool, bool) {
    let list: Vec<&str> = if files.is_empty() {
        vec!["-"]
    } else {
        files.iter().map(|s| s.as_str()).collect()
    };
    let mut items: Vec<Item> = Vec::new();
    let mut ok = true;
    let mut i = 0usize;
    // open_next_file: first successful open (or exhaust → all failed)
    let mut cur: Option<(InKind, Src, u64, usize)> = None;
    while i < list.len() {
        match open_one(list[i]) {
            Ok((kind, src, len)) => {
                cur = Some((kind, src, len, i));
                break;
            }
            Err(m) => {
                let mut msg = prog().into_bytes();
                msg.extend_from_slice(b": ");
                msg.extend_from_slice(&m);
                msg.push(b'\n');
                let _ = io::stderr().write_all(&msg);
                ok = false;
                i += 1;
            }
        }
    }
    let Some((mut kind, mut src, mut len, mut ci)) = cur else {
        return (items, false, ok);
    };
    let mut rem = skip;
    // consume skip; `boundary` = index of file where dump resumes
    let mut boundary = usize::MAX;
    loop {
        match kind {
            InKind::Reg => {
                if rem == 0 {
                    items.push(match &mut src {
                        Src::File(_) => Item::File {
                            path: list[ci].to_string(),
                            off: 0,
                        },
                        Src::Stdin => Item::Stdin { off: 0 },
                    });
                    boundary = ci;
                    break;
                }
                let c = rem.min(len);
                rem -= c;
                if rem == 0 {
                    items.push(match &mut src {
                        Src::File(_) => Item::File {
                            path: list[ci].to_string(),
                            off: c,
                        },
                        Src::Stdin => Item::Stdin { off: c },
                    });
                    boundary = ci;
                    break;
                }
            }
            InKind::SeekOther => {
                // fseek absorbs all remaining skip; dump resumes at
                // byte offset `rem` within this input
                let off = if rem == 0 { 0 } else { rem };
                rem = 0;
                items.push(match &mut src {
                    Src::File(_) => Item::File {
                        path: list[ci].to_string(),
                        off,
                    },
                    Src::Stdin => Item::Stdin { off },
                });
                boundary = ci;
                break;
            }
            InKind::NonSeek => {
                if rem == 0 {
                    items.push(match &mut src {
                        Src::File(_) => Item::File {
                            path: list[ci].to_string(),
                            off: 0,
                        },
                        Src::Stdin => Item::Stdin { off: 0 },
                    });
                    boundary = ci;
                    break;
                }
                match read_src(&mut src) {
                    Ok(v) => {
                        let c = (rem as usize).min(v.len());
                        rem -= c as u64;
                        if rem == 0 {
                            items.push(Item::Bytes(v[c..].to_vec()));
                            boundary = ci;
                            break;
                        }
                        // whole input consumed by skip; move on
                    }
                    Err(e) => {
                        let mut msg = prog().into_bytes();
                        msg.extend_from_slice(b": ");
                        if list[ci] == "-" {
                            msg.extend_from_slice(b"standard input");
                        } else {
                            msg.extend_from_slice(&quotef(list[ci].as_bytes()));
                        }
                        msg.extend_from_slice(b": ");
                        msg.extend_from_slice(os_msg(&e).as_bytes());
                        msg.push(b'\n');
                        let _ = io::stderr().write_all(&msg);
                        ok = false;
                        rem = 0;
                        boundary = ci;
                        break;
                    }
                }
            }
        }
        // current input exhausted → open_next_file
        i = ci + 1;
        let mut advanced = false;
        while i < list.len() {
            match open_one(list[i]) {
                Ok((k, s, l)) => {
                    kind = k;
                    src = s;
                    len = l;
                    ci = i;
                    advanced = true;
                    break;
                }
                Err(m) => {
                    let mut msg = prog().into_bytes();
                    msg.extend_from_slice(b": ");
                    msg.extend_from_slice(&m);
                    msg.push(b'\n');
                    let _ = io::stderr().write_all(&msg);
                    ok = false;
                    i += 1;
                }
            }
        }
        if !advanced {
            break; // inputs exhausted with rem possibly > 0
        }
    }
    if rem != 0 {
        // leftover skip → fatal before any warning/output
        eprintln!("{}: cannot skip past end of combined input", prog());
        process::exit(1);
    }
    // files after the boundary become dump-phase pending sources
    for name in list.iter().skip(boundary + 1) {
        if *name == "-" {
            items.push(Item::Stdin { off: 0 });
        } else {
            items.push(Item::File {
                path: name.to_string(),
                off: 0,
            });
        }
    }
    (items, true, ok)
}

/// Dump phase: resolve pending sources to bytes, printing errors now
/// (these follow the width warning, matching C's dump-time opens).
/// `budget` is the -N byte limit: C's dump() stops reading once
/// current_offset reaches end_offset, so inputs lying entirely beyond
/// the limit are never opened (and never diagnosed).
fn phase_dump(items: Vec<Item>, ok: &mut bool, budget: u64) -> Vec<u8> {
    let mut data = Vec::new();
    let mut left = budget;
    'outer: for it in items {
        if left == 0 {
            break;
        }
        let push = |v: &[u8], left: &mut u64, data: &mut Vec<u8>| {
            let n = (*left as usize).min(v.len());
            data.extend_from_slice(&v[..n]);
            *left -= n as u64;
        };
        match it {
            Item::Bytes(v) => push(&v, &mut left, &mut data),
            Item::Stdin { off } => {
                let mut v = Vec::new();
                match io::stdin().read_to_end(&mut v) {
                    Ok(_) => {
                        let s = (off as usize).min(v.len());
                        push(&v[s..], &mut left, &mut data);
                    }
                    Err(e) => {
                        eprintln!("{}: standard input: {}", prog(), os_msg(&e));
                        *ok = false;
                        break 'outer;
                    }
                }
            }
            Item::File { path, off } => match File::open(&path) {
                Ok(mut f) => {
                    use std::io::Seek;
                    if off > 0 {
                        let _ = f.seek(std::io::SeekFrom::Start(off));
                    }
                    let mut v = Vec::new();
                    match f.read_to_end(&mut v) {
                        Ok(_) => push(&v, &mut left, &mut data),
                        Err(e) => {
                            let mut msg = prog().into_bytes();
                            msg.extend_from_slice(b": ");
                            msg.extend_from_slice(&quotef(path.as_bytes()));
                            msg.extend_from_slice(b": ");
                            msg.extend_from_slice(os_msg(&e).as_bytes());
                            msg.push(b'\n');
                            let _ = io::stderr().write_all(&msg);
                            *ok = false;
                            break 'outer;
                        }
                    }
                }
                Err(e) => {
                    let mut msg = prog().into_bytes();
                    msg.extend_from_slice(b": ");
                    msg.extend_from_slice(&quotef(path.as_bytes()));
                    msg.extend_from_slice(b": ");
                    msg.extend_from_slice(os_msg(&e).as_bytes());
                    msg.push(b'\n');
                    let _ = io::stderr().write_all(&msg);
                    *ok = false;
                }
            },
        }
    }
    data
}

/// Whether the resolved LC_MESSAGES locale name starts with "en_", which
/// suppresses the translation-bugs line in GNU --help output
/// (coreutils emit_ancillary_info). LC_ALL > LC_MESSAGES > LANG; an
/// "en_*" locale that is not installed resolves to "C" instead.
fn lc_messages_is_en() -> bool {
    let candidate = ["LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .filter_map(std::env::var_os)
        .find(|v| !v.is_empty())
        .map(|v| v.to_string_lossy().into_owned())
        .unwrap_or_else(|| "C".to_string());
    candidate.starts_with("en_") && locale_installed(&candidate)
}

fn locale_installed(name: &str) -> bool {
    use std::sync::OnceLock;
    static LIST: OnceLock<Vec<String>> = OnceLock::new();
    let list = LIST.get_or_init(|| {
        std::process::Command::new("locale")
            .arg("-a")
            .output()
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    });
    let want = split_locale(name);
    list.iter()
        .map(|e| split_locale(e.trim()))
        .any(|(l, c)| l == want.0 && c == want.1)
}

fn split_locale(name: &str) -> (String, String) {
    match name.split_once('.') {
        Some((l, c)) => (l.to_string(), normalize_codeset(c)),
        None => (name.to_string(), String::new()),
    }
}

fn normalize_codeset(codeset: &str) -> String {
    codeset
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// Insert the translation-bugs line after the online-help footer when
/// the locale calls for it, mirroring coreutils emit_ancillary_info().
fn with_translation_line(help: &str) -> String {
    if lc_messages_is_en() {
        return help.to_string();
    }
    const ANCHOR: &str = "GNU coreutils online help: <https://www.gnu.org/software/coreutils/>\n";
    help.replacen(
        ANCHOR,
        &format!("{ANCHOR}Report any translation bugs to <https://translationproject.org/team/>\n"),
        1,
    )
}

fn main() {
    let args: Vec<OsString> = env::args_os().collect();
    let mut o = parse_args(&args);

    if !o.ok {
        process::exit(1);
    }

    if o.strings_min.is_some() && !o.specs.is_empty() {
        eprintln!("{}: no type may be specified when dumping strings", prog());
        process::exit(1);
    }

    // ---- operand offset forms (only if !modern || traditional) ----
    let mut files: Vec<String> = Vec::new();
    let mut pseudo_start: Option<u64> = None;
    if !o.modern || o.traditional {
        let ops = &o.operands;
        match ops.len() {
            1 => {
                if (o.traditional || ops[0].starts_with('+')) && parse_old_offset(&ops[0]).is_some()
                {
                    o.skip = parse_old_offset(&ops[0]).unwrap();
                    // n_files = 0 → stdin
                } else {
                    files.push(ops[0].clone());
                }
            }
            2 => {
                let second_ok = (o.traditional
                    || ops[1].starts_with('+')
                    || ops[1]
                        .chars()
                        .next()
                        .map(|c| c.is_ascii_digit())
                        .unwrap_or(false))
                    && parse_old_offset(&ops[1]).is_some();
                if second_ok {
                    let o2 = parse_old_offset(&ops[1]).unwrap();
                    if o.traditional && parse_old_offset(&ops[0]).is_some() {
                        o.skip = parse_old_offset(&ops[0]).unwrap();
                        pseudo_start = Some(o2);
                        // n_files = 0 → stdin
                    } else {
                        o.skip = o2;
                        files.push(ops[0].clone());
                    }
                } else {
                    files.extend(ops.iter().cloned());
                }
            }
            3 => {
                if o.traditional
                    && parse_old_offset(&ops[1]).is_some()
                    && parse_old_offset(&ops[2]).is_some()
                {
                    o.skip = parse_old_offset(&ops[1]).unwrap();
                    pseudo_start = Some(parse_old_offset(&ops[2]).unwrap());
                    files.push(ops[0].clone());
                } else {
                    files.extend(ops.iter().cloned());
                }
            }
            _ => files.extend(ops.iter().cloned()),
        }
        if o.traditional && files.len() > 1 {
            eprintln!("{}: extra operand {}", prog(), lquote(&files[1]));
            eprintln!("{}: compatibility mode supports at most one file", prog());
            try_help();
        }
    } else {
        files.extend(o.operands.iter().cloned());
    }

    // ---- address mode ----
    let flag_pseudo = pseudo_start.is_some();
    let (base, pad) = match o.radix {
        Some(b'd') => (10u32, 7usize),
        Some(b'x') => (16u32, 6usize),
        Some(b'n') => (8u32, 0usize),
        _ => (8u32, 7usize),
    };
    let addr = if flag_pseudo {
        if o.radix == Some(b'n') {
            // pseudo-start + radix none → paren mode, base 8 pad 7
            Addr::Paren { base: 8, pad: 7 }
        } else {
            Addr::Label {
                base,
                pad,
                pseudo_offset: pseudo_start.unwrap().wrapping_sub(o.skip),
            }
        }
    } else {
        match o.radix {
            Some(b'n') => Addr::None,
            Some(b'd') => Addr::Std { base: 10, pad: 7 },
            Some(b'x') => Addr::Std { base: 16, pad: 6 },
            _ => Addr::Std { base: 8, pad: 7 },
        }
    };

    // ---- limit overflow check ----
    let end_offset = if let Some(l) = o.limit {
        match o.skip.checked_add(l) {
            Some(e) => Some(e),
            None => die("skip-bytes + read-bytes is too large"),
        }
    } else {
        None
    };

    // ---- default specs ----
    if o.specs.is_empty() {
        let _ = decode_format_string("oS").map(|mut v| o.specs.append(&mut v));
    }

    // ---- skip phase: open inputs + consume skip (od.c open_next_file
    // + skip()); open/skip errors precede the width warning ----
    let (items, opened, mut ok) = phase_skip(&files, o.skip);
    if !opened {
        // every input failed to open → exit before any output
        process::exit(1);
    }

    // ---- block layout + width warning (precedes dump-phase errors) ----
    let width = if o.width_specified {
        Some(o.width)
    } else {
        None
    };
    let (bpb, warning) = compute_block(&mut o.specs, width);
    if let Some(w) = warning {
        eprintln!("{}: {}", prog(), w);
    }

    // ---- dump phase: resolve inputs, printing errors as encountered ----
    let data = phase_dump(items, &mut ok, o.limit.unwrap_or(u64::MAX));
    let (dump_data, dump_end) = if let Some(l) = o.limit {
        let n = (l as usize).min(data.len());
        (&data[..n], end_offset)
    } else {
        (&data[..], None)
    };

    let mut out = Vec::new();
    if let Some(min) = o.strings_min {
        let min = min.unwrap_or(3) as usize;
        dump_strings(dump_data, o.skip, min, dump_end, &addr, &mut out);
    } else {
        out = dump(
            dump_data,
            o.skip,
            &o.specs,
            bpb,
            &addr,
            !o.output_dups,
            o.swap,
        );
    }

    let stdout = io::stdout();
    let mut h = stdout.lock();
    let _ = h.write_all(&out);
    let _ = h.flush();
    if !ok {
        process::exit(1);
    }
}
