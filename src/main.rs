#![forbid(unsafe_code)]
use sigmaos_od::{dump, parse_type, Radix, Type};
use std::env;
use std::fs::File;
use std::io::{self, Read, Write};
use std::process::ExitCode;

const HELP: &str = "Usage: od [OPTION]... [FILE]...\n\nWrite an unambiguous representation, octal bytes by default,\nof FILE to standard output.\n\n  -A, --address-radix=R   output format for file offsets; R is d|o|x|n\n  -j, --skip-bytes=N      skip N input bytes first\n  -N, --read-bytes=N       limit dump to N input bytes\n  -t, --format=TYPE        select output format or formats\n  -v, --output-duplicates   do not use * to mark line suppression\n  -w, --width[=BYTES]      output BYTES bytes per output line\n      --help        display this help and exit\n      --version     output version information and exit\n\nTraditional format specifications may be intermixed; they accumulate:\n  -a   same as -t a, select named characters, ignoring high-order bit\n  -b   same as -t o1, select octal bytes\n  -c   same as -t c, select printable characters or backslash escapes\n  -d   same as -t u2, select unsigned decimal 2-byte units\n  -f   same as -t fF, select floats\n  -i   same as -t dI, select decimal ints\n  -l   same as -t dL, select decimal longs\n  -o   same as -t o2, select octal 2-byte units\n  -s   same as -t d2, select decimal 2-byte units\n  -x   same as -t x2, select hexadecimal 2-byte units";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help") {
        println!("{HELP}");
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--version") {
        println!("od (SigmaOS) 0.1.0");
        return ExitCode::SUCCESS;
    }
    let mut radix = Radix::Octal;
    let mut types: Vec<Type> = Vec::new();
    let mut width: usize = 16;
    let mut dups = false;
    let mut skip: usize = 0;
    let mut limit: Option<usize> = None;
    let mut files: Vec<String> = Vec::new();
    let mut i = 0;
    let mut bad = false;
    while i < args.len() {
        let a = args[i].clone();
        let mut push_type = |t: Type| types.push(t);
        match a.as_str() {
            "-A" | "--address-radix" => {
                i += 1;
                if i < args.len() {
                    radix = match args[i].as_str() {
                        "d" => Radix::Decimal,
                        "o" => Radix::Octal,
                        "x" => Radix::Hex,
                        "n" => Radix::None,
                        _ => radix,
                    };
                }
            }
            "-j" | "--skip-bytes" => {
                i += 1;
                if i < args.len() {
                    skip = args[i].parse().unwrap_or(0);
                }
            }
            "-N" | "--read-bytes" => {
                i += 1;
                if i < args.len() {
                    limit = args[i].parse().ok();
                }
            }
            "-t" | "--format" => {
                i += 1;
                if i < args.len() {
                    match parse_type(&args[i]) {
                        Some(t) => push_type(t),
                        None => {
                            eprintln!("od: invalid type string '{}'", args[i]);
                            bad = true;
                        }
                    }
                }
            }
            "-v" | "--output-duplicates" => dups = true,
            "-w" | "--width" => width = 32,
            "-a" => push_type(Type {
                kind: sigmaos_od::Kind::NamedChar,
                size: 1,
                z: false,
            }),
            "-b" => {
                if let Some(t) = parse_type("o1") {
                    push_type(t);
                }
            }
            "-c" => {
                if let Some(t) = parse_type("c") {
                    push_type(t);
                }
            }
            "-d" => {
                if let Some(t) = parse_type("u2") {
                    push_type(t);
                }
            }
            "-f" => {
                if let Some(t) = parse_type("fF") {
                    push_type(t);
                }
            }
            "-i" => {
                if let Some(t) = parse_type("dI") {
                    push_type(t);
                }
            }
            "-l" => {
                if let Some(t) = parse_type("dL") {
                    push_type(t);
                }
            }
            "-o" => {
                if let Some(t) = parse_type("o2") {
                    push_type(t);
                }
            }
            "-s" => {
                if let Some(t) = parse_type("d2") {
                    push_type(t);
                }
            }
            "-x" => {
                if let Some(t) = parse_type("x2") {
                    push_type(t);
                }
            }
            s if s.starts_with("--address-radix=") => {
                radix = match &s[16..] {
                    "d" => Radix::Decimal,
                    "o" => Radix::Octal,
                    "x" => Radix::Hex,
                    "n" => Radix::None,
                    _ => radix,
                };
            }
            s if s.starts_with("--skip-bytes=") => skip = s[13..].parse().unwrap_or(0),
            s if s.starts_with("--read-bytes=") => limit = s[13..].parse().ok(),
            s if s.starts_with("--format=") => match parse_type(&s[9..]) {
                Some(t) => push_type(t),
                None => bad = true,
            },
            s if s.starts_with("--width=") => width = s[8..].parse().unwrap_or(32),
            s if s.starts_with("-w") && s.len() > 2 => width = s[2..].parse().unwrap_or(32),
            s if s.starts_with("-j") && s.len() > 2 => skip = s[2..].parse().unwrap_or(0),
            s if s.starts_with("-N") && s.len() > 2 => limit = s[2..].parse().ok(),
            s if s.starts_with("-t") && s.len() > 2 => match parse_type(&s[2..]) {
                Some(t) => push_type(t),
                None => bad = true,
            },
            s if s.starts_with("-A") && s.len() > 2 => {
                radix = match &s[2..] {
                    "d" => Radix::Decimal,
                    "o" => Radix::Octal,
                    "x" => Radix::Hex,
                    "n" => Radix::None,
                    _ => radix,
                };
            }
            s if s.starts_with('-') && s.len() > 1 => {
                eprintln!("od: invalid option -- '{}'", &s[1..2]);
                eprintln!("Try 'od --help' for more information.");
                return ExitCode::from(1);
            }
            _ => files.push(a),
        }
        i += 1;
    }
    if bad {
        return ExitCode::from(1);
    }
    let mut data = Vec::new();
    if files.is_empty() {
        let _ = io::stdin().read_to_end(&mut data);
    } else {
        for f in &files {
            match File::open(f) {
                Ok(mut fh) => {
                    let _ = fh.read_to_end(&mut data);
                }
                Err(e) => {
                    eprintln!("od: {f}: {e}");
                    return ExitCode::from(1);
                }
            }
        }
    }
    let _ =
        io::stdout().write_all(dump(&data, radix, &types, width, !dups, skip, limit).as_bytes());
    ExitCode::SUCCESS
}
