//! od — dump files in octal and other formats (GNU-compatible core).
#![forbid(unsafe_code)]

/// Output radix for file offsets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Radix {
    Octal,
    Decimal,
    Hex,
    None,
}

/// A single `-t` output type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Type {
    pub kind: Kind,
    pub size: usize,
    /// `-t ...z` — append a trailing printable-string column.
    pub z: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Octal,       // o — unsigned octal
    SignedOctal, // O — signed octal
    Unsigned,    // u — unsigned decimal
    Signed,      // d — signed decimal
    Hex,         // x — lowercase hex
    HexUpper,    // X — uppercase hex
    Float,       // f
    NamedChar,   // a — named character, ignoring high bit
    Char,        // c — char or backslash escape
}

/// Parse a `-t` type spec like `x1`, `o2`, `u4`, `dI`, `fF`, `a`, `c`,
/// with optional trailing `z` (printable-strings column).
pub fn parse_type(s: &str) -> Option<Type> {
    let (body, z) = match s.strip_suffix('z') {
        Some(rest) if !rest.is_empty() => (rest, true),
        _ => (s, false),
    };
    let b = body.as_bytes();
    if b.is_empty() {
        return None;
    }
    let int_size = |t: &[u8]| -> Option<usize> {
        match t {
            b"1" => Some(1),
            b"2" | b"S" => Some(2),
            b"4" | b"I" => Some(4),
            b"8" | b"L" => Some(8),
            _ => None,
        }
    };
    let (kind, size) = match b[0] {
        b'o' => (Kind::Octal, int_size(&b[1..])?),
        b'O' => (Kind::SignedOctal, int_size(&b[1..])?),
        b'u' => (Kind::Unsigned, int_size(&b[1..])?),
        b'd' => (Kind::Signed, int_size(&b[1..])?),
        b'x' => (Kind::Hex, int_size(&b[1..])?),
        b'X' => (Kind::HexUpper, int_size(&b[1..])?),
        b'f' => {
            let sz = match &b[1..] {
                b"F" | b"4" => 4,
                b"D" | b"8" => 8,
                _ => return None,
            };
            (Kind::Float, sz)
        }
        b'a' if b.len() == 1 => (Kind::NamedChar, 1),
        b'c' if b.len() == 1 => (Kind::Char, 1),
        _ => return None,
    };
    Some(Type { kind, size, z })
}

/// Column width (chars) GNU od reserves per unit.
pub fn col_width(t: &Type) -> usize {
    let bits = t.size * 8;
    match t.kind {
        Kind::Octal | Kind::SignedOctal => bits.div_ceil(3),
        Kind::Unsigned => match t.size {
            1 => 3,
            2 => 5,
            4 => 10,
            _ => 20,
        },
        Kind::Signed => match t.size {
            1 => 4,
            2 => 6,
            4 => 11,
            _ => 20,
        },
        Kind::Hex | Kind::HexUpper => t.size * 2,
        Kind::Float => match t.size {
            4 => 16,
            _ => 25,
        },
        Kind::NamedChar | Kind::Char => 4,
    }
}

fn read_uint(chunk: &[u8], size: usize) -> u64 {
    let mut v = 0u64;
    for (i, &b) in chunk.iter().take(size).enumerate() {
        v |= (b as u64) << (8 * i);
    }
    v
}

fn read_int(chunk: &[u8], size: usize) -> i64 {
    let bits = size * 8;
    let u = read_uint(chunk, size);
    if bits == 64 {
        u as i64
    } else {
        let sign = 1u64 << (bits - 1);
        if u & sign != 0 {
            (u | !((1u64 << bits) - 1)) as i64
        } else {
            u as i64
        }
    }
}

/// Format one unit (chunk may be short at end of input — pad with zeros).
pub fn format_unit(t: &Type, chunk: &[u8]) -> String {
    format_unit_ex(t, chunk, false)
}

fn format_unit_ex(t: &Type, chunk: &[u8], multi: bool) -> String {
    let w = col_width(t);
    match t.kind {
        Kind::Octal => format!("{:0width$o}", read_uint(chunk, t.size), width = w),
        Kind::SignedOctal => {
            let v = read_int(chunk, t.size);
            if v < 0 {
                format!("-{:0width$o}", v.unsigned_abs(), width = w - 1)
            } else {
                format!("{:0width$o}", v as u64, width = w)
            }
        }
        Kind::Unsigned => format!("{:>width$}", read_uint(chunk, t.size), width = w),
        Kind::Signed => format!("{:>width$}", read_int(chunk, t.size), width = w),
        // GNU od adds a leading pad column to hex fields when several -t
        // specs are combined.
        Kind::Hex | Kind::HexUpper if multi => {
            let v = read_uint(chunk, t.size);
            if t.kind == Kind::Hex {
                format!(" {:0width$x}", v, width = w)
            } else {
                format!(" {:0width$X}", v, width = w)
            }
        }
        Kind::Hex => format!("{:0width$x}", read_uint(chunk, t.size), width = w),
        Kind::HexUpper => format!("{:0width$X}", read_uint(chunk, t.size), width = w),
        Kind::Float => {
            let s = if t.size == 4 {
                let mut b = [0u8; 4];
                for (i, &c) in chunk.iter().take(4).enumerate() {
                    b[i] = c;
                }
                fmt_float(format!("{:e}", f32::from_le_bytes(b)), true)
            } else {
                fmt_float(format!("{:e}", f64::from_le_bytes(pad(chunk, 8))), false)
            };
            format!("{s:>width$}", width = w)
        }
        Kind::NamedChar | Kind::Char => {
            format!(
                "{:>width$}",
                escape_char(chunk[0], t.kind == Kind::NamedChar),
                width = w
            )
        }
    }
}

fn pad(chunk: &[u8], n: usize) -> [u8; 8] {
    let mut b = [0u8; 8];
    for (i, &c) in chunk.iter().take(n).enumerate() {
        b[i] = c;
    }
    b
}

/// ASCII control names used by `-t a` (3-char fields, space ignored bit7).
const A_NAMES: [&str; 33] = [
    "nul", "soh", "stx", "etx", "eot", "enq", "ack", "bel", "bs", "ht", "nl", "vt", "ff", "cr",
    "so", "si", "dl", "dc1", "dc2", "dc3", "dc4", "nak", "syn", "etb", "can", "em", "sub", "esc",
    "fs", "gs", "rs", "us", "sp",
];

/// Render one byte for `-t a` (named char, high bit ignored) or `-t c`
/// (char or backslash escape).
fn escape_char(b: u8, named: bool) -> String {
    if named {
        // -t a ignores the high-order bit, then applies the name table.
        return match b & 0x7f {
            0x00..=0x20 => A_NAMES[(b & 0x7f) as usize].to_string(),
            0x7f => "del".to_string(),
            c => (c as char).to_string(),
        };
    }
    match b {
        0 => "\\0".to_string(),
        7 => "\\a".to_string(),
        8 => "\\b".to_string(),
        9 => "\\t".to_string(),
        10 => "\\n".to_string(),
        11 => "\\v".to_string(),
        12 => "\\f".to_string(),
        13 => "\\r".to_string(),
        34 => "\\\"".to_string(),
        39 => "\\'".to_string(),
        92 => "\\\\".to_string(),
        0x20..=0x7e => (b as char).to_string(),
        _ => format!("{b:03o}"),
    }
}

fn addr_string(off: u64, radix: Radix) -> String {
    match radix {
        Radix::Octal => format!("{off:07o}"),
        Radix::Decimal => format!("{off:07}"),
        Radix::Hex => format!("{off:06x}"),
        Radix::None => String::new(),
    }
}

/// Render the full dump.
///
/// `types` accumulate across `-t`/traditional flags; `width` is input bytes
/// per output line per type (GNU `-w`); `dups` suppresses repeated blocks.
/// Output is grouped in blocks of `width` input bytes; each block emits one
/// line per type (only the first carries the offset), matching GNU od.
pub fn dump(
    data: &[u8],
    radix: Radix,
    types: &[Type],
    width: usize,
    dups: bool,
    skip: usize,
    limit: Option<usize>,
) -> String {
    let end_in = limit.map_or(data.len(), |n| (skip + n).min(data.len()));
    let data = if skip >= end_in {
        &[][..]
    } else {
        &data[skip..end_in]
    };
    let types = if types.is_empty() {
        vec![Type {
            kind: Kind::Octal,
            size: 2,
            z: false,
        }]
    } else {
        types.to_vec()
    };
    let w = width.max(1);
    let addr_len = match radix {
        Radix::Octal => 7,
        Radix::Decimal => 7,
        Radix::Hex => 6,
        Radix::None => 0,
    };
    // Build blocks: Vec of rendered lines for one input chunk across all types.
    let mut blocks: Vec<Vec<String>> = Vec::new();
    for (li, chunk) in data.chunks(w).enumerate() {
        let off = skip as u64 + (li * w) as u64;
        let mut blk = Vec::with_capacity(types.len());
        for (ti, t) in types.iter().enumerate() {
            let mut row = if ti == 0 {
                addr_string(off, radix)
            } else {
                " ".repeat(addr_len)
            };
            let multi = types.len() > 1;
            let packed = matches!(t.kind, Kind::NamedChar | Kind::Char | Kind::Float);
            if !packed {
                row.push(' ');
            }
            let n_units = chunk.len().div_ceil(t.size);
            for (ci, unit) in chunk.chunks(t.size).enumerate() {
                if ci > 0 && !packed {
                    row.push(' ');
                }
                row.push_str(&format_unit_ex(t, unit, multi));
            }
            if t.z {
                // pad the unit area to a full line, then ">string<"
                let per_line = w.div_ceil(t.size);
                let sep = if packed { 0 } else { 1 };
                let cw = col_width(t)
                    + if matches!(t.kind, Kind::Hex | Kind::HexUpper) && multi {
                        1
                    } else {
                        0
                    };
                let target = addr_len
                    + usize::from(!packed)
                    + per_line * cw
                    + per_line.saturating_sub(1) * sep
                    + 2;
                while row.len() < target {
                    row.push(' ');
                }
                row.push('>');
                for &b in chunk {
                    row.push(if (0x20..0x7f).contains(&b) {
                        b as char
                    } else {
                        '.'
                    });
                }
                row.push('<');
            }
            let _ = n_units;
            blk.push(row);
        }
        blocks.push(blk);
    }
    // Collapse runs of identical blocks into a single `*`. Comparison ignores
    // the address field (offsets always differ between repeated blocks).
    let packed0 = matches!(types[0].kind, Kind::NamedChar | Kind::Char | Kind::Float);
    let skip_len = addr_len + usize::from(!packed0);
    let mask_addr = |blk: &Vec<String>| -> Vec<String> {
        blk.iter()
            .enumerate()
            .map(|(k, r)| {
                if k == 0 {
                    r.chars().skip(skip_len).collect()
                } else {
                    r.clone()
                }
            })
            .collect()
    };
    let keys: Vec<Vec<String>> = blocks.iter().map(mask_addr).collect();
    let mut out = String::new();
    let mut i = 0;
    while i < blocks.len() {
        let mut j = i + 1;
        while j < blocks.len() && keys[j] == keys[i] {
            j += 1;
        }
        for row in &blocks[i] {
            out.push_str(row);
            out.push('\n');
        }
        if dups && j - i > 1 {
            out.push_str("*\n");
        }
        i = j;
    }
    // Trailing line: final offset (suppressed with -A n).
    if radix != Radix::None {
        let final_off = skip as u64 + data.len() as u64;
        out.push_str(&addr_string(final_off, radix));
        out.push('\n');
    }
    out
}

/// Format a shortest-repr scientific string (e.g. "1.4e-44", "1e0") the way
/// od renders floats: fixed notation for small exponents, else scientific
/// with a signed two-digit exponent. `is_f32` selects the fixed-notation
/// threshold observed for each width.
fn fmt_float(sci: String, is_f32: bool) -> String {
    if sci == "NaN" || sci == "inf" || sci == "-inf" {
        return sci;
    }
    let (neg, body) = match sci.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, sci.as_str()),
    };
    let epos = body.find('e').unwrap_or(body.len());
    let exp: i32 = body[epos + 1..].parse().unwrap_or(0);
    let mut digits: String = body[..epos]
        .chars()
        .filter(|c| c.is_ascii_digit())
        .collect();
    digits = digits.trim_start_matches('0').to_string();
    if digits.is_empty() {
        digits.push('0');
    }
    let nd = digits.len() as i32;
    let fixed = if is_f32 {
        (-4..nd).contains(&exp)
    } else {
        (-4..15).contains(&exp)
    };
    let mag = if fixed {
        fixed_str(&digits, exp)
    } else {
        sci_str(&digits, exp)
    };
    if neg {
        format!("-{mag}")
    } else {
        mag
    }
}

/// Render shortest digits in fixed notation: digits * 10^(exp - nd + 1).
fn fixed_str(digits: &str, exp: i32) -> String {
    let point = exp + 1; // digits before the decimal point
    let nd = digits.len() as i32;
    if point <= 0 {
        format!("0.{}{}", "0".repeat((-point) as usize), digits)
    } else if point >= nd {
        format!("{}{}", digits, "0".repeat((point - nd) as usize))
    } else {
        format!(
            "{}.{}",
            &digits[..point as usize],
            &digits[point as usize..]
        )
    }
}

/// Render shortest digits in scientific notation: d[.ddd]e±XX.
fn sci_str(digits: &str, exp: i32) -> String {
    let mut m = digits[..1].to_string();
    if digits.len() > 1 {
        m.push('.');
        m.push_str(&digits[1..]);
    }
    let sign = if exp < 0 { '-' } else { '+' };
    format!("{m}e{sign}{:02}", exp.abs())
}
