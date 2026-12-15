//! od — write an unambiguous representation of files (octal bytes by default).
//!
//! Faithful port of the coreutils `od` format engine: `-t` type specs,
//! LCM-based output blocks, per-spec field padding, `*` duplicate-block
//! suppression, address radices, pseudo-start labels, `--endian` byte
//! swapping, and `-S/--strings` mode.
#![forbid(unsafe_code)]

use std::sync::OnceLock;
/// Output format kinds produced by `decode_one_format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    SignedDec,
    Octal,
    UnsignedDec,
    Hex,
    Float32,
    Float64,
    FloatLongDouble,
    NamedChar,
    Char,
}

/// One decoded `-t` format specification.
#[derive(Debug, Clone)]
pub struct Spec {
    pub kind: Kind,
    /// Size in bytes of one input datum.
    pub size: usize,
    /// Minimum field width (excluding the separating space).
    pub field_width: i64,
    /// `z` suffix: dump printable trailer at end of each line.
    pub z: bool,
    /// Total pad distributed among fields (computed at layout time).
    pub pad_width: i64,
}

/// `charname[33]` table from od.c — names for bytes 0..=32 (masked & 0x7f).
pub const CHARNAME: [&str; 33] = [
    "nul", "soh", "stx", "etx", "eot", "enq", "ack", "bel", "bs", "ht", "nl", "vt", "ff", "cr",
    "so", "si", "dle", "dc1", "dc2", "dc3", "dc4", "nak", "syn", "etb", "can", "em", "sub", "esc",
    "fs", "gs", "rs", "us", "sp",
];

const OCT_DIG: [i64; 17] = [
    0, 3, 6, 8, 11, 14, 16, 19, 22, 25, 27, 30, 32, 35, 38, 41, 43,
];
const SDEC_DIG: [i64; 17] = [
    1, 4, 6, 8, 11, 13, 16, 18, 20, 23, 25, 28, 30, 33, 35, 37, 40,
];
const UDEC_DIG: [i64; 17] = [
    0, 3, 5, 8, 10, 13, 15, 17, 20, 22, 25, 27, 29, 32, 34, 37, 39,
];
const HEX_DIG: [i64; 17] = [
    0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 26, 28, 30, 32,
];

/// gnulib intprops INT_BITS_STRLEN_BOUND.
fn int_bits_strlen_bound(bits: i64) -> i64 {
    (bits * 146 + 484) / 485
}

/// _GL_FLOAT_PREC_BOUND(dig) for FLT_RADIX == 2.
fn float_prec_bound(mant_dig: i64) -> i64 {
    int_bits_strlen_bound(mant_dig) + 1
}

/// _GL_FLOAT_EXPONENT_STRLEN_BOUND(min,max) — C locale pointlen == 1.
fn exp_strlen_bound(min10: i64, max10: i64) -> i64 {
    if -100 < min10 && max10 < 100 {
        3
    } else if -1000 < min10 && max10 < 1000 {
        4
    } else if -10000 < min10 && max10 < 10000 {
        5
    } else if -100000 < min10 && max10 < 100000 {
        6
    } else if -1000000 < min10 && max10 < 1000000 {
        7
    } else {
        20
    }
}

/// STRLEN_BOUND_L(pointlen=1) for each float type (x86_64 glibc values).
fn float_field_width(kind: Kind) -> i64 {
    let (prec_bound, min10, max10) = match kind {
        Kind::Float32 => (float_prec_bound(24), -37, 38),
        Kind::Float64 => (float_prec_bound(53), -307, 308),
        _ => (float_prec_bound(64), -4931, 4932),
    };
    1 + prec_bound + 1 + 1 + exp_strlen_bound(min10, max10)
}

/// gnulib `quote()` — locale quotes ‘x’ under UTF-8, 'x' otherwise.
fn lquote(s: &str) -> String {
    if is_utf8_locale() {
        format!("‘{}’", s)
    } else {
        format!("'{}'", s)
    }
}

/// gnulib `simple_strtoi` — decimal digits only, capped at INT_MAX.
fn simple_strtoi(s: &str) -> Option<(usize, i64)> {
    let b = s.as_bytes();
    let mut i = 0;
    let mut val: i64 = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        val = val.saturating_mul(10).saturating_add((b[i] - b'0') as i64);
        if val > i32::MAX as i64 {
            return None;
        }
        i += 1;
    }
    if i == 0 {
        // no digits: *p = s, *val = 0, return true
        Some((0, 0))
    } else {
        Some((i, val))
    }
}

/// Port of `decode_one_format`: parse one spec at the start of `s`.
/// Returns (spec, bytes consumed). Errors are complete diagnostic
/// strings (without the "od: " prefix), matching od.c messages.
fn decode_one_format(s_orig: &str, s: &[u8]) -> Result<(Spec, usize), String> {
    if s.is_empty() {
        return Err(format!(
            "invalid character '\\0' in type string {}",
            lquote(s_orig)
        ));
    }
    let c = s[0] as char;
    match c {
        'd' | 'o' | 'u' | 'x' => {
            let mut i = 1;
            let size: usize;
            match s.get(i) {
                Some(b'C') => {
                    size = 1;
                    i += 1;
                }
                Some(b'S') => {
                    size = 2;
                    i += 1;
                }
                Some(b'I') => {
                    size = 4;
                    i += 1;
                }
                Some(b'L') => {
                    size = 8;
                    i += 1;
                }
                _ => {
                    let rest = std::str::from_utf8(&s[i..]).unwrap_or("");
                    match simple_strtoi(rest) {
                        None => {
                            return Err(format!("invalid type string {}", lquote(s_orig)));
                        }
                        Some((nd, val)) => {
                            if nd == 0 {
                                size = 4; // sizeof(int)
                            } else {
                                let sz = val as usize;
                                if sz > 8 || !matches!(sz, 1 | 2 | 4 | 8) {
                                    return Err(format!(
                                        "invalid type string {};\nthis system doesn't provide a {}-byte integral type",
                                        lquote(s_orig),
                                        sz
                                    ));
                                }
                                size = sz;
                                i += nd;
                            }
                        }
                    }
                }
            }
            let kind = match c {
                'd' => Kind::SignedDec,
                'o' => Kind::Octal,
                'u' => Kind::UnsignedDec,
                _ => Kind::Hex,
            };
            let fw = match kind {
                Kind::SignedDec => SDEC_DIG[size],
                Kind::Octal => OCT_DIG[size],
                Kind::UnsignedDec => UDEC_DIG[size],
                _ => HEX_DIG[size],
            };
            let mut spec = Spec {
                kind,
                size,
                field_width: fw,
                z: false,
                pad_width: 0,
            };
            if s.get(i) == Some(&b'z') {
                spec.z = true;
                i += 1;
            }
            Ok((spec, i))
        }
        'f' => {
            let mut i = 1;
            let size: usize;
            match s.get(i) {
                Some(b'F') => {
                    size = 4;
                    i += 1;
                }
                Some(b'D') => {
                    size = 8;
                    i += 1;
                }
                Some(b'L') => {
                    size = 16;
                    i += 1;
                }
                _ => {
                    let rest = std::str::from_utf8(&s[i..]).unwrap_or("");
                    match simple_strtoi(rest) {
                        None => {
                            return Err(format!("invalid type string {}", lquote(s_orig)));
                        }
                        Some((nd, val)) => {
                            if nd == 0 {
                                size = 8; // sizeof(double)
                            } else {
                                let sz = val as usize;
                                if !matches!(sz, 4 | 8 | 16) {
                                    return Err(format!(
                                        "invalid type string {};\nthis system doesn't provide a {}-byte floating point type",
                                        lquote(s_orig),
                                        sz
                                    ));
                                }
                                size = sz;
                                i += nd;
                            }
                        }
                    }
                }
            }
            let kind = match size {
                4 => Kind::Float32,
                8 => Kind::Float64,
                _ => Kind::FloatLongDouble,
            };
            let mut spec = Spec {
                kind,
                size,
                field_width: float_field_width(kind),
                z: false,
                pad_width: 0,
            };
            if s.get(i) == Some(&b'z') {
                spec.z = true;
                i += 1;
            }
            Ok((spec, i))
        }
        'a' => Ok((
            Spec {
                kind: Kind::NamedChar,
                size: 1,
                field_width: 3,
                z: false,
                pad_width: 0,
            },
            1,
        )),
        'c' => Ok((
            Spec {
                kind: Kind::Char,
                size: 1,
                field_width: 3,
                z: false,
                pad_width: 0,
            },
            1,
        )),
        _ => Err(format!(
            "invalid character '{}' in type string {}",
            c,
            lquote(s_orig)
        )),
    }
}

/// `decode_format_string`: decode a whole `-t` argument into specs.
pub fn decode_format_string(s: &str) -> Result<Vec<Spec>, String> {
    let mut specs = Vec::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let (spec, used) = decode_one_format(s, &b[i..])?;
        specs.push(spec);
        i += used;
    }
    Ok(specs)
}

/// `get_lcm`: least common multiple of spec datum sizes.
pub fn get_lcm(specs: &[Spec]) -> usize {
    fn gcd(a: usize, b: usize) -> usize {
        if b == 0 {
            a
        } else {
            gcd(b, a % b)
        }
    }
    specs
        .iter()
        .fold(1usize, |acc, s| acc / gcd(acc, s.size) * s.size)
}

/// `width_bytes` lookup — the byte size of each spec kind's datum.
pub fn datum_width(spec: &Spec) -> usize {
    spec.size
}

/// Compute `bytes_per_block` and per-spec `pad_width`, mirroring main():
/// `width_specified` requires desired % lcm == 0 (else warning + lcm);
/// otherwise smallest multiple of lcm that is >= 16.
/// Returns (bytes_per_block, warning_message_or_none).
pub fn compute_block(specs: &mut [Spec], desired_width: Option<u64>) -> (usize, Option<String>) {
    let lcm = get_lcm(specs);
    let (bpb, warn) = match desired_width {
        Some(w) => {
            if w != 0 && (w as usize) % lcm == 0 {
                (w as usize, None)
            } else {
                (
                    lcm,
                    Some(format!(
                        "warning: invalid width {}; using {} instead",
                        w, lcm
                    )),
                )
            }
        }
        None => {
            if lcm < 16 {
                (lcm * (16 / lcm), None)
            } else {
                (lcm, None)
            }
        }
    };
    // padding: width_per_block = max((field_width+1)*fields); pad = wpb - fw*fields
    let mut width_per_block: i64 = 0;
    for s in specs.iter() {
        let fields = (bpb / datum_width(s)) as i64;
        let bw = (s.field_width + 1) * fields;
        if width_per_block < bw {
            width_per_block = bw;
        }
    }
    for s in specs.iter_mut() {
        let fields = (bpb / datum_width(s)) as i64;
        s.pad_width = width_per_block - s.field_width * fields;
    }
    (bpb, warn)
}

/// Address formatting mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Addr {
    /// format_address_none
    None,
    /// format_address_std: base + zero-pad to `pad` digits
    Std { base: u32, pad: usize },
    /// format_address_paren: "(addr)" using std inside
    Paren { base: u32, pad: usize },
    /// format_address_label: "addr (pseudo)"
    Label {
        base: u32,
        pad: usize,
        pseudo_offset: u64,
    },
}

fn fmt_addr_std(mut address: u64, base: u32, pad: usize, out: &mut Vec<u8>) {
    // build digits backward
    let mut digits = Vec::new();
    loop {
        let d = (address % base as u64) as u8;
        digits.push(if d < 10 { b'0' + d } else { b'a' + d - 10 });
        address /= base as u64;
        if address == 0 {
            break;
        }
    }
    while digits.len() < pad {
        digits.push(b'0');
    }
    for &d in digits.iter().rev() {
        out.push(d);
    }
}

fn fmt_addr_paren(address: u64, base: u32, pad: usize, out: &mut Vec<u8>) {
    out.push(b'(');
    fmt_addr_std(address, base, pad, out);
    out.push(b')');
}

/// `format_address(address, c)` — c is the trailing char ('\0' mid-line,
/// '\n' at end, ' ' for strings mode).
fn format_address(addr: u64, c: u8, mode: &Addr, out: &mut Vec<u8>) {
    match *mode {
        Addr::None => {}
        Addr::Std { base, pad } => {
            fmt_addr_std(addr, base, pad, out);
            if c != 0 {
                out.push(c);
            }
        }
        Addr::Paren { base, pad } => {
            fmt_addr_paren(addr, base, pad, out);
            if c != 0 {
                out.push(c);
            }
        }
        Addr::Label {
            base,
            pad,
            pseudo_offset,
        } => {
            fmt_addr_std(addr, base, pad, out);
            out.push(b' ');
            fmt_addr_paren(addr.wrapping_add(pseudo_offset), base, pad, out);
            if c != 0 {
                out.push(c);
            }
        }
    }
}

// ------------------------------------------------------------------
// Value extraction and field printing
// ------------------------------------------------------------------

fn read_datum(block: &[u8], byte_off: usize, size: usize, swap: bool) -> u64 {
    let mut buf = [0u8; 8];
    for (i, dst) in buf.iter_mut().take(size).enumerate() {
        let src = if swap { size - 1 - i } else { i };
        *dst = block[byte_off + src];
    }
    u64::from_le_bytes(buf)
}

fn read_datum_signed(block: &[u8], byte_off: usize, size: usize, swap: bool) -> i64 {
    let v = read_datum(block, byte_off, size, swap);
    let bits = size * 8;
    if bits < 64 && (v >> (bits - 1)) & 1 == 1 {
        (v as i64) - (1i64 << bits)
    } else {
        v as i64
    }
}

/// C `isprint` for a byte under any locale od supports: 0x20..=0x7e.
fn is_print(c: u8) -> bool {
    (0x20..=0x7e).contains(&c)
}

/// C `%.*g` semantics with precision `prec` (P = max(prec,1)): e-style
/// when X < -4 or X >= P, f-style otherwise, trailing zeros stripped.
fn fmt_g(v: f64, prec: usize, upper: bool) -> String {
    let p = prec.max(1);
    if v == 0.0 {
        return "0".to_string();
    }
    // exponent X as %e with precision P-1 would produce
    let es = fmt_e(v, p - 1, false);
    let x: i32 = es[es.find('e').unwrap() + 1..].parse().unwrap_or(0);
    let mut s = if x < -4 || x >= p as i32 {
        strip_zeros_e(&fmt_e(v, p - 1, upper))
    } else {
        let fp = (p as i32 - 1 - x).max(0) as usize;
        strip_zeros_f(&format!("{:.*}", fp, v))
    };
    if upper {
        s = s.to_uppercase();
    }
    s
}

fn fmt_e(v: f64, prec: usize, upper: bool) -> String {
    let s = format!("{:.*e}", prec, v);
    if let Some(epos) = s.find('e') {
        let mant = &s[..epos];
        let exp: i32 = s[epos + 1..].parse().unwrap_or(0);
        let esign = if exp < 0 { '-' } else { '+' };
        let e = format!("{}{:02}", esign, exp.abs());
        let c = if upper { 'E' } else { 'e' };
        format!("{}{}{}", mant, c, e)
    } else {
        s
    }
}

fn strip_zeros_e(s: &str) -> String {
    if let Some(epos) = s.find(['e', 'E']) {
        let (m, e) = s.split_at(epos);
        let mut m = m.to_string();
        if m.contains('.') {
            while m.ends_with('0') {
                m.pop();
            }
            if m.ends_with('.') {
                m.pop();
            }
        }
        format!("{}{}", m, e)
    } else {
        s.to_string()
    }
}

fn strip_zeros_f(s: &str) -> String {
    let mut t = s.to_string();
    if t.contains('.') {
        while t.ends_with('0') {
            t.pop();
        }
        if t.ends_with('.') {
            t.pop();
        }
    }
    t
}

/// ftoastr for float (promoted to double for formatting, but the
/// round-trip check is at float precision).
fn ftoastr_f32(v: f32) -> String {
    let dv = v as f64;
    if dv.is_nan() {
        return if dv.is_sign_negative() { "-nan" } else { "nan" }.to_string();
    }
    if dv.is_infinite() {
        return if dv.is_sign_negative() { "-inf" } else { "inf" }.to_string();
    }
    let start = if dv.abs() < f32::MIN_POSITIVE as f64 {
        1
    } else {
        6 // FLT_DIG
    };
    for prec in start..=9 {
        let s = fmt_g(dv, prec, false);
        if s.parse::<f32>().map(|p| p == v).unwrap_or(false) || prec == 9 {
            return s;
        }
    }
    unreachable!()
}

/// dtoastr for double: prec starts at DBL_DIG=15 (1 for subnormal/zero),
/// bound _GL_DBL_PREC_BOUND=17.
fn dtoastr(v: f64) -> String {
    if v.is_nan() {
        return if v.is_sign_negative() { "-nan" } else { "nan" }.to_string();
    }
    if v.is_infinite() {
        return if v.is_sign_negative() { "-inf" } else { "inf" }.to_string();
    }
    let start = if v.abs() < f64::MIN_POSITIVE { 1 } else { 15 };
    for prec in start..=17 {
        let s = fmt_g(v, prec, false);
        if s.parse::<f64>().map(|p| p == v).unwrap_or(false) || prec == 17 {
            return s;
        }
    }
    unreachable!()
}

/// Minimal bignum (little-endian u64 limbs) for exact 80-bit
/// long-double → decimal conversion.
#[derive(Clone)]
struct Big {
    d: Vec<u64>,
}

impl Big {
    fn zero() -> Self {
        Big { d: Vec::new() }
    }
    fn from_u64(v: u64) -> Self {
        if v == 0 {
            Big::zero()
        } else {
            Big { d: vec![v] }
        }
    }
    fn norm(&mut self) {
        while self.d.last() == Some(&0) {
            self.d.pop();
        }
    }
    /// multiply by small m (< 2^64)
    fn mul_u64(&mut self, m: u64) {
        if m == 0 || self.d.is_empty() {
            self.d.clear();
            return;
        }
        let mut carry: u128 = 0;
        for limb in self.d.iter_mut() {
            let t = (*limb as u128) * (m as u128) + carry;
            *limb = t as u64;
            carry = t >> 64;
        }
        while carry > 0 {
            self.d.push(carry as u64);
            carry >>= 64;
        }
    }
    fn shl(&mut self, bits: usize) {
        if self.d.is_empty() || bits == 0 {
            return;
        }
        let limbs = bits / 64;
        let rem = bits % 64;
        if limbs > 0 {
            let mut nd = vec![0u64; limbs];
            nd.extend_from_slice(&self.d);
            self.d = nd;
        }
        if rem > 0 {
            let mut carry = 0u64;
            for limb in self.d.iter_mut() {
                let v = (*limb << rem) | carry;
                carry = *limb >> (64 - rem);
                *limb = v;
            }
            if carry > 0 {
                self.d.push(carry);
            }
        }
    }
    /// divide by small d, return remainder
    fn div_rem_u64(&mut self, d: u64) -> u64 {
        let mut rem: u128 = 0;
        for i in (0..self.d.len()).rev() {
            let cur = (rem << 64) | self.d[i] as u128;
            self.d[i] = (cur / d as u128) as u64;
            rem = cur % d as u128;
        }
        self.norm();
        rem as u64
    }
    /// multiply by small m (< 2^64) then add small a
    fn mul_add_u64(&mut self, m: u64, a: u64) {
        self.mul_u64(m);
        if a != 0 {
            let mut carry = a as u128;
            let mut i = 0;
            while carry > 0 {
                if i == self.d.len() {
                    self.d.push(0);
                }
                let t = self.d[i] as u128 + carry;
                self.d[i] = t as u64;
                carry = t >> 64;
                i += 1;
            }
        }
    }
    /// schoolbook multiply
    fn mul(&self, o: &Big) -> Big {
        if self.d.is_empty() || o.d.is_empty() {
            return Big::zero();
        }
        let mut r = vec![0u64; self.d.len() + o.d.len()];
        for (i, &ai) in self.d.iter().enumerate() {
            let mut carry: u128 = 0;
            for (j, &bj) in o.d.iter().enumerate() {
                let t = r[i + j] as u128 + (ai as u128) * (bj as u128) + carry;
                r[i + j] = t as u64;
                carry = t >> 64;
            }
            let mut k = i + o.d.len();
            while carry > 0 {
                let t = r[k] as u128 + carry;
                r[k] = t as u64;
                carry = t >> 64;
                k += 1;
            }
        }
        let mut b = Big { d: r };
        b.norm();
        b
    }
    /// self - o, requires self >= o
    fn sub(&self, o: &Big) -> Big {
        let mut r = vec![0u64; self.d.len().max(o.d.len())];
        let mut borrow: i128 = 0;
        for (i, ri) in r.iter_mut().enumerate() {
            let av = *self.d.get(i).unwrap_or(&0) as i128;
            let bv = *o.d.get(i).unwrap_or(&0) as i128;
            let mut t = av - bv - borrow;
            if t < 0 {
                t += 1i128 << 64;
                borrow = 1;
            } else {
                borrow = 0;
            }
            *ri = t as u64;
        }
        let mut b = Big { d: r };
        b.norm();
        b
    }
    fn cmp_big(&self, o: &Big) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        if self.d.len() != o.d.len() {
            return self.d.len().cmp(&o.d.len());
        }
        for i in (0..self.d.len()).rev() {
            if self.d[i] != o.d[i] {
                return self.d[i].cmp(&o.d[i]);
            }
        }
        Ordering::Equal
    }
    /// 10^n as Big
    fn pow10(n: usize) -> Big {
        let mut a = Big::from_u64(1);
        const C10: u64 = 10_000_000_000_000_000_000; // 10^19
        let mut rem = n;
        while rem >= 19 {
            a.mul_u64(C10);
            rem -= 19;
        }
        let mut m = 1u64;
        for _ in 0..rem {
            m *= 10;
        }
        a.mul_u64(m);
        a
    }
    /// 2^n as Big
    fn pow2(n: usize) -> Big {
        let mut a = Big::from_u64(1);
        a.shl(n);
        a
    }
    /// exact decimal digit string (no leading zeros; "0" for zero)
    fn to_decimal(&self) -> String {
        if self.d.is_empty() {
            return "0".to_string();
        }
        let mut a = self.clone();
        const BASE: u64 = 10_000_000_000_000_000_000; // 10^19
        let mut parts: Vec<u64> = Vec::new();
        while !a.d.is_empty() {
            parts.push(a.div_rem_u64(BASE));
        }
        let mut s = parts.pop().unwrap().to_string();
        while let Some(p) = parts.pop() {
            s.push_str(&format!("{:019}", p));
        }
        s
    }
}

/// 80-bit extended components.
struct LdParts {
    neg: bool,
    /// significand (64-bit, explicit integer bit at bit 63)
    sig: u64,
    /// exponent field (0..=0x7fff)
    exp: u16,
}

fn read_ld_parts(block: &[u8], off: usize, swap: bool) -> LdParts {
    let mut b = [0u8; 16];
    for i in 0..16 {
        b[i] = block[off + if swap { 15 - i } else { i }];
    }
    let sig = u64::from_le_bytes(b[0..8].try_into().unwrap());
    let se = u16::from_le_bytes([b[8], b[9]]);
    LdParts {
        neg: (se >> 15) & 1 == 1,
        sig,
        exp: se & 0x7fff,
    }
}

/// Effective significand for value computation. For exp==0 (denormal
/// range) glibc/the x87 uses only the 63-bit fraction; a pseudo-denormal
/// (integer bit set, fraction zero) behaves as 2^63.
fn ld_eff_sig(parts: &LdParts) -> u64 {
    if parts.exp == 0 {
        let f = parts.sig & 0x7fff_ffff_ffff_ffff;
        if f == 0 && parts.sig != 0 {
            0x8000_0000_0000_0000
        } else {
            f
        }
    } else {
        parts.sig
    }
}

/// True IEEE denormal (what glibc fpclassify reports as FP_SUBNORMAL):
/// exp==0, nonzero, integer bit clear.
fn ld_is_denormal(parts: &LdParts) -> bool {
    parts.exp == 0 && parts.sig != 0 && parts.sig >> 63 == 0
}

/// For a finite nonzero 80-bit value, return (digits, e10) such that
/// value = D[0].D[1..] * 10^e10 exactly (finite decimal expansion).
fn ld_decimal(parts: &LdParts) -> (String, i32) {
    // value = sig * 2^(exp-16383-63) = A * 10^B
    // denormals (exp==0) have no explicit integer bit: bias is -16382.
    let sig = ld_eff_sig(parts);
    let e2 = if parts.exp == 0 {
        -16382 - 63
    } else {
        parts.exp as i32 - 16383 - 63
    };
    let mut a;
    let b10: i32 = if e2 >= 0 {
        a = Big::from_u64(sig);
        a.shl(e2 as usize);
        0
    } else {
        // sig * 2^e2 = sig * 5^(-e2) * 10^e2
        a = Big::from_u64(sig);
        let k = (-e2) as usize;
        const C5: u64 = 7_450_580_596_923_828_125; // 5^27
        let mut rem = k;
        while rem >= 27 {
            a.mul_u64(C5);
            rem -= 27;
        }
        let mut m = 1u64;
        for _ in 0..rem {
            m *= 5;
        }
        a.mul_u64(m);
        e2
    };
    let digits = a.to_decimal();
    // value = digits_int * 10^b10 ; digits_int has len L →
    // value = 0.digits * 10^(L + b10) → first-digit exponent e10 = L-1+b10
    let l = digits.len() as i32;
    (digits, l - 1 + b10)
}

/// Round the digit string to `prec` significant digits (round-half-even
/// on the exact finite expansion). Returns (digits, e10).
fn round_digits(digits: &str, prec: usize, e10: i32) -> (String, i32) {
    let p = prec.max(1);
    let db = digits.as_bytes();
    if db.len() <= p {
        return (digits.to_string(), e10);
    }
    let mut out: Vec<u8> = db[..p].to_vec();
    let round_digit = db[p];
    let sticky = db[p + 1..].iter().any(|&c| c != b'0');
    let mut round_up = false;
    if round_digit > b'5' {
        round_up = true;
    } else if round_digit == b'5' {
        if sticky {
            round_up = true;
        } else {
            round_up = (out[p - 1] - b'0') % 2 == 1;
        }
    }
    if round_up {
        let mut i = p;
        loop {
            if i == 0 {
                out.insert(0, b'1');
                return (String::from_utf8(out).unwrap(), e10 + 1);
            }
            i -= 1;
            if out[i] == b'9' {
                out[i] = b'0';
            } else {
                out[i] += 1;
                break;
            }
        }
    }
    (String::from_utf8(out).unwrap(), e10)
}

/// Does the canonical `%.*g` output `s` for `parts` parse back to the
/// same 80-bit value under round-to-nearest, ties-to-even?
/// Exact rational comparison with bignums.
fn ld_str_roundtrips(s: &str, parts: &LdParts) -> bool {
    // Pseudo-denormals (exp==0, integer bit set, nonzero fraction) are
    // "unsupported" to the x87: strtold() returns the canonical denormal
    // encoding and `==` compares unordered, so the C round-trip check
    // never succeeds and ftoastr always falls through to PREC_BOUND.
    if parts.exp == 0 && parts.sig >> 63 == 1 && parts.sig & 0x7fff_ffff_ffff_ffff != 0 {
        return false;
    }
    let b = s.as_bytes();
    let mut i = 0usize;
    if i < b.len() && b[i] == b'-' {
        i += 1;
    }
    let mut ad = Big::from_u64(0);
    let mut frac: i64 = 0;
    let mut seen_pt = false;
    while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'.') {
        if b[i] == b'.' {
            seen_pt = true;
        } else {
            ad.mul_add_u64(10, (b[i] - b'0') as u64);
            if seen_pt {
                frac += 1;
            }
        }
        i += 1;
    }
    let mut e10v: i64 = 0;
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        i += 1;
        let mut eneg = false;
        if i < b.len() && (b[i] == b'-' || b[i] == b'+') {
            eneg = b[i] == b'-';
            i += 1;
        }
        while i < b.len() && b[i].is_ascii_digit() {
            e10v = e10v * 10 + (b[i] - b'0') as i64;
            i += 1;
        }
        if eneg {
            e10v = -e10v;
        }
    }
    let fv = e10v - frac;
    // V = ad * 10^fv = Nv/Dv
    let (nv, dv) = if fv >= 0 {
        (ad.mul(&Big::pow10(fv as usize)), Big::from_u64(1))
    } else {
        (ad, Big::pow10((-fv) as usize))
    };
    // x = sig * 2^e2x = Nx/Dx ; ulp = 2^e2x
    let sig = ld_eff_sig(parts);
    let e2x: i64 = if parts.exp == 0 {
        -16445
    } else {
        parts.exp as i64 - 16383 - 63
    };
    let (nx, dx) = if e2x >= 0 {
        let mut n = Big::from_u64(sig);
        n.shl(e2x as usize);
        (n, Big::from_u64(1))
    } else {
        (Big::from_u64(sig), Big::pow2((-e2x) as usize))
    };
    // |V-x| vs ulp/2 = 2^(e2x-1) = U_num/U_den
    let (u_num, u_den) = if e2x > 0 {
        (Big::pow2((e2x - 1) as usize), Big::from_u64(1))
    } else {
        (Big::from_u64(1), Big::pow2((1 - e2x) as usize))
    };
    // |V-x| = |Nv*Dx - Nx*Dv| / (Dv*Dx)
    let t1 = nv.mul(&dx);
    let t2 = nx.mul(&dv);
    let diff = if t1.cmp_big(&t2) != std::cmp::Ordering::Less {
        t1.sub(&t2)
    } else {
        t2.sub(&t1)
    };
    // lhs = diff * U_den ; rhs = U_num * Dv * Dx
    let lhs = diff.mul(&u_den);
    let rhs = u_num.mul(&dv).mul(&dx);
    match lhs.cmp_big(&rhs) {
        std::cmp::Ordering::Less => true,
        std::cmp::Ordering::Greater => false,
        std::cmp::Ordering::Equal => sig & 1 == 0, // tie → even
    }
}

/// Format an 80-bit value with C `%.*g` semantics at precision `prec`.
fn fmt_g_ld(parts: &LdParts, prec: usize) -> String {
    let p = prec.max(1);
    // 80-bit decode rules (as glibc fpclassify): exp==0x7fff is inf only
    // for sig==0x8000000000000000, else nan; exp!=0 with integer bit 0 is
    // an unnormal and also classifies as nan.
    if parts.exp == 0x7fff || (parts.exp != 0 && parts.sig >> 63 == 0) {
        let inf = parts.exp == 0x7fff && parts.sig == 0x8000_0000_0000_0000;
        let s = if inf { "inf" } else { "nan" };
        return if parts.neg {
            format!("-{}", s)
        } else {
            s.to_string()
        };
    }
    if parts.exp == 0 && parts.sig == 0 {
        return if parts.neg { "-0" } else { "0" }.to_string();
    }
    let (digits, e10) = ld_decimal(parts);
    let (d2, e2) = round_digits(&digits, p, e10);
    let d2t = d2.trim_end_matches('0');
    let d2 = if d2t.is_empty() { "0" } else { d2t };
    let e = e2;
    let mut s = if e < -4 || e >= p as i32 {
        let mut m = String::new();
        m.push(d2.as_bytes()[0] as char);
        if d2.len() > 1 {
            m.push('.');
            m.push_str(&d2[1..]);
        }
        let esign = if e < 0 { '-' } else { '+' };
        format!("{}e{}{:02}", m, esign, e.abs())
    } else {
        let point = e + 1;
        let mut m = String::new();
        if point <= 0 {
            m.push_str("0.");
            for _ in 0..(-point) {
                m.push('0');
            }
            m.push_str(d2);
        } else if point as usize >= d2.len() {
            m.push_str(d2);
            for _ in 0..(point as usize - d2.len()) {
                m.push('0');
            }
        } else {
            m.push_str(&d2[..point as usize]);
            m.push('.');
            m.push_str(&d2[point as usize..]);
        }
        m
    };
    if parts.neg {
        s.insert(0, '-');
    }
    s
}

/// ldtoastr: gnulib ftoastr mode-0 — precision starts at LDBL_DIG=18
/// (1 for zero/denormal) and rises until the string round-trips through
/// strtold, bounded by _GL_LDBL_PREC_BOUND=21.
fn ldtoastr(block: &[u8], off: usize, swap: bool) -> String {
    let parts = read_ld_parts(block, off, swap);
    let special = parts.exp == 0x7fff
        || (parts.exp == 0 && parts.sig == 0)
        || (parts.exp != 0 && parts.sig >> 63 == 0);
    if special {
        return fmt_g_ld(&parts, if parts.exp == 0 { 1 } else { 18 });
    }
    let start = if ld_is_denormal(&parts) { 1 } else { 18 };
    for prec in start..=21 {
        let s = fmt_g_ld(&parts, prec);
        if prec == 21 || ld_str_roundtrips(&s, &parts) {
            return s;
        }
    }
    unreachable!()
}

/// Render one field's text (without width padding).
fn field_text(spec: &Spec, block: &[u8], byte_off: usize, swap: bool) -> String {
    match spec.kind {
        Kind::SignedDec => {
            let v = read_datum_signed(block, byte_off, spec.size, swap);
            v.to_string()
        }
        Kind::UnsignedDec => {
            let v = read_datum(block, byte_off, spec.size, swap);
            v.to_string()
        }
        Kind::Octal => {
            let v = read_datum(block, byte_off, spec.size, swap);
            format!("{:0width$o}", v, width = spec.field_width as usize)
        }
        Kind::Hex => {
            let v = read_datum(block, byte_off, spec.size, swap);
            format!("{:0width$x}", v, width = spec.field_width as usize)
        }
        Kind::NamedChar => {
            let c = block[byte_off] & 0x7f;
            if c == 127 {
                "del".to_string()
            } else if c <= 0x20 {
                CHARNAME[c as usize].to_string()
            } else {
                (c as char).to_string()
            }
        }
        Kind::Char => {
            let c = block[byte_off];
            match c {
                0 => "\\0".to_string(),
                0x07 => "\\a".to_string(),
                0x08 => "\\b".to_string(),
                0x0c => "\\f".to_string(),
                b'\n' => "\\n".to_string(),
                b'\r' => "\\r".to_string(),
                b'\t' => "\\t".to_string(),
                0x0b => "\\v".to_string(),
                _ => {
                    if is_print(c) {
                        (c as char).to_string()
                    } else {
                        format!("{:03o}", c)
                    }
                }
            }
        }
        Kind::Float32 => {
            let bits = u32::from_le_bytes(block[byte_off..byte_off + 4].try_into().unwrap());
            let v = if swap {
                f32::from_bits(bits.swap_bytes())
            } else {
                f32::from_bits(bits)
            };
            ftoastr_f32(v)
        }
        Kind::Float64 => {
            let mut b = [0u8; 8];
            for i in 0..8 {
                b[i] = block[byte_off + if swap { 7 - i } else { i }];
            }
            dtoastr(f64::from_le_bytes(b))
        }
        Kind::FloatLongDouble => ldtoastr(block, byte_off, swap),
    }
}

/// `dump_hexl_mode_trailer`: "  >" + printable chars + "<".
fn hexl_trailer(n_bytes: usize, block: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(b"  >");
    for &c in block.iter().take(n_bytes) {
        out.push(if is_print(c) { c } else { b'.' });
    }
    out.push(b'<');
}

/// `write_block`: one output line-group for `n_bytes` real bytes of
/// `curr` (already zero-padded to the lcm multiple).
#[allow(clippy::too_many_arguments)]
fn write_block(
    offset: u64,
    n_bytes: usize,
    curr: &[u8],
    specs: &[Spec],
    bpb: usize,
    addr: &Addr,
    dups: bool,
    swap: bool,
    state: &mut DumpState,
    out: &mut Vec<u8>,
) {
    if dups
        && !state.first
        && n_bytes == bpb
        && state.prev_block.len() == bpb
        && state.prev_block[..bpb] == curr[..bpb]
    {
        if state.prev_pair_equal {
            // nothing
        } else {
            out.extend_from_slice(b"*\n");
            state.prev_pair_equal = true;
        }
    } else {
        state.prev_pair_equal = false;
        for (si, spec) in specs.iter().enumerate() {
            let dw = datum_width(spec);
            let fields_per_block = bpb / dw;
            let blank_fields = (bpb - n_bytes) / dw;
            if si == 0 {
                format_address(offset, 0, addr, out);
            } else {
                // address_pad_len spaces — pad depends on mode; C uses
                // address_pad_len which is 7 (d/o) or 6 (x) or 0 (n)
                let pad = match addr {
                    Addr::Std { pad, .. } | Addr::Paren { pad, .. } | Addr::Label { pad, .. } => {
                        *pad
                    }
                    Addr::None => 0,
                };
                out.extend(std::iter::repeat(b' ').take(pad));
            }
            // PRINT_FIELDS loop: i from fields down to blank+1
            let fields = fields_per_block as i64;
            let blank = blank_fields as i64;
            let mut pad_remaining = spec.pad_width;
            let mut datum = 0usize;
            let mut i = fields;
            while blank < i {
                let next_pad = spec.pad_width * (i - 1) / fields;
                let adjusted_width = pad_remaining - next_pad + spec.field_width;
                let text = field_text(spec, curr, datum * dw, swap);
                // right-justify to adjusted_width (minimum width)
                let w = adjusted_width.max(0) as usize;
                if text.len() < w {
                    out.extend(std::iter::repeat(b' ').take(w - text.len()));
                }
                out.extend_from_slice(text.as_bytes());
                pad_remaining = next_pad;
                datum += 1;
                i -= 1;
            }
            if spec.z {
                // space-pad to full line width, then trailer
                let pad_width_z = spec.pad_width * blank_fields as i64 / fields_per_block as i64;
                let spaces = blank_fields * spec.field_width as usize + pad_width_z.max(0) as usize;
                out.extend(std::iter::repeat(b' ').take(spaces));
                hexl_trailer(n_bytes, curr, out);
            }
            out.push(b'\n');
        }
    }
    state.first = false;
    // remember this block for the next comparison (only meaningful
    // when it was a full block)
    if n_bytes == bpb {
        state.prev_block.clear();
        state.prev_block.extend_from_slice(&curr[..bpb]);
    }
}

#[derive(Default)]
pub struct DumpState {
    first: bool,
    prev_pair_equal: bool,
    /// Last full block emitted, for `*` duplicate suppression across
    /// `dump_chunk` calls (matches the C `prev_block` static).
    prev_block: Vec<u8>,
}

impl DumpState {
    pub fn new() -> Self {
        Self {
            first: true,
            prev_pair_equal: false,
            prev_block: Vec::new(),
        }
    }
}

/// `dump()`: format `data` (already skip/limit applied by caller as the
/// slice starting at absolute offset `offset0`) into `out`.
/// `limit_end` is absolute end offset for strings mode.
#[allow(clippy::too_many_arguments)]
pub fn dump_chunk(
    data: &[u8],
    offset0: u64,
    specs: &[Spec],
    bpb: usize,
    addr: &Addr,
    dups: bool,
    swap: bool,
    state: &mut DumpState,
    out: &mut Vec<u8>,
) {
    let lcm = get_lcm(specs);
    let mut pos = 0usize;
    let mut offset = offset0;
    // full blocks
    while pos + bpb <= data.len() {
        // zero-pad not needed for full blocks
        write_block(
            offset,
            bpb,
            &data[pos..pos + bpb],
            specs,
            bpb,
            addr,
            dups,
            swap,
            state,
            out,
        );
        pos += bpb;
        offset += bpb as u64;
    }
    // final partial block
    let n = data.len() - pos;
    if n > 0 {
        let padded = lcm * n.div_ceil(lcm);
        let mut buf = vec![0u8; padded];
        buf[..n].copy_from_slice(&data[pos..]);
        write_block(offset, n, &buf, specs, bpb, addr, dups, swap, state, out);
        offset += n as u64;
    }
    format_address(offset, b'\n', addr, out);
}

/// `dump_strings`: -S/--strings mode.
/// `data` is the post-skip stream; `end` is absolute limit offset
/// (usize::MAX for unlimited). Returns output bytes.
pub fn dump_strings(
    data: &[u8],
    offset0: u64,
    min: usize,
    end: Option<u64>,
    addr: &Addr,
    out: &mut Vec<u8>,
) {
    // Faithful port of od.c dump_strings: `pos` indexes data (whose
    // first byte sits at absolute offset `base`); `address` = base+pos.
    let mut pos = 0usize;
    let base = offset0;
    'tryline: loop {
        // See if the next 'min' chars are all printing chars.
        if let Some(e) = end {
            let address = base + pos as u64;
            if e < min as u64 || e - min as u64 <= address {
                break;
            }
        }
        let mut buf: Vec<u8> = Vec::new();
        let mut i = 0usize;
        while i < min {
            if pos >= data.len() {
                return; // read_char hit EOF: return ok
            }
            let c = data[pos];
            pos += 1;
            if !is_print(c) {
                continue 'tryline;
            }
            buf.push(c);
            i += 1;
        }
        // Found min printables; continue until NUL, non-print, EOF or
        // the byte limit (limit exit still prints the buffer).
        loop {
            let address = base + pos as u64;
            if let Some(e) = end {
                if address >= e {
                    break;
                }
            }
            if pos >= data.len() {
                return;
            }
            let c = data[pos];
            pos += 1;
            if c == 0 {
                break;
            }
            if !is_print(c) {
                continue 'tryline;
            }
            buf.push(c);
        }
        // print: address - i - 1 (the -1 accounts for the terminator,
        // present or not, exactly like the C code)
        let str_len = buf.len();
        let str_addr = base + pos as u64 - str_len as u64 - 1;
        format_address(str_addr, b' ', addr, out);
        for &c in &buf {
            match c {
                0x07 => out.extend_from_slice(b"\\a"),
                0x08 => out.extend_from_slice(b"\\b"),
                0x0c => out.extend_from_slice(b"\\f"),
                b'\n' => out.extend_from_slice(b"\\n"),
                b'\r' => out.extend_from_slice(b"\\r"),
                b'\t' => out.extend_from_slice(b"\\t"),
                0x0b => out.extend_from_slice(b"\\v"),
                _ => out.push(c),
            }
        }
        out.push(b'\n');
    }
    // C does NOT print a final address line in strings mode.
}

/// Whole-file convenience: decode specs text, compute layout, dump.
pub fn dump(
    data: &[u8],
    offset0: u64,
    specs: &[Spec],
    bpb: usize,
    addr: &Addr,
    dups: bool,
    swap: bool,
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut state = DumpState::new();
    dump_chunk(
        data, offset0, specs, bpb, addr, dups, swap, &mut state, &mut out,
    );
    out
}

// ------------------------------------------------------------------
// quotearg: faithful port of gnulib quotearg (quotef/quoteaf/quote_locale)
// ------------------------------------------------------------------
// Locale detection (gnulib gettext_quote / MB_CUR_MAX)
// ------------------------------------------------------------------

/// Whether the locale codeset is UTF-8 (single-byte locales get ''
/// quotes and per-byte isprint checks, like MB_CUR_MAX == 1).
pub fn is_utf8_locale() -> bool {
    static UTF8: OnceLock<bool> = OnceLock::new();
    *UTF8.get_or_init(|| {
        // gnulib resolves the codeset via setlocale(LC_ALL, "") +
        // nl_langinfo(CODESET); locale names like "en_IN" carry no
        // codeset suffix yet resolve to UTF-8 through the locale
        // archive, so ask `locale charmap` when available and fall
        // back to the environment otherwise.
        if let Ok(out) = std::process::Command::new("locale")
            .arg("charmap")
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
        {
            if out.status.success() {
                let cs = String::from_utf8_lossy(&out.stdout).to_ascii_uppercase();
                let cs = cs.trim();
                if cs.contains("UTF-8") || cs.contains("UTF8") {
                    return true;
                }
                if !cs.is_empty() {
                    return false;
                }
            }
        }
        for var in ["LC_ALL", "LC_CTYPE", "LANG"] {
            if let Ok(v) = std::env::var(var) {
                if v.is_empty() {
                    continue;
                }
                let u = v.to_ascii_uppercase();
                return u.contains("UTF-8") || u.contains("UTF8");
            }
        }
        false
    })
}

fn unibyte_locale() -> bool {
    !is_utf8_locale()
}

// ------------------------------------------------------------------
// quotearg: faithful port of quotearg_buffer_restyled for the styles
// pathchk needs (shell_escape+colon, shell_escape_always, locale).
// ------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum QStyle {
    /// Resolved shell_always_quoting_style (all shell styles resolve
    /// to this inside quotearg_buffer_restyled).
    ShellAlways,
    /// c_quoting_style (single-quote restyle).
    CQuote,
    /// locale_quoting_style.
    Locale,
}

struct QState {
    out: Vec<u8>,
    elide: bool,
    style: QStyle,
    escaping: bool,
    pending_shell_escape_end: bool,
    encountered_single_quote: bool,
    all_compat: bool,
    unibyte: bool,
    qtt_colon: bool,
}

impl QState {
    #[inline]
    fn store(&mut self, c: u8) {
        self.out.push(c);
    }

    /// START_ESC — Err means C `goto force_outer_quoting_style`.
    fn start_esc(&mut self) -> Result<(), ()> {
        if self.elide {
            return Err(());
        }
        self.escaping = true;
        if self.style == QStyle::ShellAlways && !self.pending_shell_escape_end {
            self.store(b'\'');
            self.store(b'$');
            self.store(b'\'');
            self.pending_shell_escape_end = true;
        }
        self.store(b'\\');
        Ok(())
    }

    /// END_ESC — runs before every store_c.
    fn end_esc(&mut self) {
        if self.pending_shell_escape_end && !self.escaping {
            self.store(b'\'');
            self.store(b'\'');
            self.pending_shell_escape_end = false;
        }
    }
}

/// UTF-8 quote marks for locale_quoting_style (gettext_quote fallback).
fn locale_quotes() -> (&'static [u8], &'static [u8]) {
    if is_utf8_locale() {
        ("\u{2018}".as_bytes(), "\u{2019}".as_bytes())
    } else {
        (b"'", b"'")
    }
}

/// scan one char / multibyte sequence: (length, printable)
fn scan_mb(arg: &[u8], i: usize, unibyte: bool) -> (usize, bool) {
    if unibyte {
        let c = arg[i];
        return (1, (0x20..=0x7e).contains(&c));
    }
    let rest = &arg[i..];
    match std::str::from_utf8(rest) {
        Ok(s) => {
            let ch = s.chars().next().unwrap();
            (ch.len_utf8(), is_c32print(ch))
        }
        Err(e) => {
            let v = e.valid_up_to();
            if v > 0 {
                let ch = std::str::from_utf8(&rest[..v])
                    .unwrap()
                    .chars()
                    .next()
                    .unwrap();
                (ch.len_utf8(), is_c32print(ch))
            } else {
                (1, false)
            }
        }
    }
}

/// gnulib c32isprint on glibc/Linux resolves to the system iswprint(3)
/// under the (already set) locale.
fn is_c32print(ch: char) -> bool {
    !ch.is_control()
}

/// Result of one quotearg_buffer_restyled pass: output bytes plus the
/// state variables that persist across C's `goto process_input`
/// re-run (pending_shell_escape_end, encountered_single_quote,
/// all_c_and_shell_quote_compat are declared before the label in
/// coreutils 9.4's quotearg.c and therefore carry over).
#[derive(Default)]
pub struct QResult {
    out: Vec<u8>,
    pending_end: bool,
    all_compat: bool,
    encountered_sq: bool,
}

/// One pass of quotearg_buffer_restyled.
/// `pending0` seeds pending_shell_escape_end (nonzero only on the
/// C-faithful re-run after the single-quote scan pass).
/// Err(()) == C `goto force_outer_quoting_style`.
fn quotearg_pass(
    arg: &[u8],
    elide: bool,
    style: QStyle,
    qtt_colon: bool,
    pending0: bool,
) -> Result<QResult, ()> {
    let n = arg.len();
    let (left_quote, right_quote) = if style == QStyle::Locale {
        locale_quotes()
    } else {
        (&b"'"[..], &b"'"[..])
    };
    // quote_string: c/shell styles use "'" (shell) or "\"" (c);
    // locale uses right_quote.
    let quote_string: &[u8] = match style {
        QStyle::CQuote => b"\"",
        QStyle::Locale => right_quote,
        _ => b"'",
    };
    // is_shell: C `quoting_style == shell_always_quoting_style` after
    // style resolution — true for both ShellAlways and CQuote? No:
    // CQuote is the literal c_quoting_style, not shell_always.
    let is_shell = style == QStyle::ShellAlways;

    let mut q = QState {
        out: Vec::new(),
        elide,
        style,
        escaping: false,
        pending_shell_escape_end: pending0,
        encountered_single_quote: false,
        all_compat: true,
        unibyte: unibyte_locale(),
        qtt_colon,
    };

    // ---- style-resolution switch ----
    match style {
        QStyle::CQuote => {
            if !elide {
                q.store(b'"');
            }
        }
        QStyle::Locale => {
            if !elide {
                for &b in left_quote {
                    q.store(b);
                }
            }
        }
        QStyle::ShellAlways => {
            if !elide {
                q.store(b'\'');
            }
        }
    }

    let mut i = 0usize;
    while i < n {
        q.escaping = false;
        let mut is_right_quote = false;
        // backslash_escapes && style != shell_always && quote_string_len
        // && memeq(arg+i, quote_string)
        if style != QStyle::ShellAlways
            && !quote_string.is_empty()
            && arg[i..].starts_with(quote_string)
        {
            if elide {
                return Err(());
            }
            is_right_quote = true;
        }

        let c = arg[i];
        let mut compat = false;
        let mut esc: Option<u8> = None;
        let mut mb: Option<(usize, bool)> = None;
        let mut pre: Option<&'static [u8]> = None;

        match c {
            0 => {
                q.start_esc()?;
                if style != QStyle::ShellAlways && i + 1 < n && arg[i + 1].is_ascii_digit() {
                    q.store(b'0');
                    q.store(b'0');
                }
                // c = '0' → store_c stores '0' after the escape prefix
                q.end_esc();
                q.store(b'0');
                if !compat {
                    q.all_compat = false;
                }
                i += 1;
                continue;
            }
            b'?' => {
                // trigraph split only for c_quoting_style with
                // QA_SPLIT_TRIGRAPHS — never set for our callers.
                if is_shell && elide {
                    return Err(());
                }
            }
            0x07 => esc = Some(b'a'),
            0x08 => esc = Some(b'b'),
            0x0c => esc = Some(b'f'),
            b'\n' => {
                if is_shell && elide {
                    return Err(());
                }
                esc = Some(b'n');
            }
            b'\r' => {
                if is_shell && elide {
                    return Err(());
                }
                esc = Some(b'r');
            }
            b'\t' => {
                if is_shell && elide {
                    return Err(());
                }
                esc = Some(b't');
            }
            0x0b => esc = Some(b'v'),
            b'\\' => {
                if is_shell {
                    if elide {
                        return Err(());
                    }
                    // goto store_c: raw backslash
                } else {
                    esc = Some(b'\\');
                }
            }
            b'{' | b'}' => {
                if n == 1 {
                    // isolated → falls into #/~ group → i==0 →
                    // space/special group
                    compat = true;
                    if is_shell && elide {
                        return Err(());
                    }
                }
            }
            b'#' | b'~' => {
                if i == 0 {
                    compat = true;
                    if is_shell && elide {
                        return Err(());
                    }
                }
            }
            b' ' => {
                compat = true;
                if is_shell && elide {
                    return Err(());
                }
            }
            b'!' | b'"' | b'$' | b'&' | b'(' | b')' | b'*' | b';' | b'<' | b'=' | b'>' | b'['
            | b'^' | b'`' | b'|' => {
                if is_shell && elide {
                    return Err(());
                }
            }
            b'\'' => {
                q.encountered_single_quote = true;
                compat = true;
                if is_shell {
                    if elide {
                        return Err(());
                    }
                    pre = Some(b"'\\'");
                    q.pending_shell_escape_end = false;
                }
            }
            b'%'
            | b'+'
            | b','
            | b'-'
            | b'.'
            | b'/'
            | b'0'..=b'9'
            | b'A'..=b'Z'
            | b']'
            | b'_'
            | b'a'..=b'z'
            | b':' => {
                compat = true;
            }
            _ => {
                mb = Some(scan_mb(arg, i, q.unibyte));
            }
        }

        if let Some((m, printable)) = mb {
            compat = printable;
            if 1 < m || (!printable) {
                // multibyte sequence or unprintable unibyte char
                let ilim = i + m;
                let mut j = i;
                let mut cc = arg[j];
                loop {
                    if !printable {
                        q.start_esc()?;
                        q.store(b'0' + (cc >> 6));
                        q.store(b'0' + ((cc >> 3) & 7));
                        cc = b'0' + (cc & 7);
                    } else if is_right_quote {
                        q.store(b'\\');
                        is_right_quote = false;
                    }
                    if ilim <= j + 1 {
                        break;
                    }
                    q.end_esc();
                    q.store(cc);
                    j += 1;
                    cc = arg[j];
                }
                q.end_esc();
                q.store(cc);
                if !compat {
                    q.all_compat = false;
                }
                i = j + 1;
                continue;
            }
        }

        // quote_these_too escape: consulted when
        // ((backslash_escapes && style != shell_always) || elide)
        // && quote_these_too && bit(c).  backslash_escapes and
        // quote_string_len are always true for our styles; only ':'
        // is ever flagged.
        if !is_right_quote && (!is_shell || elide) && q.qtt_colon && c == b':' {
            q.start_esc()?;
            q.end_esc();
            q.store(b':');
            if !compat {
                q.all_compat = false;
            }
            i += 1;
            continue;
        }

        if let Some(p) = pre {
            for &b in p {
                q.store(b);
            }
        }
        if esc.is_some() {
            q.start_esc()?;
        }
        q.end_esc();
        q.store(esc.unwrap_or(c));
        if !compat {
            q.all_compat = false;
        }
        i += 1;
    }

    if q.out.is_empty() && is_shell && elide {
        return Err(());
    }

    // closing quote_string
    if !elide {
        for &b in quote_string {
            q.store(b);
        }
    }
    Ok(QResult {
        out: q.out,
        pending_end: q.pending_shell_escape_end,
        all_compat: q.all_compat,
        encountered_sq: q.encountered_single_quote,
    })
}

/// Non-elide shell_always pass with the C-faithful single-quote
/// handling: a scan pass detects whether every character is compatible
/// with both C and shell quoting; if so the result is restyled to
/// c_quoting_style, otherwise the pass re-runs with
/// pending_shell_escape_end carried over from the scan.
fn quotearg_shell_full(arg: &[u8], qtt_colon: bool) -> Vec<u8> {
    let r = quotearg_pass(arg, false, QStyle::ShellAlways, qtt_colon, false).unwrap_or_default();
    if !r.encountered_sq {
        return r.out;
    }
    if r.all_compat {
        return quotearg_pass(arg, false, QStyle::CQuote, qtt_colon, false)
            .map(|x| x.out)
            .unwrap_or_default();
    }
    quotearg_pass(arg, false, QStyle::ShellAlways, qtt_colon, r.pending_end)
        .map(|x| x.out)
        .unwrap_or_default()
}

/// quotef(): shell-escape quoting with ':' in quote_these_too.
/// Used for file-name diagnostics (coreutils quotef).
pub fn quotef(name: &[u8]) -> Vec<u8> {
    match quotearg_pass(name, true, QStyle::ShellAlways, true, false) {
        Ok(v) => v.out,
        Err(()) => quotearg_shell_full(name, false),
    }
}

/// quoteaf(): shell_escape_always_quoting_style — always '…' quoted,
/// restyled to "…" when a single quote is the only problem.
pub fn quoteaf(name: &[u8]) -> Vec<u8> {
    quotearg_shell_full(name, false)
}

/// quote(): locale_quoting_style — always quoted, C-style escapes.
pub fn quote_locale(name: &[u8]) -> Vec<u8> {
    quotearg_pass(name, false, QStyle::Locale, false, false)
        .map(|x| x.out)
        .unwrap_or_default()
}
