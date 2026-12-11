use pretty_assertions::assert_eq;
use sigmaos_od::{dump, parse_type, Kind, Radix};

#[test]
fn default_is_octal2() {
    // printf 'hi\n' | od  →  0000000 064550 000012\n0000003
    let out = dump(b"hi\n", Radix::Octal, &[], 16, true, 0, None);
    assert_eq!(out, "0000000 064550 000012\n0000003\n");
}

#[test]
fn hex_bytes() {
    // printf 'AB' | od -A x -t x1 → 000000 41 42\n000002
    let t = parse_type("x1").unwrap();
    let out = dump(b"AB", Radix::Hex, &[t], 16, true, 0, None);
    assert_eq!(out, "000000 41 42\n000002\n");
}

#[test]
fn no_address_radix() {
    let t = parse_type("x1").unwrap();
    let out = dump(b"AB", Radix::None, &[t], 16, true, 0, None);
    assert_eq!(out, " 41 42\n");
}

#[test]
fn multi_type_interleaved() {
    // two types → one line each per block; second has blank address
    let x1 = parse_type("x1").unwrap();
    let o1 = parse_type("o1").unwrap();
    let out = dump(b"AB", Radix::Octal, &[x1, o1], 16, true, 0, None);
    assert_eq!(out, "0000000  41  42\n        101 102\n0000002\n");
}

#[test]
fn duplicate_suppression() {
    // 40 identical bytes, width 16 → block repeats → '*'
    let t = parse_type("x1").unwrap();
    let data = vec![b'A'; 40];
    let out = dump(&data, Radix::Octal, &[t], 16, true, 0, None);
    assert!(out.contains('*'));
    // -v disables suppression
    let outv = dump(&data, Radix::Octal, &[t], 16, false, 0, None);
    assert!(!outv.contains('*'));
}

#[test]
fn skip_and_limit() {
    let t = parse_type("x1").unwrap();
    let out = dump(b"ABCDEFGH", Radix::Octal, &[t], 16, true, 2, Some(3));
    // offset starts at 2 (octal 02), reads C D E
    assert_eq!(out, "0000002 43 44 45\n0000005\n");
}

#[test]
fn char_escapes() {
    let c = parse_type("c").unwrap();
    assert_eq!(sigmaos_od::format_unit(&c, b"\n"), "  \\n");
    assert_eq!(sigmaos_od::format_unit(&c, b"A"), "   A");
}

#[test]
fn empty_input_prints_offset_only() {
    let out = dump(b"", Radix::Octal, &[], 16, true, 0, None);
    assert_eq!(out, "0000000\n");
}

#[test]
fn kind_parsing() {
    assert_eq!(parse_type("x2").unwrap().kind, Kind::Hex);
    assert_eq!(parse_type("o1").unwrap().size, 1);
    assert_eq!(parse_type("u4").unwrap().size, 4);
    assert_eq!(parse_type("dI").unwrap().size, 4);
    assert_eq!(parse_type("fF").unwrap().kind, Kind::Float);
    assert!(parse_type("z9").is_none());
}
