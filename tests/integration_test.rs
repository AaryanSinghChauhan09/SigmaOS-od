// SPDX-License-Identifier: GPL-3.0-or-later
//! Integration tests for sigmaos-od (AAA pattern).
//!
//! Expected outputs were verified byte-for-byte against GNU od (coreutils).

use pretty_assertions::assert_eq;
use sigmaos_od::{
    compute_block, decode_format_string, dump, dump_strings, get_lcm, Addr, DumpState, Kind,
};
use std::process::Command;

fn specs(s: &str) -> Vec<sigmaos_od::Spec> {
    decode_format_string(s).unwrap()
}

fn octal_addr(pad: usize) -> Addr {
    Addr::Std { base: 8, pad }
}

// ---------------------------------------------------------------------------
// decode_format_string
// ---------------------------------------------------------------------------

#[test]
fn decodes_integral_type_suffixes() {
    // Arrange & Act
    let x1 = specs("x1");
    let o2 = specs("o2");
    let d = specs("d");
    let u4 = specs("u4");

    // Assert
    assert_eq!(x1[0].kind, Kind::Hex);
    assert_eq!(x1[0].size, 1);
    assert_eq!(o2[0].kind, Kind::Octal);
    assert_eq!(o2[0].size, 2);
    assert_eq!(d[0].kind, Kind::SignedDec);
    assert_eq!(d[0].size, 4); // bare 'd' = sizeof(int)
    assert_eq!(u4[0].kind, Kind::UnsignedDec);
    assert_eq!(u4[0].size, 4);
}

#[test]
fn decodes_named_sizes_and_chars() {
    // Arrange & Act
    let cs = specs("c");
    let a = specs("a");
    let xs = specs("xS");
    let xl = specs("xL");

    // Assert
    assert_eq!(cs[0].kind, Kind::Char);
    assert_eq!(cs[0].size, 1);
    assert_eq!(a[0].kind, Kind::NamedChar);
    assert_eq!(xs[0].size, 2);
    assert_eq!(xl[0].size, 8);
}

#[test]
fn decodes_float_types() {
    // Arrange & Act
    let f = specs("f"); // bare f = double
    let ff = specs("fF");
    let fd = specs("fD");

    // Assert
    assert_eq!(f[0].kind, Kind::Float64);
    assert_eq!(f[0].size, 8);
    assert_eq!(ff[0].kind, Kind::Float32);
    assert_eq!(ff[0].size, 4);
    assert_eq!(fd[0].kind, Kind::Float64);
    assert_eq!(fd[0].size, 8);
}

#[test]
fn decodes_z_suffix_and_multiple_specs() {
    // Arrange & Act
    let z = specs("x1z");
    let multi = specs("x1o1");

    // Assert
    assert!(z[0].z);
    assert_eq!(multi.len(), 2);
    assert_eq!(multi[0].kind, Kind::Hex);
    assert_eq!(multi[1].kind, Kind::Octal);
}

#[test]
fn rejects_invalid_type_characters() {
    // Arrange & Act & Assert
    assert!(decode_format_string("q").is_err());
    assert!(decode_format_string("a1").is_err()); // 'a' takes no size
    assert!(decode_format_string("x3").is_err()); // 3-byte int unsupported
    assert!(decode_format_string("f2").is_err()); // 2-byte float unsupported
}

// ---------------------------------------------------------------------------
// get_lcm / compute_block
// ---------------------------------------------------------------------------

#[test]
fn lcm_of_spec_sizes() {
    // Arrange & Act & Assert
    assert_eq!(get_lcm(&specs("x1")), 1);
    assert_eq!(get_lcm(&specs("x1o2")), 2);
    assert_eq!(get_lcm(&specs("x1x2x4")), 4);
    assert_eq!(get_lcm(&specs("o2d4")), 4);
}

#[test]
fn default_block_is_smallest_multiple_of_16() {
    // Arrange
    let mut s = specs("x1"); // lcm 1 -> 16

    // Act
    let (bpb, warn) = compute_block(&mut s, None);

    // Assert
    assert_eq!(bpb, 16);
    assert!(warn.is_none());
    assert!(s[0].pad_width >= 0);
}

#[test]
fn width_must_be_multiple_of_lcm_else_warns_and_falls_back() {
    // Arrange: o4 has lcm 4; width 18 is not a multiple
    let mut s = specs("o4");

    // Act
    let (bpb, warn) = compute_block(&mut s, Some(18));

    // Assert
    assert_eq!(bpb, 4);
    assert_eq!(
        warn.as_deref(),
        Some("warning: invalid width 18; using 4 instead")
    );
}

#[test]
fn valid_width_is_used_directly() {
    // Arrange
    let mut s = specs("o2"); // lcm 2; 20 % 2 == 0

    // Act
    let (bpb, warn) = compute_block(&mut s, Some(20));

    // Assert
    assert_eq!(bpb, 20);
    assert!(warn.is_none());
}

// ---------------------------------------------------------------------------
// dump (format engine)
// ---------------------------------------------------------------------------

#[test]
fn default_octal_output_matches_gnu() {
    // printf 'hi\n' | od  →  0000000 064550 000012\n0000003
    // Arrange
    let mut s = specs("o2");
    let (bpb, warn) = compute_block(&mut s, None);
    assert!(warn.is_none());

    // Act
    let out = dump(b"hi\n", 0, &s, bpb, &octal_addr(7), true, false);

    // Assert
    assert_eq!(out, b"0000000 064550 000012\n0000003\n");
}

#[test]
fn hex_bytes_with_hex_addresses() {
    // printf 'AB' | od -A x -t x1 → 000000 41 42\n000002
    // Arrange
    let mut s = specs("x1");
    let (bpb, _) = compute_block(&mut s, None);
    let addr = Addr::Std { base: 16, pad: 6 };

    // Act
    let out = dump(b"AB", 0, &s, bpb, &addr, true, false);

    // Assert
    assert_eq!(out, b"000000 41 42\n000002\n");
}

#[test]
fn no_address_radix_omits_addresses() {
    // Arrange
    let mut s = specs("x1");
    let (bpb, _) = compute_block(&mut s, None);

    // Act
    let out = dump(b"AB", 0, &s, bpb, &Addr::None, true, false);

    // Assert
    assert_eq!(out, b" 41 42\n");
}

#[test]
fn multiple_specs_print_one_line_each_per_block() {
    // printf 'ABCD' | od -t x1 -t o1
    // Arrange
    let mut s = specs("x1o1");
    let (bpb, _) = compute_block(&mut s, None);

    // Act
    let out = dump(b"ABCD", 0, &s, bpb, &octal_addr(7), true, false);

    // Assert
    assert_eq!(
        out,
        b"0000000  41  42  43  44\n        101 102 103 104\n0000004\n"
    );
}

#[test]
fn duplicate_blocks_suppressed_unless_disabled() {
    // Arrange: 40 identical bytes with 16-byte blocks → repeats
    let mut s = specs("x1");
    let (bpb, _) = compute_block(&mut s, None);
    let data = vec![b'A'; 40];
    let addr = Addr::Std { base: 16, pad: 6 };

    // Act
    let suppressed = dump(&data, 0, &s, bpb, &addr, true, false);
    let verbose = dump(&data, 0, &s, bpb, &addr, false, false);

    // Assert
    assert!(suppressed.contains(&b'*'));
    assert!(!verbose.contains(&b'*'));
}

#[test]
fn nonzero_offset_shifts_addresses() {
    // printf 'ABCDEFGH' | od -j2 -N3 -t x1 → 0000002 43 44 45\n0000005
    // Arrange: caller applies skip/limit and passes offset0
    let mut s = specs("x1");
    let (bpb, _) = compute_block(&mut s, None);
    let addr = Addr::Std { base: 8, pad: 7 };

    // Act
    let out = dump(b"CDE", 2, &s, bpb, &addr, true, false);

    // Assert
    assert_eq!(out, b"0000002 43 44 45\n0000005\n");
}

#[test]
fn named_char_and_char_formats() {
    // printf 'hi\n' | od -t c → h i \n columns; -t a names control bytes
    // Arrange
    let mut c = specs("c");
    let (bpb_c, _) = compute_block(&mut c, None);
    let mut a = specs("a");
    let (bpb_a, _) = compute_block(&mut a, None);

    // Act
    let out_c = dump(b"hi\n", 0, &c, bpb_c, &octal_addr(7), true, false);
    let out_a = dump(b"\x01\x02", 0, &a, bpb_a, &octal_addr(7), true, false);

    // Assert
    assert_eq!(out_c, b"0000000   h   i  \\n\n0000003\n");
    assert!(out_a.windows(3).any(|w| w == b"soh"));
    assert!(out_a.windows(3).any(|w| w == b"stx"));
}

// ---------------------------------------------------------------------------
// dump_strings (-S/--strings)
// ---------------------------------------------------------------------------

#[test]
fn strings_mode_finds_nul_terminated_runs() {
    // printf 'abc\0defgh\0' | od -S3
    // Arrange
    let mut out = Vec::new();
    let addr = octal_addr(7);

    // Act
    dump_strings(b"abc\0defgh\0", 0, 3, None, &addr, &mut out);

    // Assert
    assert_eq!(out, b"0000000 abc\n0000004 defgh\n");
}

#[test]
fn strings_mode_respects_minimum_length() {
    // printf 'ab\0cde\0' | od -S3 → only 'cde' qualifies
    // Arrange
    let mut out = Vec::new();

    // Act
    dump_strings(b"ab\0cde\0", 0, 3, None, &octal_addr(7), &mut out);

    // Assert
    assert_eq!(out, b"0000003 cde\n");
}

#[test]
fn strings_mode_ignores_unterminated_text() {
    // GNU od -S only reports NUL-terminated strings; newline text yields nothing
    // Arrange
    let mut out = Vec::new();

    // Act
    dump_strings(
        b"hello world\nfoo bar\n",
        0,
        3,
        None,
        &octal_addr(7),
        &mut out,
    );

    // Assert
    assert!(out.is_empty());
}

// ---------------------------------------------------------------------------
// binary integration (CARGO_BIN_EXE_od)
// ---------------------------------------------------------------------------

fn od(args: &[&str], stdin: &[u8]) -> std::process::Output {
    use std::io::Write;
    let mut child = Command::new(env!("CARGO_BIN_EXE_od"))
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn binary_help_exits_zero_on_stdout() {
    // Arrange & Act
    let out = od(&["--help"], b"");

    // Assert
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Usage:"));
    assert!(out.stderr.is_empty());
}

#[test]
fn binary_unrecognized_option_fails() {
    // Arrange & Act
    let out = od(&["--bogus"], b"");

    // Assert
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("unrecognized option"));
}

#[test]
fn binary_invalid_type_string_fails() {
    // Arrange & Act
    let out = od(&["-t", "q"], b"");

    // Assert
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid character"));
}

#[test]
fn binary_default_octal_dump() {
    // Arrange & Act
    let out = od(&[], b"hi\n");

    // Assert
    assert!(out.status.success());
    assert_eq!(out.stdout, b"0000000 064550 000012\n0000003\n");
}

#[test]
fn binary_hex_bytes_and_skip_limit() {
    // Arrange & Act
    let hex = od(&["-A", "x", "-t", "x1"], b"AB");
    let skip = od(&["-j2", "-N1", "-t", "x1"], b"ABCD");

    // Assert
    assert_eq!(hex.stdout, b"000000 41 42\n000002\n");
    assert_eq!(skip.stdout, b"0000002 43\n0000003\n");
}

#[test]
fn binary_invalid_width_warns_and_falls_back() {
    // Arrange & Act: -w18 with -t o4 (lcm 4) is not a multiple
    let out = od(&["-t", "o4", "-w18"], b"ABCD");

    // Assert
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("warning: invalid width 18; using 4 instead"));
    assert_eq!(out.stdout, b"0000000 10420641101\n0000004\n");
}

#[test]
fn binary_strings_mode() {
    // Arrange & Act
    let out = od(&["-S", "3"], b"abc\0defgh\0");

    // Assert
    assert!(out.status.success());
    assert_eq!(out.stdout, b"0000000 abc\n0000004 defgh\n");
}

#[test]
fn dump_state_reuse_across_chunks_preserves_dups() {
    // Arrange: two identical chunks through one DumpState; second should '*'
    let mut s = specs("x1");
    let (bpb, _) = compute_block(&mut s, Some(4));
    let chunk = [0xAAu8; 4];
    let addr = Addr::Std { base: 16, pad: 6 };
    let mut state = DumpState::new();
    let mut out = Vec::new();

    // Act
    sigmaos_od::dump_chunk(&chunk, 0, &s, bpb, &addr, true, false, &mut state, &mut out);
    sigmaos_od::dump_chunk(&chunk, 4, &s, bpb, &addr, true, false, &mut state, &mut out);

    // Assert: second identical block suppressed
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains('*'));
}
