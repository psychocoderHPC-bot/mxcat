// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Synthetic enrollment URI and in-memory QR decode tests.
//!
//! The fixed seed is a clearly synthetic test-only value.

use mxcat_totp::{DEFAULT_ISSUER, OtpAuthUri, TerminalQr, TotpError, TotpSeed};

const TEST_SEED: [u8; 20] = *b"12345678901234567890";

fn dark_char(ch: char, top: bool) -> bool {
    match (ch, top) {
        (' ', _) => false,
        ('█', _) => true,
        ('▀', true) => true,
        ('▀', false) => false,
        ('▄', true) => false,
        ('▄', false) => true,
        _ => panic!("unexpected QR character"),
    }
}

fn decode_terminal_qr(qr: &TerminalQr) -> String {
    let lines: Vec<&str> = qr.as_str().lines().collect();
    assert!(!lines.is_empty(), "QR rendering has lines");
    let width = lines[0].chars().count();
    assert!(width > 0, "QR rendering has width");
    for line in &lines {
        assert_eq!(line.chars().count(), width, "QR lines are rectangular");
    }
    let height = lines.len() * 2;
    let scale = 4usize;
    let mut image =
        rqrr::PreparedImage::prepare_from_greyscale(width * scale, height * scale, |x, y| {
            let module_x = x / scale;
            let pixel_y = y / scale;
            let line_index = pixel_y / 2;
            let top = pixel_y.is_multiple_of(2);
            let ch = lines[line_index]
                .chars()
                .nth(module_x)
                .expect("module inside line");
            if dark_char(ch, top) { 0 } else { 255 }
        });
    let grids = image.detect_grids();
    assert_eq!(grids.len(), 1, "one QR grid detected");
    let (_meta, content) = grids[0].decode().expect("synthetic QR decodes");
    content
}

#[test]
fn synthetic_qr_decodes_to_expected_uri() {
    let seed = TotpSeed::from_bytes(TEST_SEED);
    let uri = seed
        .otpauth_uri(DEFAULT_ISSUER, "WORK-opencode")
        .expect("synthetic URI");
    let qr = uri.render_terminal_qr().expect("synthetic QR");

    let secret_b32 = data_encoding::BASE32_NOPAD.encode(&TEST_SEED);
    let expected = format!(
        "otpauth://totp/mxcat:WORK-opencode?secret={secret_b32}&issuer=mxcat&algorithm=SHA1&digits=6&period=30"
    );
    let decoded = decode_terminal_qr(&qr);
    assert!(
        decoded == expected,
        "decoded QR payload does not match canonical otpauth URI"
    );
    assert!(qr.as_str().contains('█'), "terminal QR uses block glyphs");
    assert!(qr.as_str().lines().count() > 10, "terminal QR has rows");
}

#[test]
fn synthetic_qr_special_label_percent_encoding() {
    let seed = TotpSeed::from_bytes(TEST_SEED);
    let uri = seed
        .otpauth_uri("mx cat", "WORK op/é%")
        .expect("special label URI");
    let qr = uri.render_terminal_qr().expect("QR");
    let decoded = decode_terminal_qr(&qr);
    let secret_b32 = data_encoding::BASE32_NOPAD.encode(&TEST_SEED);
    let expected = format!(
        "otpauth://totp/mx%20cat:WORK%20op%2F%C3%A9%25?secret={secret_b32}&issuer=mx%20cat&algorithm=SHA1&digits=6&period=30"
    );
    assert!(
        decoded == expected,
        "label components are percent-encoded separately"
    );
}

#[test]
fn invalid_labels_are_rejected() {
    let seed = TotpSeed::from_bytes(TEST_SEED);
    for (issuer, account) in [
        ("", "label"),
        ("mxcat", ""),
        ("mx:cat", "label"),
        ("mxcat", "account:name"),
        ("mxcat", "bad\nlabel"),
        ("mxcat\n", "label"),
    ] {
        assert!(
            seed.otpauth_uri(issuer, account).is_err(),
            "label should be rejected"
        );
    }
    let long_account = "a".repeat(257);
    assert!(seed.otpauth_uri("mxcat", &long_account).is_err());
    let long_issuer = "i".repeat(129);
    assert!(seed.otpauth_uri(&long_issuer, "label").is_err());
}

#[test]
fn secret_bearing_types_redact_debug() {
    let seed = TotpSeed::from_bytes(TEST_SEED);
    let uri: OtpAuthUri = seed.otpauth_uri("mxcat", "WORK-opencode").expect("URI");
    let qr = uri.render_terminal_qr().expect("QR");
    let secret_b32 = data_encoding::BASE32_NOPAD.encode(&TEST_SEED);
    for text in [format!("{seed:?}"), format!("{uri:?}"), format!("{qr:?}")] {
        assert!(!text.contains(&secret_b32));
        assert!(!text.contains("otpauth"));
        assert!(text.contains("REDACTED"));
    }
}

#[test]
fn malformed_inputs_do_not_panic() {
    assert_eq!(
        TotpSeed::from_bytes(TEST_SEED).verify_str("000000", 0),
        Err(TotpError::InvalidWallTime)
    );
    assert!(
        TotpSeed::from_bytes(TEST_SEED)
            .verify_str("000000", 59)
            .is_err()
    );
}

#[test]
fn terminal_qr_write_to_emits_black_on_white_sgr_and_reset() {
    let seed = TotpSeed::from_bytes(TEST_SEED);
    let qr = seed
        .enrollment_terminal_qr("mxcat", "WORK-opencode")
        .expect("QR");
    let mut output = Vec::new();
    qr.write_to(&mut output).expect("write QR");
    let prefix = b"\x1b[0;30;47m";
    let reset = b"\x1b[0m";
    assert!(output.starts_with(prefix));
    assert!(output.ends_with(reset));
    assert_eq!(
        &output[prefix.len()..output.len() - reset.len()],
        qr.as_str().as_bytes()
    );
}

fn simulated_palette_bitmap(output: &str, dark_default: bool) -> (usize, Vec<Vec<bool>>) {
    let mut fg_dark = !dark_default;
    let mut bg_dark = dark_default;
    let mut reverse = false;
    let mut bitmap: Vec<Vec<bool>> = Vec::new();
    let mut top_row: Vec<bool> = Vec::new();
    let mut bottom_row: Vec<bool> = Vec::new();
    let mut chars = output.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            assert_eq!(chars.next(), Some('['));
            let mut params = String::new();
            for next in chars.by_ref() {
                if next == 'm' {
                    break;
                }
                params.push(next);
            }
            match params.as_str() {
                "7" => reverse = true,
                "0;30;47" => {
                    reverse = false;
                    fg_dark = true;
                    bg_dark = false;
                }
                "0" => {
                    reverse = false;
                    fg_dark = !dark_default;
                    bg_dark = dark_default;
                }
                other => panic!("unexpected SGR sequence {other:?}"),
            }
            continue;
        }
        if ch == '\n' {
            if !top_row.is_empty() {
                bitmap.push(std::mem::take(&mut top_row));
                bitmap.push(std::mem::take(&mut bottom_row));
            }
            continue;
        }
        let (fg_dark, bg_dark) = if reverse {
            (bg_dark, fg_dark)
        } else {
            (fg_dark, bg_dark)
        };
        let (top_dark, bottom_dark) = match ch {
            ' ' => (bg_dark, bg_dark),
            '█' => (fg_dark, fg_dark),
            '▀' => (fg_dark, bg_dark),
            '▄' => (bg_dark, fg_dark),
            other => panic!("unexpected QR glyph {other:?}"),
        };
        top_row.push(top_dark);
        bottom_row.push(bottom_dark);
    }
    if !top_row.is_empty() {
        bitmap.push(top_row);
        bitmap.push(bottom_row);
    }
    let width = bitmap.first().map(Vec::len).unwrap_or(0);
    assert!(bitmap.iter().all(|row| row.len() == width));
    (width, bitmap)
}

#[test]
fn sgr_terminal_qr_decodes_under_dark_and_light_terminal_palettes() {
    let seed = TotpSeed::from_bytes(TEST_SEED);
    let qr = seed
        .enrollment_terminal_qr("mxcat", "WORK-opencode")
        .expect("QR");
    let mut output = Vec::new();
    qr.write_to(&mut output).expect("write QR");
    let rendered = String::from_utf8(output).expect("UTF-8 terminal output");
    let expected = decode_terminal_qr(&qr);
    // Simulate a terminal that enters the QR with reverse video still active.
    let rendered_with_inherited_reverse = format!("\x1b[7m{rendered}");
    for dark_default in [true, false] {
        let (width, bitmap) =
            simulated_palette_bitmap(&rendered_with_inherited_reverse, dark_default);
        let height = bitmap.len();
        assert!(width > 0 && height > 0);
        let scale = 4usize;
        let mut image =
            rqrr::PreparedImage::prepare_from_greyscale(width * scale, height * scale, |x, y| {
                if bitmap[y / scale][x / scale] { 0 } else { 255 }
            });
        let grids = image.detect_grids();
        assert_eq!(grids.len(), 1, "palette dark={dark_default}");
        let (_meta, content) = grids[0].decode().expect("decode QR under palette");
        assert_eq!(content, expected, "palette dark={dark_default}");
    }
}

#[test]
fn max_length_unicode_labels_render_oversized_rectangular_qr() {
    let seed = TotpSeed::from_bytes(TEST_SEED);
    let issuer = "é".repeat(64);
    let account = "界".repeat(85);
    let uri = seed.otpauth_uri(&issuer, &account).expect("max URI");
    let qr = uri.render_terminal_qr().expect("QR");
    let lines: Vec<&str> = qr.as_str().lines().collect();
    assert!(!lines.is_empty());
    let width = lines[0].chars().count();
    assert!(width > 80, "max labels must create a wide QR: {width}");
    assert!(lines.iter().all(|line| line.chars().count() == width));
    let decoded = decode_terminal_qr(&qr);
    let parsed = totp_rs::Totp::from_url(&decoded).expect("decoded URI parses");
    assert_eq!(parsed.issuer(), Some(issuer.as_str()));
    assert_eq!(parsed.account_name(), account);
}

#[test]
fn terminal_qr_renderer_matches_leak_scanner_fixture() {
    let seed = TotpSeed::from_bytes(TEST_SEED);
    let qr = seed
        .enrollment_terminal_qr("mxcat", "WORK-opencode")
        .expect("QR");
    let fixture_json: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/2fa/qr-terminal-renderer-fixture.json"
    ))
    .expect("fixture JSON");
    let lines: Vec<&str> = fixture_json["lines"]
        .as_array()
        .expect("fixture lines array")
        .iter()
        .map(|line| line.as_str().expect("fixture line string"))
        .collect();
    let fixture = lines.join("\n");
    assert_eq!(
        qr.as_str(),
        fixture,
        "leak-scanner fixture must match actual Dense1x2 renderer output"
    );
    assert!(lines.len() >= 8, "fixture has multiple QR rows");
    assert!(
        lines
            .iter()
            .all(|line| { line.chars().all(|ch| matches!(ch, ' ' | '█' | '▀' | '▄')) }),
        "QR rows contain only block glyphs and light spaces"
    );
    assert!(
        lines
            .iter()
            .any(|line| line.contains(' ') && line.contains('█')),
        "renderer uses spaces for light modules"
    );
    assert!(
        lines
            .iter()
            .any(|line| line.contains('▀') || line.contains('▄')),
        "Dense1x2 uses half-block glyphs"
    );
}
