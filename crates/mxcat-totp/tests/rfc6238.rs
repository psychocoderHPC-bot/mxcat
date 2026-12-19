// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! RFC 6238 known-answer vectors and strict TOTP input/time tests.
//!
//! Seeds are fixed synthetic test-only values.

use std::time::{Duration, SystemTime};

use mxcat_totp::{
    MAX_WALL_TIME_SECS, OtpCode, SystemWallClock, TOTP_SEED_BYTES, TOTP_SKEW_STEPS, TOTP_STEP_SECS,
    TotpError, TotpSeed, WallClock, system_unix_secs, validate_wall_time,
};

/// Synthetic RFC 6238 SHA-1 test seed (test-only).
const RFC_SEED: &[u8; 20] = b"12345678901234567890";

fn rfc_seed() -> TotpSeed {
    TotpSeed::from_bytes(*RFC_SEED)
}

#[test]
fn rfc6238_sha1_six_digit_vectors() {
    let seed = rfc_seed();
    let vectors = [
        (59_u64, "287082"),
        (1_111_111_109, "081804"),
        (1_111_111_111, "050471"),
        (1_234_567_890, "005924"),
        (2_000_000_000, "279037"),
        (20_000_000_000, "353130"),
    ];
    for (time, expected) in vectors {
        let expected_code = OtpCode::parse(expected).expect("synthetic vector code parses");
        let generated = seed.generate_code(time).expect("time is valid");
        assert!(generated == expected_code, "vector mismatch at {time}");
        let step = seed.verify_str(expected, time).expect("vector verifies");
        assert_eq!(step.step(), time / TOTP_STEP_SECS);
        assert!(seed.verify(&generated, time).is_ok());
    }
}

#[test]
fn leading_zero_and_wrong_code() {
    let seed = rfc_seed();
    let code = OtpCode::parse("081804").expect("leading zero parsed");
    assert!(seed.verify(&code, 1_111_111_109).is_ok());
    let wrong = OtpCode::parse("081805").expect("parsed");
    assert!(seed.verify(&wrong, 1_111_111_109).is_err());
    assert_eq!(
        seed.verify(&wrong, 1_111_111_109),
        Err(TotpError::InvalidCode)
    );
}

#[test]
fn step_boundaries_and_skew_window() {
    let seed = rfc_seed();
    assert_eq!(TOTP_STEP_SECS, 30);
    assert_eq!(TOTP_SKEW_STEPS, 1);

    let step0 = seed.generate_code(29).expect("t=29 valid");
    let step1 = seed.generate_code(30).expect("t=30 valid");
    let two_forward = seed.generate_code(60).expect("t=60 valid");
    assert!(step0 != step1, "adjacent steps differ");
    assert_eq!(seed.verify(&two_forward, 29), Err(TotpError::InvalidCode));
    assert_eq!(
        seed.verify(&step1, 29).expect("next step accepted").step(),
        1
    );
    assert_eq!(seed.verify(&step0, 29).expect("current").step(), 0);
    assert_eq!(seed.verify(&step1, 59).expect("current").step(), 1);

    // At t=59 (step 1), step 0, 1 and 2 are accepted; step 3 is rejected.
    let anchor = 59_u64;
    let previous = seed.generate_code(1).expect("step 0 code");
    let current = seed.generate_code(30).expect("step 1 code");
    let next = seed.generate_code(60).expect("step 2 code");
    let too_far = seed.generate_code(90).expect("step 3 code");
    assert_eq!(seed.verify(&previous, anchor).expect("previous").step(), 0);
    assert_eq!(seed.verify(&current, anchor).expect("current").step(), 1);
    assert_eq!(seed.verify(&next, anchor).expect("next").step(), 2);
    assert_eq!(seed.verify(&too_far, anchor), Err(TotpError::InvalidCode));
    assert_eq!(
        seed.verify(&seed.generate_code(2).expect("step 0"), anchor)
            .expect("previous")
            .step(),
        0
    );
}

#[test]
fn invalid_wall_time_is_rejected() {
    let seed = rfc_seed();
    assert!(validate_wall_time(0).is_err());
    assert!(validate_wall_time(MAX_WALL_TIME_SECS + 1).is_err());
    assert!(validate_wall_time(1).is_ok());
    assert!(validate_wall_time(MAX_WALL_TIME_SECS).is_ok());
    assert_eq!(seed.generate_code(0), Err(TotpError::InvalidWallTime));
    assert_eq!(
        seed.generate_code(MAX_WALL_TIME_SECS + 1),
        Err(TotpError::InvalidWallTime)
    );
    let code = seed.generate_code(59).expect("valid");
    assert_eq!(seed.verify(&code, 0), Err(TotpError::InvalidWallTime));
    assert_eq!(
        seed.verify(&code, MAX_WALL_TIME_SECS + 1),
        Err(TotpError::InvalidWallTime)
    );

    let before_epoch = SystemTime::UNIX_EPOCH
        .checked_sub(Duration::from_secs(1))
        .expect("representable time");
    assert_eq!(
        system_unix_secs(before_epoch),
        Err(TotpError::InvalidWallTime)
    );
    assert_eq!(
        system_unix_secs(SystemTime::UNIX_EPOCH),
        Err(TotpError::InvalidWallTime)
    );
    assert_eq!(
        system_unix_secs(SystemTime::UNIX_EPOCH + Duration::from_secs(60)),
        Ok(60)
    );
    assert!(system_unix_secs(SystemTime::now()).is_ok());
}

#[test]
fn strict_code_parsing() {
    let seed = rfc_seed();
    for valid in ["000000", "081804", "999999"] {
        assert!(OtpCode::parse(valid).is_ok(), "should accept {valid:?}");
    }
    for invalid in [
        "",
        "12345",
        "1234567",
        " 123456",
        "123456 ",
        "12345\n",
        "+123456",
        "-123456",
        "12 456",
        "12345a",
        "12345.6",
        "１２３４５６",
        "١٢٣٤٥٦",
        "123456extra",
    ] {
        assert!(
            OtpCode::parse(invalid).is_err(),
            "should reject {invalid:?}"
        );
    }
    assert_eq!(seed.verify_str("12345", 59), Err(TotpError::InvalidCode));
    assert_eq!(seed.verify_str("1234567", 59), Err(TotpError::InvalidCode));
    assert_eq!(
        seed.verify_str("１２３４５６", 59),
        Err(TotpError::InvalidCode)
    );
}

struct FixedClock(u64);

impl WallClock for FixedClock {
    fn unix_secs(&self) -> Result<u64, TotpError> {
        validate_wall_time(self.0)?;
        Ok(self.0)
    }
}

#[test]
fn injected_wall_clock_verification() {
    let seed = rfc_seed();
    let code = seed.generate_code(59).expect("valid");
    let clock = FixedClock(59);
    assert_eq!(seed.verify_now(&code, &clock).expect("verifies").step(), 1);
    let bad_clock = FixedClock(0);
    assert_eq!(
        seed.verify_now(&code, &bad_clock),
        Err(TotpError::InvalidWallTime)
    );
    assert!(SystemWallClock.unix_secs().is_ok());
}

#[test]
fn seed_length_entropy_and_equality() {
    assert_eq!(TOTP_SEED_BYTES, 20);
    let first = TotpSeed::generate().expect("OS randomness");
    let second = TotpSeed::generate().expect("OS randomness");
    assert!(first != second, "independent OS seeds differ");
    let synthetic = rfc_seed();
    let regenerated = TotpSeed::from_bytes(*RFC_SEED);
    assert!(synthetic == regenerated);
    let code = first.generate_code(59).expect("valid time");
    assert!(first.verify(&code, 59).is_ok());
}
