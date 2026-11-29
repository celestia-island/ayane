//! The TOTP module's own tests — RFC 4226/6238 vectors plus the replay and
//! window behaviour the login flow leans on.

use super::{code_at, generate_secret, otpauth_uri, step_at, verify, TotpError, STEP_SECS};

/// RFC 4226 §D's test secret ("12345678901234567890" ASCII) and the ten
/// published counter→code vectors. TOTP with `STEP_SECS` steps is HOTP
/// keyed by the step number (RFC 6238 §5.1 defines it as exactly that),
/// so these vectors pin the whole algorithm: `code_at(secret, step)` must
/// equal HOTP(counter = step).
const RFC_SECRET_ASCII: &[u8] = b"12345678901234567890";
const RFC_HOTP_VECTORS: &[(&str, u64)] = &[
    ("755224", 0),
    ("287082", 1),
    ("359152", 2),
    ("969429", 3),
    ("338314", 4),
    ("254676", 5),
    ("287922", 6),
    ("162583", 7),
    ("399871", 8),
    ("520489", 9),
];

/// The RFC secret in the base32 alphabet the URI carries (RFC 4648 encoding
/// of the same 20 ASCII bytes).
const RFC_SECRET_B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

#[test]
fn steps_are_floor_seconds_over_thirty() {
    assert_eq!(step_at(0), 0);
    assert_eq!(step_at(29), 0);
    assert_eq!(step_at(30), 1);
    assert_eq!(step_at(59), 1);
    assert_eq!(step_at(1_111_111_109), 37_037_036);
}

#[test]
fn rfc4226_d_vectors_hold_through_totp_steps() {
    for (code, step) in RFC_HOTP_VECTORS {
        assert_eq!(
            code_at(RFC_SECRET_B32, *step).expect("code"),
            *code,
            "HOTP counter {step} via code_at"
        );
    }
}

#[test]
fn generated_secret_roundtrips_stably() {
    let secret = generate_secret().expect("entropy");
    assert_eq!(secret.len(), 32, "160 bits in base32 without padding");
    let step = step_at(1_111_111_111);
    let code = code_at(&secret, step).expect("code");
    assert_eq!(verify(&secret, &code, 0, step), Ok(step));
    // The same secret at the same step always produces the same code.
    assert_eq!(code_at(&secret, step).expect("code"), code);
    // A different secret never matches it.
    let other = generate_secret().expect("entropy");
    assert_ne!(secret, other);
}

#[test]
fn window_tolerates_one_step_of_skew() {
    let secret = generate_secret().expect("entropy");
    let now = 1_000_000;
    let past = code_at(&secret, now - 1).expect("code");
    let future = code_at(&secret, now + 1).expect("code");
    assert_eq!(verify(&secret, &past, 0, now), Ok(now - 1));
    assert_eq!(verify(&secret, &future, 0, now), Ok(now + 1));
    // Two steps ahead is outside the window.
    let far = code_at(&secret, now + 2).expect("code");
    assert_eq!(verify(&secret, &far, 0, now), Err(TotpError::Rejected));
}

#[test]
fn replay_of_an_accepted_step_is_refused() {
    let secret = generate_secret().expect("entropy");
    let now = 2_000_000;
    let code = code_at(&secret, now).expect("code");
    // First acceptance moves last_step up to the accepted step.
    assert_eq!(verify(&secret, &code, 0, now), Ok(now));
    // The same code again — even in-window — is spent.
    assert_eq!(
        verify(&secret, &code, now, now + 1),
        Err(TotpError::Rejected)
    );
    // And a code from any earlier step is refused outright.
    let stale = code_at(&secret, now - 1).expect("code");
    assert_eq!(
        verify(&secret, &stale, now, now + 1),
        Err(TotpError::Rejected)
    );
}

#[test]
fn malformed_codes_are_refused_before_secret_work() {
    let secret = generate_secret().expect("entropy");
    assert_eq!(verify(&secret, "12345", 0, 100), Err(TotpError::BadCode));
    assert_eq!(verify(&secret, "1234567", 0, 100), Err(TotpError::BadCode));
    assert_eq!(verify(&secret, "12345a", 0, 100), Err(TotpError::BadCode));
    // Whitespace around a valid code is tolerated (paste friction).
    let step = 100;
    let code = code_at(&secret, step).expect("code");
    assert_eq!(verify(&secret, &format!("  {code} "), 0, step), Ok(step));
}

#[test]
fn bad_secrets_reject_consistently() {
    assert_eq!(code_at("not-base32!!", 100), Err(TotpError::BadSecret));
    assert_eq!(
        verify("not-base32!!", "123456", 0, 100),
        Err(TotpError::BadSecret)
    );
}

#[test]
fn uri_carries_secret_issuer_and_account() {
    let uri = otpauth_uri("GEZDGNBVGY3TQOJQ", "ayane", "langyo@acgsyzx.me");
    assert!(uri.starts_with("otpauth://totp/ayane:langyo%40acgsyzx.me?"));
    assert!(uri.contains("secret=GEZDGNBVGY3TQOJQ"));
    assert!(uri.contains("issuer=ayane"));
    assert!(uri.contains(&format!("period={STEP_SECS}")));
    assert!(uri.contains("digits=6"));
}

/// The RFC vector anchors the secret encoding: the base32 of the annex's
/// ASCII secret must decode back to those exact bytes.
#[test]
fn rfc_secret_base32_roundtrips() {
    let decoded = base32::decode(base32::Alphabet::Rfc4648 { padding: false }, RFC_SECRET_B32)
        .expect("decode");
    assert_eq!(decoded, RFC_SECRET_ASCII.to_vec());
}
