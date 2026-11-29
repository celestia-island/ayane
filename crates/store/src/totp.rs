//! TOTP second factors (RFC 6238) — the math and the enrolment artifacts.
//!
//! The variant is the one every authenticator app defaults to: HMAC-SHA-1,
//! six decimal digits, 30-second steps. The secret travels base32 (RFC 4648,
//! no padding) — the alphabet the `otpauth://` URIs authenticator apps scan
//! expect. The verifier never reads a clock: the caller passes the current
//! step, keeping this module deterministic and testable (the store layer
//! owns no time).
//!
//! The replay bound is [`verify`]'s `last_step` argument: the accepted step
//! must be strictly greater than everything accepted before, so one code
//! can log a session in exactly once (RFC 6238 §5.2). The caller persists
//! the returned step next to the factor it accepted.

use hmac::{Hmac, Mac};
use sha1::Sha1;

/// The step width every authenticator app assumes: 30 seconds.
pub const STEP_SECS: u64 = 30;
/// The accepted-code window: the current step plus one on each side, the
/// skew RFC 6238 §5.2 suggests tolerating without turning a phone's clock
/// drift into a lockout.
const SKEW_STEPS: u64 = 1;
/// The secret's entropy: 160 bits, the HMAC-SHA-1 block authenticator apps
/// display without truncation.
const SECRET_BYTES: usize = 20;

/// What can go wrong with a factor's artifacts.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TotpError {
    /// The secret is not base32 (or decodes to nothing usable).
    #[error("totp secret is not valid base32")]
    BadSecret,
    /// The code is not six decimal digits.
    #[error("totp code must be six digits")]
    BadCode,
    /// The secret produced no code in the accepted window (or the code
    /// belongs to a step already spent).
    #[error("totp code rejected")]
    Rejected,
}

/// A fresh shared secret, base32 without padding — what the enrolment flow
/// hands the user's authenticator app (as a URI) and what the store keeps.
///
/// # Errors
///
/// Returns the platform entropy error when the OS randomness source fails.
pub fn generate_secret() -> Result<String, getrandom::Error> {
    let mut bytes = [0u8; SECRET_BYTES];
    getrandom::fill(&mut bytes)?;
    Ok(base32::encode(
        base32::Alphabet::Rfc4648 { padding: false },
        &bytes,
    ))
}

/// The `otpauth://` URI an authenticator app scans: the issuer and account
/// name it files the secret under. Both are percent-encoded so a display
/// name with a colon or a space cannot break the URI's structure.
#[must_use]
pub fn otpauth_uri(secret: &str, issuer: &str, account: &str) -> String {
    let enc = |text: &str| {
        text.bytes()
            .map(|byte| match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                    char::from(byte).to_string()
                }
                _ => format!("%{byte:02X}"),
            })
            .collect::<String>()
    };
    format!(
        "otpauth://totp/{}:{}?secret={secret}&issuer={}&digits=6&period={STEP_SECS}",
        enc(issuer),
        enc(account),
        enc(issuer),
    )
}

/// The time step a wall-clock second count falls into.
#[must_use]
pub fn step_at(unix_secs: u64) -> u64 {
    unix_secs / STEP_SECS
}

/// The six-digit code a secret produces at `step` — the server side of the
/// same computation the authenticator app runs.
///
/// # Errors
///
/// [`TotpError::BadSecret`] when the secret is not base32.
pub fn code_at(secret: &str, step: u64) -> Result<String, TotpError> {
    let key = base32::decode(base32::Alphabet::Rfc4648 { padding: false }, secret)
        .filter(|bytes| !bytes.is_empty())
        .ok_or(TotpError::BadSecret)?;
    let mut mac = <Hmac<Sha1>>::new_from_slice(&key).map_err(|_| TotpError::BadSecret)?;
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    // RFC 4226 §5.3: the low four bits of the last byte pick the offset,
    // and a 31-bit big-endian read (the sign bit masked) mod 10^6 is the
    // code — the dynamic truncation every authenticator implements.
    let offset = usize::from(digest[19] & 0x0f);
    let payload = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);
    Ok(format!("{:06}", payload % 1_000_000))
}

/// Verify `code` against `secret` for a login happening at `now_step`,
/// given `last_step` — the newest step this factor has already accepted.
///
/// The window is `[now - SKEW, now + SKEW]`; a code from a step at or
/// before `last_step` is refused even inside the window (the replay bound).
/// On success the accepted step comes back: persist it beside the factor.
///
/// # Errors
///
/// [`TotpError::BadCode`] for a non-numeric or wrong-width code (a cheap
/// refusal before any secret work), [`TotpError::BadSecret`] for an
/// undecodable secret, [`TotpError::Rejected`] otherwise.
pub fn verify(secret: &str, code: &str, last_step: u64, now_step: u64) -> Result<u64, TotpError> {
    let trimmed = code.trim();
    if trimmed.len() != 6 || !trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(TotpError::BadCode);
    }
    let skew = SKEW_STEPS.min(now_step);
    for step in (now_step - skew)..=(now_step + SKEW_STEPS) {
        if step <= last_step {
            continue;
        }
        if code_at(secret, step)? == trimmed {
            return Ok(step);
        }
    }
    Err(TotpError::Rejected)
}

#[cfg(test)]
mod tests;
