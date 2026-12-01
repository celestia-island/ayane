//! Passkey (WebAuthn) ceremonies for the webmail, on kirino's
//! `auth-webauthn` primitives — the shittim-chest wiring adapted to a
//! state-snapshot store.
//!
//! Posture (mirroring chest, user-mandated): passkeys are a
//! **supplement** to password/OAuth/TOTP sign-in, never an account
//! creation path. Consequences baked in here:
//!
//! * binding a credential requires an established session, and it is
//!   bound to the SESSION's own account — an admin operating another
//!   mailbox through `as` never enrolls onto someone else's account;
//! * sign-in resolves the account **only** through an enrolled
//!   credential row and its owner; nothing is ever inserted on the
//!   login path, and every ceremony step maps to one generic error so a
//!   caller cannot tell unknown credential from bad signature;
//! * ceremonies run through kirino's shared single-use challenge store
//!   (the challenge is burned on any attempt), none-policy attestation
//!   with enforced rpIdHash, and §7.2 assertion verification with the
//!   cloned-credential counter guard. User verification is MANDATORY at
//!   registration and at sign-in (chest P94): a credential the
//!   authenticator did not user-verify is rejected.
//!
//! Configuration (no hardcoded domains): config keys `ayane.webauthn_rp_id`
//! and `ayane.webauthn_origins` (env fallbacks `AYANE_WEBAUTHN_RP_ID` /
//! `AYANE_WEBAUTHN_ORIGINS`). Unset ⇒ every passkey RPC
//! answers `Passkey.NotConfigured`; the login page reads the flag from
//! `session.loginPolicy` and simply offers no passkey entry.

use crate::state::AppState;
use ayane_proto::Address;
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};

use kirino::auth::passport::webauthn as wa;

use crate::rpc::{session_of, update_state, AppError, WsContext};
use crate::session::SessionStore;

/// The RPC error paths this module answers with.
pub const ERR_NOT_CONFIGURED: &str = "Passkey.NotConfigured";
/// The generic ceremony failure: one voice for every failed step.
pub const ERR_INVALID: &str = "Passkey.Invalid";

/// The ceremony configuration, `None` when this deployment offers no
/// passkeys at all.
/// The login-policy discovery document both surfaces serve (`GET
/// /api/auth/login-methods` and `session.loginPolicy`), with the
/// deployment's passkey descriptor appended when an RP id is configured
/// and nothing added otherwise — an unconfigured deployment must not
/// surface a dead entrance.
pub fn with_passkey_entry(app: &AppState, policy: &mut kirino::auth::mode::LoginPolicy) {
    if ceremony_config(app).is_none() {
        return;
    }
    // Do not duplicate: a catalog that already speaks passkeys keeps its
    // own entry.
    if policy.methods.iter().any(|method| {
        matches!(
            method,
            kirino::auth::mode::LoginMethodDescriptor::Passkey { .. }
        )
    }) {
        return;
    }
    policy
        .methods
        .push(kirino::auth::mode::LoginMethodDescriptor::Passkey {
            id: "passkey".to_owned(),
            label: "passkey".to_owned(),
            // The descriptor REQUIRES an href (kirino's shape): this
            // names where a hypothetical HTTP ceremony would start. The
            // webui intercepts the channel and runs the WS RPC instead —
            // nothing navigates here.
            href: "/api/auth/passkey/login".to_owned(),
            icon: None,
        });
}

fn ceremony_config(app: &AppState) -> Option<(String, Vec<String>)> {
    let rp_id = app.config.webauthn_rp_id.clone()?;
    let mut origins = if app.config.webauthn_origins.is_empty() {
        vec![format!("https://{rp_id}")]
    } else {
        app.config.webauthn_origins.clone()
    };
    // An origin whose HOST is not the RP id (or a subdomain of it) can
    // never pass a real ceremony anyway — its clientData fails the origin
    // allowlist while authData carries the RP id hash — so drop it here
    // and keep the configuration self-consistent. No surviving origin
    // means the RP id cannot anchor anything: not offered.
    origins.retain(|origin| {
        origin_host(origin)
            .is_some_and(|host| host == rp_id || host.ends_with(&format!(".{rp_id}")))
    });
    if origins.is_empty() {
        return None;
    }
    Some((rp_id, origins))
}

/// The host of a `scheme://host[:port][/…]` string, lowercased. `None`
/// when the string is not that shape.
fn origin_host(origin: &str) -> Option<String> {
    let rest = origin.split_once("://")?.1;
    let authority = rest.split('/').next()?;
    let host = authority.split(':').next()?.trim().to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

fn not_configured() -> AppError {
    AppError::new(
        ERR_NOT_CONFIGURED,
        "passkey sign-in is not configured on this deployment",
    )
}

/// Generic ceremony failure — never reveals which step failed.
fn invalid() -> AppError {
    AppError::new(ERR_INVALID, "invalid credentials or credential not found")
}

/// Sliding-window rate limiting for the ceremony surfaces, keyed by a
/// caller-supplied bucket (the client address for challenge issuance,
/// the store-resolved credential id for assertion attempts). Process-local
/// by design and by deployment: ayane serves as one process, and the
/// window bounds any lockout a bucket-full state can produce — over-cap
/// events are simply refused without being recorded, so the bucket drains
/// one window after the last admitted attempt no matter how hard the
/// cap is hammered.
///
/// Windows and caps:
/// - challenge issuance — 20 per 10 minutes per address. The shared
///   challenge store caps at 10k with oldest-eviction, so an unthrottled
///   begin loop could evict legitimate in-flight challenges; the cap
///   makes that impossible at any realistic proxy width.
/// - assertion attempts — 5 per 10 minutes per registered credential id,
///   counting failures and successes alike (accounted only after the
///   challenge has burned and the store resolved the id — the presented
///   string alone never picks a bucket). An authenticator that never
///   advances its sign counter is indistinguishable from a cloned one on
///   the wire (the single-use challenge already blocks literal replays),
///   so the throttle is the remaining guard against an attacker who can
///   mint fresh valid signatures at will.
struct Throttle {
    window: std::time::Duration,
    cap: usize,
    events: std::sync::Mutex<std::collections::HashMap<String, Vec<std::time::Instant>>>,
}

impl Throttle {
    fn new(cap: usize, window: std::time::Duration) -> Self {
        Self {
            window,
            cap,
            events: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// Record one event and report whether the bucket stays under the cap.
    /// `None` buckets (unknown address) always pass.
    fn admit(&self, bucket: Option<&str>) -> bool {
        let Some(bucket) = bucket else {
            return true;
        };
        let now = std::time::Instant::now();
        let mut events = self.events.lock().expect("throttle mutex");
        let recent = events.entry(bucket.to_owned()).or_default();
        recent.retain(|at| now.duration_since(*at) < self.window);
        if recent.len() >= self.cap {
            return false;
        }
        recent.push(now);
        true
    }
}

/// Challenge issuance: shared per client address across both ceremony
/// kinds — registration and sign-in draw from the same store capacity.
static BEGIN_LIMIT: std::sync::LazyLock<Throttle> =
    std::sync::LazyLock::new(|| Throttle::new(20, std::time::Duration::from_secs(600)));

/// Assertion attempts: per credential id.
static ASSERT_LIMIT: std::sync::LazyLock<Throttle> =
    std::sync::LazyLock::new(|| Throttle::new(5, std::time::Duration::from_secs(600)));

/// The client address this ceremony arrived from, when the socket layer
/// resolved one.
fn ceremony_ip(ctx: &WsContext) -> Option<&str> {
    ctx.remote_ip.as_deref()
}

fn decode_b64url(value: &str, field: &str) -> Result<Vec<u8>, AppError> {
    wa::base64url_decode(value).map_err(|_| {
        AppError::new(
            "Mail.MalformedParams",
            format!("{field} is not valid base64url"),
        )
    })
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// The account the SESSION owns — passkey enrollment is never performed
/// through the `as` identity switch (an admin operating another mailbox
/// does not enroll onto it).
fn own_account(
    app: &AppState,
    session: &crate::session::Session,
) -> Result<ayane_proto::Account, AppError> {
    let stored = app
        .store
        .load()
        .map_err(|e| AppError::new("Admin.StoreFailed", e.to_string()))?;
    stored
        .desired
        .accounts
        .iter()
        .find(|account| account.address == session.address)
        .cloned()
        .ok_or_else(|| AppError::new("Account.NotFound", "no such account"))
}

// ── account surface (session owner only) ─────────────────────────────────

/// `account.passkey.list` — the enrolled credentials of the session's own
/// account, without their key material.
pub async fn account_list(
    app: &AppState,
    sessions: &SessionStore,
    ctx: &mut WsContext,
    params: &Value,
) -> Result<Value, AppError> {
    let _ = params;
    let session = session_of(sessions, ctx, params)?;
    if ceremony_config(app).is_none() {
        return Err(not_configured());
    }
    let account = own_account(app, &session)?;
    Ok(json!({
        "passkeys": account.passkeys.iter().map(|passkey| json!({
            "id": passkey.id,
            "name": passkey.name,
            "created_at": passkey.created_at,
            "transports": passkey.transports,
        })).collect::<Vec<_>>(),
    }))
}

/// `account.passkey.options` — issue a user-bound registration challenge
/// and the creation options the browser ceremony consumes.
pub async fn account_options(
    app: &AppState,
    sessions: &SessionStore,
    ctx: &mut WsContext,
    params: &Value,
) -> Result<Value, AppError> {
    let _ = params;
    let session = session_of(sessions, ctx, params)?;
    let Some((rp_id, _origins)) = ceremony_config(app) else {
        return Err(not_configured());
    };
    let account = own_account(app, &session)?;
    // The stable user handle, minted once per account and opaque: it
    // ships to remote authenticators (and their sync vendors), so it is
    // NOT the account id — that id keys the state's identity graph and
    // must not become guessable from browser data.
    let handle = match &account.passkey_user_handle {
        Some(existing) => existing.clone(),
        None => {
            let minted = wa::base64url_encode(&{
                let mut raw = [0u8; 16];
                getrandom::fill(&mut raw).map_err(|_| invalid())?;
                raw
            });
            let mut winner = minted.clone();
            update_state(app, &mut |stored| {
                let account = stored
                    .desired
                    .accounts
                    .iter_mut()
                    .find(|account| account.address == session.address)
                    .ok_or_else(|| AppError::new("Account.NotFound", "no such account"))?;
                // A concurrent ceremony may have won the mint: whatever
                // the state now carries is THE handle — this request
                // adopts it (its own candidate is dropped, never stored).
                match &account.passkey_user_handle {
                    Some(won) => winner = won.clone(),
                    None => account.passkey_user_handle = Some(minted.clone()),
                }
                Ok(json!({ "handle": true }))
            })?;
            winner
        }
    };
    let store = wa::WebAuthnChallengeStore::shared().await;
    if !BEGIN_LIMIT.admit(ceremony_ip(ctx)) {
        return Err(AppError::new(
            ERR_INVALID,
            "too many challenges from this address",
        ));
    }
    let challenge = store
        .issue(
            wa::ChallengePurpose::Register,
            Some(session.address.as_str()),
        )
        .await
        .map_err(|_| not_configured())?;
    Ok(json!({
        "rp_name": app.config.webauthn_rp_name.clone().unwrap_or_else(|| "ayane".to_owned()),
        "rp_id": rp_id,
        "user_id_b64": handle,
        "username": account.address.as_str(),
        "display_name": account.display_name,
        "challenge_b64": challenge,
        "exclude_credentials_b64": account
            .passkeys
            .iter()
            .map(|passkey| passkey.id.clone())
            .collect::<Vec<_>>(),
        "require_user_verification": true,
    }))
}

/// `account.passkey.register {id, raw_id_b64, transports,
/// attestation_object_b64, client_data_json_b64, name}` — burn the
/// challenge, verify the none-policy attestation, bind the credential to
/// the session's own account.
pub async fn account_register(
    app: &AppState,
    sessions: &SessionStore,
    ctx: &mut WsContext,
    params: &Value,
) -> Result<Value, AppError> {
    let session = session_of(sessions, ctx, params)?;
    let Some((rp_id, origins)) = ceremony_config(app) else {
        return Err(not_configured());
    };
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| "passkey".to_owned());
    let client_data = decode_b64url(
        params
            .get("client_data_json_b64")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        "client_data_json",
    )
    .map_err(|_| invalid())?;
    let attestation = decode_b64url(
        params
            .get("attestation_object_b64")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        "attestation_object",
    )
    .map_err(|_| invalid())?;
    let transports = params
        .get("transports")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    // Burn the challenge FIRST — any later failure still consumed it.
    let cd = wa::ClientData::parse(&client_data).map_err(|_| invalid())?;
    let store = wa::WebAuthnChallengeStore::shared().await;
    store
        .verify(
            cd.challenge.as_str(),
            wa::ChallengePurpose::Register,
            Some(session.address.as_str()),
        )
        .await
        .map_err(|_| invalid())?;

    let outputs = wa::verify_attestation_none_with_policy(
        &attestation,
        &cd,
        rp_id.as_str(),
        wa::AttestationPolicy {
            require_user_verification: true,
            allowed_origins: &origins,
        },
    )
    .map_err(|_| invalid())?;

    let credential_id = wa::base64url_encode(&outputs.credential.credential_id);
    let public_key_cose = wa::base64url_encode(&outputs.credential.public_key_cose);
    let record = ayane_proto::PasskeyCredential {
        id: credential_id.clone(),
        public_key_cose,
        sign_counter: outputs.sign_count,
        name: name.clone(),
        created_at: unix_secs(),
        transports,
    };
    let mut enrolled = None;
    update_state(app, &mut |stored| {
        let account = stored
            .desired
            .accounts
            .iter_mut()
            .find(|account| account.address == session.address)
            .ok_or_else(|| AppError::new("Account.NotFound", "no such account"))?;
        if account
            .passkeys
            .iter()
            .any(|passkey| passkey.id == credential_id)
        {
            return Err(AppError::new(
                ERR_INVALID,
                "this credential is already enrolled on the account",
            ));
        }
        enrolled = Some(json!({
            "id": record.id,
            "name": record.name,
            "created_at": record.created_at,
            "transports": record.transports,
        }));
        account.passkeys.push(record.clone());
        stored
            .desired
            .validate()
            .map_err(|e| AppError::new("Admin.StateRejected", e.to_string()))?;
        Ok(json!({ "enrolled": true, "passkey": enrolled.clone().expect("just built") }))
    })?;
    Ok(json!({ "enrolled": true, "passkey": enrolled.expect("state updated") }))
}

/// `account.passkey.rename {id, name}` — the label only; the credential
/// itself is untouched.
pub async fn account_rename(
    app: &AppState,
    sessions: &SessionStore,
    ctx: &mut WsContext,
    params: &Value,
) -> Result<Value, AppError> {
    let session = session_of(sessions, ctx, params)?;
    if ceremony_config(app).is_none() {
        return Err(not_configured());
    }
    let id = params
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| AppError::new("Mail.MalformedParams", "name is required"))?
        .to_owned();
    let renamed = update_state(app, &mut |stored| {
        let account = stored
            .desired
            .accounts
            .iter_mut()
            .find(|account| account.address == session.address)
            .ok_or_else(|| AppError::new("Account.NotFound", "no such account"))?;
        let passkey = account
            .passkeys
            .iter_mut()
            .find(|passkey| passkey.id == id)
            .ok_or_else(invalid)?;
        passkey.name = name.clone();
        stored
            .desired
            .validate()
            .map_err(|e| AppError::new("Admin.StateRejected", e.to_string()))?;
        Ok(json!({ "renamed": true }))
    })?;
    Ok(renamed)
}

/// `account.passkey.remove {id}` — drop the credential. Removing the last
/// one is allowed: an account without passkeys signs in the way it did
/// before enrolling any.
pub async fn account_remove(
    app: &AppState,
    sessions: &SessionStore,
    ctx: &mut WsContext,
    params: &Value,
) -> Result<Value, AppError> {
    let session = session_of(sessions, ctx, params)?;
    if ceremony_config(app).is_none() {
        return Err(not_configured());
    }
    let id = params
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let removed = update_state(app, &mut |stored| {
        let account = stored
            .desired
            .accounts
            .iter_mut()
            .find(|account| account.address == session.address)
            .ok_or_else(|| AppError::new("Account.NotFound", "no such account"))?;
        let before = account.passkeys.len();
        account.passkeys.retain(|passkey| passkey.id != id);
        if account.passkeys.len() == before {
            return Err(invalid());
        }
        stored
            .desired
            .validate()
            .map_err(|e| AppError::new("Admin.StateRejected", e.to_string()))?;
        Ok(json!({ "removed": true }))
    })?;
    Ok(removed)
}

// ── session surface (public: the login path) ─────────────────────────────

/// `session.passkeyBegin {address?}` — issue the assertion challenge. An
/// address scopes the ceremony to that account's credentials; without
/// one the ceremony is discoverable (the authenticator picks, the
/// account is resolved by the credential row alone).
pub async fn session_begin(
    app: &AppState,
    ctx: &WsContext,
    params: &Value,
) -> Result<Value, AppError> {
    let Some((rp_id, _origins)) = ceremony_config(app) else {
        return Err(not_configured());
    };
    let requested = params
        .get("address")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|raw| !raw.is_empty());
    let stored = app
        .store
        .load()
        .map_err(|e| AppError::new("Admin.StoreFailed", e.to_string()))?;
    let scoped = match requested {
        // A bare local part resolves the way `session.login` does — the
        // common single-domain case users type.
        Some(raw) => Some(Address::parse(raw).map_err(|_| invalid())?),
        None => None,
    };
    let allow = scoped
        .as_ref()
        .map(|address| {
            stored
                .desired
                .accounts
                .iter()
                .filter(|account| &account.address == address)
                .flat_map(|account| account.passkeys.iter().map(|passkey| passkey.id.clone()))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if let Some(address) = scoped.as_ref() {
        // Do not leak whether the address exists: an unknown account
        // still gets a challenge, and its assertion can only fail.
        let _ = address;
    }
    let store = wa::WebAuthnChallengeStore::shared().await;
    if !BEGIN_LIMIT.admit(ceremony_ip(ctx)) {
        return Err(AppError::new(
            ERR_INVALID,
            "too many challenges from this address",
        ));
    }
    let challenge = store
        .issue(wa::ChallengePurpose::Authenticate, None)
        .await
        .map_err(|_| not_configured())?;
    Ok(json!({
        "rp_id": rp_id,
        "challenge_b64": challenge,
        "allow_credentials_b64": allow,
        "require_user_verification": true,
    }))
}

/// `session.passkeyLogin {id, authenticator_data_b64, client_data_json_b64,
/// signature_b64}` — resolve the credential's owner, verify the §7.2
/// assertion, persist the counter, mint the session. The mint mirrors the
/// password login's answer exactly.
pub async fn session_assert(
    app: &AppState,
    sessions: &SessionStore,
    ctx: &mut WsContext,
    params: &Value,
) -> Result<Value, AppError> {
    let Some((rp_id, origins)) = ceremony_config(app) else {
        return Err(not_configured());
    };
    let response_id = params
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let authenticator = decode_b64url(
        params
            .get("authenticator_data_b64")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        "authenticator_data",
    )
    .map_err(|_| invalid())?;
    let client_data = decode_b64url(
        params
            .get("client_data_json_b64")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        "client_data_json",
    )
    .map_err(|_| invalid())?;
    let signature = decode_b64url(
        params
            .get("signature_b64")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        "signature",
    )
    .map_err(|_| invalid())?;

    let cd = wa::ClientData::parse(&client_data).map_err(|_| invalid())?;
    let store = wa::WebAuthnChallengeStore::shared().await;
    // Burn the challenge FIRST — any later failure still consumed it.
    store
        .verify(
            cd.challenge.as_str(),
            wa::ChallengePurpose::Authenticate,
            None,
        )
        .await
        .map_err(|_| invalid())?;

    let stored = app
        .store
        .load()
        .map_err(|e| AppError::new("Admin.StoreFailed", e.to_string()))?;
    // The owner is resolved ONLY through an enrolled credential row; the
    // assertion is then verified against THAT row's values, never against
    // a userHandle-supplied record. A credential id bound to two accounts
    // makes resolution ambiguous and is refused outright (validate()
    // guards the write path; the assertion defends it too).
    let candidates: Vec<_> = stored
        .desired
        .accounts
        .iter()
        .filter_map(|account| {
            account
                .passkeys
                .iter()
                .find(|passkey| passkey.id == response_id)
                .map(|passkey| (account, passkey))
        })
        .collect();
    if candidates.len() != 1 {
        return Err(invalid());
    }
    let (owner, passkey) = candidates[0];
    // Throttle ONLY here — after the challenge burned and the credential
    // resolved against the store. The bucket key is the REGISTERED id,
    // never the caller-supplied string: a garbage id never reaches a
    // bucket (it costs a burned challenge, itself capped per address),
    // and the presented id cannot pick a bucket the store disagrees
    // with. Successes and failures both count — an authenticator whose
    // counter never advances is wire-indistinguishable from a clone, so
    // fresh valid signatures have to draw from the same budget. The
    // flip side is bounded by design: over-cap events are not recorded,
    // so the widest lockout this can produce is one window, and it is
    // enforceable only while ayane runs as one process.
    if !ASSERT_LIMIT.admit(Some(passkey.id.as_str())) {
        return Err(AppError::new(
            ERR_INVALID,
            "too many attempts for this credential",
        ));
    }
    let stored_cose = wa::base64url_decode(&passkey.public_key_cose).map_err(|_| invalid())?;
    let stored_id = wa::base64url_decode(&passkey.id).map_err(|_| invalid())?;
    let response_id_bytes = wa::base64url_decode(&response_id).map_err(|_| invalid())?;
    let outcome = wa::verify_assertion(
        &stored_id,
        &stored_cose,
        passkey.sign_counter,
        &response_id_bytes,
        &authenticator,
        &signature,
        &client_data,
        &wa::AssertionExpectations {
            rp_id,
            challenge_b64: cd.challenge.clone(),
            allowed_origins: origins,
            require_user_verification: true,
        },
    )
    .map_err(|_| invalid())?;

    let new_counter = outcome.sign_count;
    let address = owner.address.clone();
    update_state(app, &mut |stored| {
        let account = stored
            .desired
            .accounts
            .iter_mut()
            .find(|account| account.address == address)
            .ok_or_else(invalid)?;
        let passkey = account
            .passkeys
            .iter_mut()
            .find(|passkey| passkey.id == response_id)
            .ok_or_else(invalid)?;
        // Compare-and-set against the row as it is NOW: a concurrent
        // login for the same credential may have already advanced the
        // counter past this assertion's — writing ours back would LOWER
        // it and reopen replay until the count caught up again.
        //
        // Counters that stay at zero are exempt: authenticators without
        // a counter never advance it, and kirino's verifier already
        // accepts their (0, 0) shape. For anything that HAS advanced,
        // strict growth stays mandatory — an equal or lower count is
        // the clone signature.
        if (passkey.sign_counter > 0 || new_counter > 0) && new_counter <= passkey.sign_counter {
            return Err(invalid());
        }
        passkey.sign_counter = new_counter;
        stored
            .desired
            .validate()
            .map_err(|e| AppError::new("Admin.StateRejected", e.to_string()))?;
        Ok(json!({ "counter": true }))
    })?;

    let (token, session) = sessions
        .login_passkey(app.store.as_ref(), owner.address.clone())
        .map_err(|_| invalid())?;
    ctx.token = Some(token.clone());
    Ok(json!({
        "token": token,
        "address": session.address.as_str(),
        "display_name": session.display_name,
        "admin": session.admin,
    }))
}
