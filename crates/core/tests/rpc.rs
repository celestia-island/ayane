//! JSON-RPC surface contract tests: envelope shape, error paths, session
//! gates. These drive `handle_one` directly — the socket plumbing is thin
//! frame in/out and needs no test doubles — except for the handshake gate,
//! which is the HTTP layer's own: that one opens a real socket.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::StatusCode;
use axum::Router;
use serde_json::{json, Value};
use tower::ServiceExt;

use ayane::state::AppState;
use ayane::transport::RpcSurface;
use ayane_store::{password, RedbStateStore, StateStore, StoredState};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ayane-rpc-{tag}-{}", uuid::Uuid::new_v4()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

const PASSWORD: &str = "correct-horse-battery";
const RP_ID: &str = "example.test";
const ORIGIN: &str = "https://example.test";
/// The fixture account's id, fixed so the shared mailbox can name it.
const ACCOUNT_ID: uuid::Uuid = uuid::Uuid::nil();
const ADMIN: &str = "admin-secret-token";

async fn surface(tag: &str) -> (RpcSurface, PathBuf) {
    seeded_surface(tag, demo_accounts(), false).await
}

/// [`surface`] with the caller's account roster — the announced-factor
/// tests need an account that already holds a credential row.
async fn surface_with(
    tag: &str,
    accounts: Vec<ayane_proto::Account>,
    webauthn: bool,
) -> (RpcSurface, PathBuf) {
    seeded_surface(tag, accounts, webauthn).await
}

/// The stock single-account seed every control-plane test has always had.
fn demo_accounts() -> Vec<ayane_proto::Account> {
    vec![ayane_proto::Account {
        id: ACCOUNT_ID,
        address: ayane_proto::Address::parse("test@example.test").expect("addr"),
        display_name: "Test".to_owned(),
        quota_bytes: 0,
        totp: None,
        passkeys: Vec::new(),
        role: ayane_proto::AccountRole::User,
        admin: false,
        passkey_user_handle: None,
    }]
}

/// A surface whose account roster and webauthn posture the caller picks:
/// the passkey ceremony tests need a relying-party configuration and
/// accounts that already carry enrolled credentials.
async fn seeded_surface(
    tag: &str,
    accounts: Vec<ayane_proto::Account>,
    webauthn: bool,
) -> (RpcSurface, PathBuf) {
    // The default posture: no provider catalog (`AuthState::local`). The
    // sign-in surfaces that need REAL provider entries go through the
    // catalog-taking variant below instead of hand-building a surface.
    seeded_surface_with_catalog(tag, accounts, webauthn, None).await
}

/// [`seeded_surface`], plus the provider catalog the deployment would read
/// from its environment. `None` keeps the local (provider-less) posture.
///
/// Extracted for the login-policy pin (2026-12-02 review): that test used
/// to inline the whole seed + config + `AppState` + `RpcSurface` block just
/// to hand `AuthState` a catalog, which duplicated this function's setup and
/// drifted from it the moment either changed.
async fn seeded_surface_with_catalog(
    tag: &str,
    accounts: Vec<ayane_proto::Account>,
    webauthn: bool,
    catalog: Option<ayane::auth::ProviderCatalog>,
) -> (RpcSurface, PathBuf) {
    let root = temp_dir(tag);
    let store = RedbStateStore::open(root.join("store.redb")).expect("store");
    let mut hashes = std::collections::HashMap::new();
    hashes.insert(
        "test@example.test".to_owned(),
        password::hash_password(PASSWORD).expect("hash"),
    );
    let stored = StoredState {
        desired: ayane_proto::DesiredState {
            domains: vec![ayane_proto::MailDomain {
                name: "example.test".to_owned(),
                catch_all: None,
                enabled: true,
                dkim: None,
            }],
            accounts,
            // A shared mailbox the account is a member of, so the send leg
            // that judges the *header* sender has something to judge: the
            // From picker's 公共信箱 entry.
            shared: vec![ayane_proto::SharedMailbox {
                id: uuid::Uuid::new_v4(),
                address: ayane_proto::Address::parse("team@example.test").expect("addr"),
                members: vec![ACCOUNT_ID],
            }],
            ..Default::default()
        },
        password_hashes: hashes,
        external_identities: Vec::new(),
    };
    store.save(&stored).expect("seed");
    let config = ayane::config::Config {
        webauthn_rp_id: webauthn.then(|| RP_ID.to_owned()),
        webauthn_origins: webauthn.then(|| ORIGIN.to_owned()).into_iter().collect(),
        webauthn_rp_name: None,
        listen: "127.0.0.1:3023".parse().expect("listen"),
        log_filter: String::new(),
        state_dir: root.join("state"),
        admin_token: Some(ADMIN.to_owned()),
        compose_file: root.join("docker-compose.yml"),
        cert_file: None,
        rpc_wire_mode: Default::default(),
        // The mail section is off in every control-plane test: what an
        // installation that has not enabled it gets, so no port is bound.
        // The roots are spelled absolutely even so: a test that reaches the
        // mail methods (a granted `mail.send` stages into the spool) must
        // write under this test's temporary root, never the process's cwd —
        // `MailConfig::default()`'s relative roots are resolved against the
        // state directory by `from_env`, and nothing here went through it.
        mail: ayane::config::MailConfig {
            spool_root: root.join("state/spool"),
            mail_root: root.join("state/mail"),
            state_path: root.join("state/desired-state.json"),
            ..ayane::config::MailConfig::default()
        },
    };
    let app = AppState {
        store: Arc::new(store),
        driver: Arc::new(ayane::driver::RecordingDriver::new(
            root.join("docker-compose.yml"),
        )),
        config: Arc::new(config),
        // The crate's own inert fetcher: discovery never leaves the
        // process (a provider sign-in would, and these tests do not).
        auth: Arc::new(match catalog {
            None => ayane::auth::AuthState::local(),
            Some(catalog) => ayane::auth::AuthState::new(catalog, Arc::new(ayane::auth::NoFetcher)),
        }),
        mail_health: None,
        pending_totp: std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        wire: ayane::transport::WireFace::dual(),
    };
    let surface = RpcSurface {
        app,
        sessions: Arc::new(ayane::session::SessionStore::new()),
    };
    (surface, root)
}

/// A catalog carrying the family IdP alone — the production shape the
/// login page serves (Celestia ID is the one provider lane).
fn celestia_catalog() -> ayane::auth::ProviderCatalog {
    ayane::auth::ProviderCatalog::from_env_with(|name| match name {
        ayane::auth::CELESTIA_CLIENT_ID_ENV => Some("cid-celestia".to_owned()),
        ayane::auth::CELESTIA_CLIENT_SECRET_ENV => Some("secret-celestia".to_owned()),
        ayane::auth::PUBLIC_BASE_URL_ENV => Some("https://mail.example.test".to_owned()),
        _ => None,
    })
    .expect("catalog")
}

async fn call(surface: &RpcSurface, request: Value) -> Value {
    let mut ctx = ayane::rpc::WsContext::new();
    let text = ayane::transport::handle_one_for_tests(surface, &mut ctx, &request.to_string())
        .await
        .expect("reply for request");
    serde_json::from_str(&text).expect("json reply")
}

#[tokio::test]
async fn ping_answers_result() {
    let (surface, _root) = surface("ping").await;
    let reply = call(&surface, rpc_request("session.ping", json!({}), json!(1))).await;
    assert_eq!(reply["result"]["ok"], json!(true));
}

#[tokio::test]
async fn unknown_method_is_32601() {
    let (surface, _) = surface("unknown").await;
    let reply = call(&surface, rpc_request("nope.nope", json!({}), json!(2))).await;
    assert_eq!(reply["error"]["code"], json!(-32601));
}

#[tokio::test]
async fn malformed_json_is_32700() {
    let (surface, _) = surface("malformed").await;
    let mut ctx = ayane::rpc::WsContext::new();
    let text = ayane::transport::handle_one_for_tests(&surface, &mut ctx, "{ not json")
        .await
        .expect("reply");
    let reply: Value = serde_json::from_str(&text).expect("json");
    assert_eq!(reply["error"]["code"], json!(-32700));
}

#[tokio::test]
async fn notifications_are_never_answered() {
    let (surface, _) = surface("notify").await;
    let mut ctx = ayane::rpc::WsContext::new();
    // A notification carries NO id member at all (`id: null` is a valid,
    // discouraged id and must be answered).
    let notification = json!({ "jsonrpc": "2.0", "method": "session.ping", "params": {} });
    assert!(
        ayane::transport::handle_one_for_tests(&surface, &mut ctx, &notification.to_string())
            .await
            .is_none(),
        "notifications must produce no reply"
    );
}

/// A passkey-holding account: the 2026-12-04 announced-factor posture.
/// One credential row, no TOTP — the shape a chest-style enrollee has.
fn account_with_passkey() -> Vec<ayane_proto::Account> {
    let mut accounts = demo_accounts();
    accounts[0].passkeys = vec![ayane_proto::PasskeyCredential {
        id: "dGVzdC1jcmVk".to_owned(),
        public_key_cose: "AQID".to_owned(),
        sign_counter: 0,
        name: "Test key".to_owned(),
        created_at: 0,
        transports: Vec::new(),
    }];
    accounts[0].passkey_user_handle = Some("dGVzdC1oYW5kbGU".to_owned());
    accounts
}

#[tokio::test]
async fn a_passkey_holding_account_announces_passkey_on_the_wire() {
    // MUT:announced-factors-wire — the RPC's `factors` is the account's own
    // set, not a hardcoded `["totp"]`: the contract test on the webui side
    // can only read source text; this pins the wire. Three parallel
    // reviewers found the Rust side had no pin on the JSON body at all.
    let (surface, _) = surface_with("announced-passkey", account_with_passkey(), false).await;
    let reply = call(
        &surface,
        rpc_request(
            "session.login",
            json!({ "address": "test@example.test", "password": PASSWORD }),
            json!(7),
        ),
    )
    .await;
    assert!(reply.get("error").is_none(), "{reply}");
    assert_eq!(reply["result"]["totp_required"], json!(true), "{reply}");
    assert_eq!(reply["result"]["factors"], json!(["passkey"]), "{reply}");
    // No token leaves on the factor arm.
    assert!(reply["result"]["token"].is_null(), "{reply}");
}

#[tokio::test]
async fn a_passkey_only_account_is_not_bypassed_with_a_code_on_the_wire() {
    // MUT:passkey-not-bypassable — the password arm never mints for a passkey-only account, whatever
    // code is stuffed in: the factor is still asked for, by name.
    let (surface, _) = surface_with("announced-bypass", account_with_passkey(), false).await;
    let reply = call(
        &surface,
        rpc_request(
            "session.login",
            json!({ "address": "test@example.test", "password": PASSWORD, "totp_code": "000000" }),
            json!(8),
        ),
    )
    .await;
    assert!(reply.get("error").is_none(), "{reply}");
    assert_eq!(reply["result"]["totp_required"], json!(true), "{reply}");
    assert_eq!(reply["result"]["factors"], json!(["passkey"]), "{reply}");
    assert!(reply["result"]["token"].is_null(), "{reply}");
}

#[tokio::test]
async fn the_unlock_wire_refuses_a_passkey_only_account() {
    // MUT:unlock-wire — the unlock handler's FactorRequired mapping was the
    // exact surface the S0 lived on and had ZERO wire coverage: both other
    // wire tests drive `session.login` only. A locked provider session on a
    // passkey-only account must be told which factor to use, and a stuffed
    // code must not clear it.
    let (surface, _) = surface_with("unlock-wire", account_with_passkey(), false).await;
    // A locked provider session, minted the way a hand-off would.
    let locked = surface
        .sessions
        .mint_provider(
            ayane_proto::Address::parse("test@example.test").expect("addr"),
            "Test".to_owned(),
            false,
            None,
            false,
        )
        .expect("a locked provider session");
    let token = locked.0;
    let reply = call(
        &surface,
        rpc_request(
            "session.unlockMailbox",
            json!({ "token": token, "password": PASSWORD }),
            json!(9),
        ),
    )
    .await;
    assert!(reply.get("error").is_none(), "{reply}");
    assert_eq!(reply["result"]["totp_required"], json!(true), "{reply}");
    // The no-code reply names the factor too — R7-B's R11: hardcoding
    // `["totp"]` in the unlock arm survived on the stuffed-code reply
    // alone, because this first assertion was missing.
    assert_eq!(reply["result"]["factors"], json!(["passkey"]), "{reply}");

    // MUT:passkey-not-bypassable — and the stuffed code does not unlock it.
    let reply = call(
        &surface,
        rpc_request(
            "session.unlockMailbox",
            json!({ "token": token, "password": PASSWORD, "totp_code": "000000" }),
            json!(10),
        ),
    )
    .await;
    assert!(reply.get("error").is_none(), "{reply}");
    assert_eq!(reply["result"]["totp_required"], json!(true), "{reply}");
    assert_eq!(reply["result"]["factors"], json!(["passkey"]), "{reply}");
}

#[tokio::test]
async fn wrong_password_is_a_path_error() {
    let (surface, _) = surface("badpw").await;
    let reply = call(
        &surface,
        rpc_request(
            "session.login",
            json!({ "address": "test@example.test", "password": "wrong" }),
            json!(3),
        ),
    )
    .await;
    assert_eq!(reply["error"]["code"], json!(-32000));
    assert_eq!(
        reply["error"]["message"].as_str().expect("message"),
        "Session.InvalidCredentials: address or password is wrong"
    );
}

#[tokio::test]
async fn a_mailbox_session_reads_an_empty_maildir_as_empty() {
    let (surface, _) = surface("mailgate").await;
    let login = call(
        &surface,
        rpc_request(
            "session.login",
            json!({ "address": "test@example.test", "password": PASSWORD }),
            json!(1),
        ),
    )
    .await;
    let token = login["result"]["token"].as_str().expect("token").to_owned();
    assert_eq!(login["result"]["address"], "test@example.test");

    // The read path walks this process's mail root, which the default
    // `MailConfig` places under the state directory — a directory nothing
    // has written to in this fixture. A folder that does not exist lists as
    // empty, which is the honest answer for a fresh account.
    let reply = call(
        &surface,
        rpc_request("mail.list", json!({ "token": token }), json!(2)),
    )
    .await;
    assert!(reply.get("error").is_none(), "{reply}");
    assert_eq!(reply["result"]["total"], 0, "{reply}");
    assert_eq!(reply["result"]["mailbox"], "INBOX", "{reply}");
}

/// An admin-token session is not a mailbox session, and the mail methods say
/// so. It is minted with the synthetic address `admin@localhost` and no
/// password, so `mailbox_locked()` is false for it — the "mailbox session
/// required" gate is what keeps it out of a mailbox it never proved.
#[tokio::test]
async fn an_admin_session_cannot_read_a_mailbox() {
    let (surface, _) = surface("admingate-mail").await;
    let admin = call(
        &surface,
        rpc_request("session.adminLogin", json!({ "token": ADMIN }), json!(1)),
    )
    .await;
    let token = admin["result"]["token"]
        .as_str()
        .expect("admin token")
        .to_owned();

    for (method, params) in [
        ("mail.list", json!({})),
        ("mail.read", json!({ "uid": "1700000000.M1P2Q3.host:2," })),
        ("mail.listStarred", json!({})),
        (
            "mail.send",
            json!({ "to": "boss@example.test", "subject": "x", "body": "y" }),
        ),
    ] {
        let mut params = params;
        params["token"] = json!(token);
        let reply = call(&surface, rpc_request(method, params, json!(2))).await;
        assert_eq!(
            reply["error"]["message"], "Session.Required: mailbox session required",
            "{method} must refuse an admin session: {reply}"
        );
    }
}

#[tokio::test]
async fn admin_methods_require_an_admin_session() {
    let (surface, _) = surface("admingate").await;
    // Anonymous.
    let reply = call(
        &surface,
        rpc_request("admin.state.get", json!({}), json!(1)),
    )
    .await;
    assert_eq!(
        reply["error"]["message"].as_str().expect("m"),
        "Session.Required: login first"
    );

    // A mailbox session is NOT an admin session.
    let login = call(
        &surface,
        rpc_request(
            "session.login",
            json!({ "address": "test@example.test", "password": PASSWORD }),
            json!(2),
        ),
    )
    .await;
    let token = login["result"]["token"].as_str().expect("token");
    let reply = call(
        &surface,
        rpc_request("admin.state.get", json!({ "token": token }), json!(3)),
    )
    .await;
    assert_eq!(
        reply["error"]["message"].as_str().expect("m"),
        // The graded gate: this seed account is a PLAIN USER, so even the
        // read tier (auditor) is above it. The message names the tier the
        // caller lacks.
        "Admin.Forbidden: auditor authority required"
    );

    // Admin login opens the gate and the state flows back.
    let admin = call(
        &surface,
        rpc_request("session.adminLogin", json!({ "token": ADMIN }), json!(4)),
    )
    .await;
    assert_eq!(admin["result"]["ok"], json!(true));
    let admin_token = admin["result"]["token"].as_str().expect("admin token");
    let state = call(
        &surface,
        rpc_request("admin.state.get", json!({ "token": admin_token }), json!(5)),
    )
    .await;
    assert_eq!(state["result"]["domains"][0]["name"], "example.test");
}

/// The send-identity path of `mail.send`, observed without a mail server: a
/// From the policy GRANTS runs through the composer and is staged in this
/// process's own queue (`queued: true`), while a From it REFUSES is answered
/// by `resolve_send_identity` first and never reaches the spool. That
/// difference is the assertion: the switch changes which refusal the caller
/// sees, not merely whether the send works.
#[tokio::test]
async fn mail_send_accepts_a_tagged_from_only_when_the_switch_is_on() {
    let (surface, _) = surface("fromvariants").await;
    let login = call(
        &surface,
        rpc_request(
            "session.login",
            json!({ "address": "test@example.test", "password": PASSWORD }),
            json!(1),
        ),
    )
    .await;
    let token = login["result"]["token"].as_str().expect("token").to_owned();

    let admin = call(
        &surface,
        rpc_request("session.adminLogin", json!({ "token": ADMIN }), json!(2)),
    )
    .await;
    let admin_token = admin["result"]["token"]
        .as_str()
        .expect("admin token")
        .to_owned();

    let send = |from: &str| {
        rpc_request(
            "mail.send",
            json!({
                "token": token,
                "to": "boss@example.test",
                "subject": "variant",
                "body": "body",
                "from": from,
            }),
            json!(9),
        )
    };
    // The reply's path-style message, or a marker when the call succeeded
    // (a granted send stages itself in this process's own queue and does not
    // need anything listening beside it).
    fn message(reply: &Value) -> String {
        reply["error"]["message"]
            .as_str()
            .map_or_else(|| format!("unexpected success: {reply}"), str::to_owned)
    }

    // Switch off (the seeded default): the tagged From is refused before the
    // relay is ever touched.
    let refused = call(&surface, send("test+news@example.test")).await;
    assert_eq!(
        message(&refused),
        "Mail.BadRecipient: that shared mailbox does not belong to this account"
    );

    // Turn the outbound plus switch on through the admin policy surface.
    let saved = call(
        &surface,
        rpc_request(
            "admin.policy.put",
            json!({
                "token": admin_token,
                "allowlist": [],
                "denylist": [],
                "variants": { "outbound_plus": true },
            }),
            json!(3),
        ),
    )
    .await;
    assert_eq!(saved["result"]["saved"], json!(true), "{saved}");

    // The same tagged From is now granted: the message is staged in this
    // process's queue. (The envelope sender stays the account — `compose`
    // pins it — so the variant only ever changes the From header.)
    let granted = call(&surface, send("test+news@example.test")).await;
    assert!(
        granted.get("error").is_none() && granted["result"]["queued"] == json!(true),
        "a granted variant must be queued, got {granted}"
    );
    // The dot switch is still off, so a dotted From stays refused.
    let dotted = call(&surface, send("te.st@example.test")).await;
    assert_eq!(
        message(&dotted),
        "Mail.BadRecipient: that shared mailbox does not belong to this account"
    );

    // Both switches on: the dotted form is granted too.
    let saved = call(
        &surface,
        rpc_request(
            "admin.policy.put",
            json!({
                "token": admin_token,
                "allowlist": [],
                "denylist": [],
                "variants": { "outbound_plus": true, "outbound_dots": true },
            }),
            json!(4),
        ),
    )
    .await;
    assert_eq!(saved["result"]["saved"], json!(true), "{saved}");
    let dotted = call(&surface, send("te.st@example.test")).await;
    assert!(
        dotted.get("error").is_none() && dotted["result"]["queued"] == json!(true),
        "a granted dotted variant must be queued, got {dotted}"
    );
}

/// `mail.send` runs the operator's sender rules before it writes anything: a
/// deny-listed sender is refused at the door, the same answer the submission
/// listener gives an SMTP client with the same reverse-path.
#[tokio::test]
async fn mail_send_refuses_a_deny_listed_sender() {
    let (surface, _) = surface("senddeny").await;
    let login = call(
        &surface,
        rpc_request(
            "session.login",
            json!({ "address": "test@example.test", "password": PASSWORD }),
            json!(1),
        ),
    )
    .await;
    let token = login["result"]["token"].as_str().expect("token").to_owned();
    // The policy is edited under the admin token, the way an operator does.
    let admin = call(
        &surface,
        rpc_request("session.adminLogin", json!({ "token": ADMIN }), json!(2)),
    )
    .await;
    let admin_token = admin["result"]["token"]
        .as_str()
        .expect("admin token")
        .to_owned();

    let send = |token: &str| {
        rpc_request(
            "mail.send",
            json!({
                "token": token,
                "to": "boss@example.test",
                "subject": "denied",
                "body": "body",
            }),
            json!(7),
        )
    };

    // The fixture's policy has an empty deny list: the send is accepted into
    // the queue (whether the recipient is reachable is the delivery layer's
    // business, not this handler's).
    let allowed = call(&surface, send(&token)).await;
    assert!(allowed.get("error").is_none(), "{allowed}");

    // Deny the sender's own domain through the policy surface, then send
    // again: the rule that judges a sender is what refuses it.
    let saved = call(
        &surface,
        rpc_request(
            "admin.policy.put",
            json!({
                "token": admin_token,
                "allowlist": [],
                "denylist": ["@example.test"],
                "variants": {},
            }),
            json!(3),
        ),
    )
    .await;
    assert_eq!(saved["result"]["saved"], json!(true), "{saved}");

    let denied = call(&surface, send(&token)).await;
    assert_eq!(
        denied["error"]["message"], "Mail.Rejected: the policy refuses this sender",
        "a deny-listed sender must be refused before anything is written: {denied}"
    );
}

/// A deny list on the address the *recipient reads* stops the send, even
/// when the envelope sender is a different address that is not denied.
///
/// Sending from a shared mailbox is exactly that shape: the envelope is the
/// account (it is what authenticated), the `From:` is the shared address. A
/// rule written against that address has to bind the header too, or the
/// operator's rule is bypassed by the From picker.
#[tokio::test]
async fn mail_send_refuses_a_deny_listed_from_header() {
    let (surface, _) = surface("senddenyfrom").await;
    let login = call(
        &surface,
        rpc_request(
            "session.login",
            json!({ "address": "test@example.test", "password": PASSWORD }),
            json!(1),
        ),
    )
    .await;
    let token = login["result"]["token"].as_str().expect("token").to_owned();
    let admin = call(
        &surface,
        rpc_request("session.adminLogin", json!({ "token": ADMIN }), json!(2)),
    )
    .await;
    let admin_token = admin["result"]["token"]
        .as_str()
        .expect("admin token")
        .to_owned();

    // Deny the shared address only; the account's own address stays allowed.
    let saved = call(
        &surface,
        rpc_request(
            "admin.policy.put",
            json!({
                "token": admin_token,
                "allowlist": [],
                "denylist": ["team@example.test"],
                "variants": {},
            }),
            json!(3),
        ),
    )
    .await;
    assert_eq!(saved["result"]["saved"], json!(true), "{saved}");

    let send_as_team = rpc_request(
        "mail.send",
        json!({
            "token": token,
            "to": "boss@example.test",
            "subject": "from the shared mailbox",
            "body": "body",
            "from": "team@example.test",
        }),
        json!(4),
    );
    let denied = call(&surface, send_as_team).await;
    assert_eq!(
        denied["error"]["message"], "Mail.Rejected: the policy refuses this sender",
        "the From the recipient reads is judged too: {denied}"
    );

    // The same account sending as itself is still allowed: the rule names one
    // address, and the other is untouched.
    let own = call(
        &surface,
        rpc_request(
            "mail.send",
            json!({
                "token": token,
                "to": "boss@example.test",
                "subject": "from the account",
                "body": "body",
            }),
            json!(5),
        ),
    )
    .await;
    assert!(own.get("error").is_none(), "{own}");
}

fn rpc_request(method: &str, params: Value, id: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
}

/// An admin token for this fixture, minted through `session.adminLogin`.
async fn admin_token(surface: &RpcSurface) -> String {
    let reply = call(
        surface,
        rpc_request("session.adminLogin", json!({ "token": ADMIN }), json!(0)),
    )
    .await;
    reply["result"]["token"]
        .as_str()
        .expect("admin token")
        .to_owned()
}

// ── ③ the DKIM selector has a write channel ─────────────────────────────

/// The selector a domain signs with had **no** RPC: `signers_from_env` reads
/// `state.domains[i].dkim.selector`, and the only writer of that field was the
/// panel's raw JSON editor. This is the channel, and the assertion is the
/// whole chain it exists for — the selector lands in the state, the stored
/// state validates, and `signers_from_env` (the function the engine's DKIM
/// step calls) then produces a signer for that domain.
///
/// The key comes from an environment variable, as it does in a deployment: the
/// state never carries it. The fixture pair is the same throwaway RSA-2048 key
/// `crates/smtpd/tests/outbound.rs` signs with, registered in
/// `_ledger/tool-exemptions.md`.
#[tokio::test]
async fn setting_a_dkim_selector_over_rpc_is_what_makes_a_domain_sign() {
    const FIXTURE_KEY: &str = include_str!("../../smtpd/tests/fixtures/dkim-private.pem");
    const VARIABLE: &str = "AYANE_RPC_L946_DKIM_KEY_example_test";
    let (surface, _root) = surface("dkimrpc").await;
    let token = admin_token(&surface).await;

    // Before: the fixture's domain has no selector, so nothing signs.
    let stored = surface.app.store.load().expect("load");
    assert!(
        ayane_smtpd::outbound::signers_from_env(&stored.desired, VARIABLE)
            .expect("no selector is not an error")
            .is_empty(),
        "the precondition: no selector, no signer"
    );

    // The write.
    let reply = call(
        &surface,
        rpc_request(
            "admin.domain.dkim.put",
            json!({ "token": token, "domain": "example.test", "selector": "ayane" }),
            json!(1),
        ),
    )
    .await;
    assert!(reply.get("error").is_none(), "{reply}");
    assert_eq!(reply["result"]["saved"], json!(true), "{reply}");
    assert_eq!(
        reply["result"]["requires_restart"],
        json!(true),
        "the keys are loaded at start, and the answer says so: {reply}"
    );

    // The state carries it (read back through the panel's own read path)…
    let state = call(
        &surface,
        rpc_request("admin.state.get", json!({ "token": token }), json!(2)),
    )
    .await;
    assert_eq!(
        state["result"]["domains"][0]["dkim"]["selector"], "ayane",
        "{state}"
    );

    // … and the signer set the engine builds from it has the domain.
    std::env::set_var(VARIABLE, FIXTURE_KEY);
    let stored = surface.app.store.load().expect("load");
    let signed = ayane_smtpd::outbound::signers_from_env(&stored.desired, VARIABLE)
        .expect("a selector and a key produce a signer");
    assert_eq!(
        signed.keys().collect::<Vec<_>>(),
        vec![&"example.test".to_owned()],
        "the domain the selector was set on is the domain that signs"
    );
    // The key stayed in the environment: the state holds the selector only.
    assert!(
        stored.desired.domains[0]
            .dkim()
            .expect("dkim")
            .private_key
            .is_none(),
        "the snapshot never carries the signing key"
    );
    std::env::remove_var(VARIABLE);

    // An empty selector is the "sign nothing here" write, not an error.
    let reply = call(
        &surface,
        rpc_request(
            "admin.domain.dkim.put",
            json!({ "token": token, "domain": "example.test", "selector": "" }),
            json!(3),
        ),
    )
    .await;
    assert!(reply.get("error").is_none(), "{reply}");
    let stored = surface.app.store.load().expect("load");
    assert!(
        stored.desired.domains[0].dkim().is_none(),
        "cleared: {stored:?}"
    );
}

/// The refusals: a selector that could never be published as the left half of
/// `<selector>._domainkey.<domain>`, a selector sent for a domain this instance
/// does not host, and an anonymous caller.
#[tokio::test]
async fn the_dkim_selector_write_refuses_what_it_cannot_publish() {
    let (surface, _root) = surface("dkimrpc-refuse").await;
    let token = admin_token(&surface).await;

    for selector in ["", "has.a.dot", "-leading", "trailing-", &"a".repeat(64)] {
        let reply = call(
            &surface,
            rpc_request(
                "admin.domain.dkim.put",
                json!({ "token": token, "domain": "example.test", "selector": selector }),
                json!(1),
            ),
        )
        .await;
        // The empty one is the documented clear; the rest are refused by the
        // snapshot's own selector law, with the domain named.
        if selector.is_empty() {
            assert!(reply.get("error").is_none(), "empty clears: {reply}");
            continue;
        }
        assert_eq!(
            reply["error"]["message"]
                .as_str()
                .expect("message")
                .split(':')
                .next(),
            Some("Admin.MalformedSelector"),
            "{selector:?} must be refused by validation: {reply}"
        );
        let stored = surface.app.store.load().expect("load");
        assert!(
            stored.desired.domains[0].dkim().is_none(),
            "a refused write writes nothing: {stored:?}"
        );
    }

    let reply = call(
        &surface,
        rpc_request(
            "admin.domain.dkim.put",
            json!({ "token": token, "domain": "nothosted.test", "selector": "ayane" }),
            json!(2),
        ),
    )
    .await;
    assert_eq!(
        reply["error"]["message"], "Admin.UnknownDomain: nothosted.test is not a hosted domain",
        "{reply}"
    );

    let reply = call(
        &surface,
        rpc_request(
            "admin.domain.dkim.put",
            json!({ "domain": "example.test", "selector": "ayane" }),
            json!(3),
        ),
    )
    .await;
    assert_eq!(
        reply["error"]["message"], "Session.Required: login first",
        "an anonymous caller writes nothing: {reply}"
    );
}

// ── ④ `admin.state.put` inherits ids ────────────────────────────────────

/// A save from the panel must not renumber the accounts.
///
/// `PutAccount` carries no id (the webui builds one from the fields it shows),
/// so the pre-fix replacement minted a fresh id per address **on every write** —
/// measured 3 → 0 on a live instance, where the shared mailbox's member list
/// then pointed at ids nothing had. The rule is inheritance: an account that
/// exists keeps its id, a new one gets one, and the shared mailbox's own id and
/// its membership survive a save that lists the same addresses.
///
/// The mutation this pins: mint a fresh id per address (`Uuid::new_v4()` at
/// [`ayane::api::put_state_impl`]'s map) and every assertion below goes red.
#[tokio::test]
async fn a_state_save_keeps_the_ids_the_accounts_already_have() {
    let (surface, _root) = surface("stateput-ids").await;
    let token = admin_token(&surface).await;

    // The fixture seeded one account (`ACCOUNT_ID`) that is a member of one
    // shared mailbox. Note the fixture's account id is `Uuid::nil()` — the
    // *default* a caller that does not send one gets, which is exactly the
    // shape that used to be "replaced" on the round trip.
    let before = surface.app.store.load().expect("load");
    let account_before = before.desired.accounts[0].id;
    let shared_before = before.desired.shared[0].id;
    assert_eq!(account_before, ACCOUNT_ID, "fixture precondition");

    // The panel's save: the same addresses, no ids (the body has no field for
    // one), and — as a webui form does — the shared mailbox's member list
    // spelled as addresses.
    let body = json!({
        "token": token,
        "domains": [{
            "name": "example.test",
            "catch_all": null,
            "enabled": true,
        }],
        "accounts": [{
            "address": "test@example.test",
            "display_name": "Test (renamed)",
            "quota_bytes": 0,
            "admin": false,
            "password": PASSWORD,
        }],
        "aliases": [],
        "shared": [{
            "address": "team@example.test",
            "members": ["test@example.test"],
        }],
    });
    let reply = call(&surface, rpc_request("admin.state.put", body, json!(1))).await;
    assert!(reply.get("error").is_none(), "{reply}");

    let after = surface.app.store.load().expect("load");
    assert_eq!(
        after.desired.accounts[0].id, account_before,
        "the account keeps its id across a save"
    );
    assert_eq!(
        after.desired.shared[0].id, shared_before,
        "the shared mailbox keeps its id across a save"
    );
    assert_eq!(
        after.desired.shared[0].members,
        vec![account_before],
        "its membership still names the account that exists"
    );
    assert_eq!(
        after.desired.accounts[0].display_name, "Test (renamed)",
        "the rest of the write is applied"
    );

    // A second save is idempotent on the ids: this is the round trip the panel
    // does on every page save, and the pre-fix code minted a new id each time.
    let reply = call(
        &surface,
        rpc_request("admin.state.get", json!({ "token": token }), json!(2)),
    )
    .await;
    let read_back = reply["result"].clone();
    let mut again = read_back.clone();
    again["token"] = json!(token);
    // The read shape carries the password-holding fields, so send the same
    // body shape as above rather than the read document.
    let reply = call(
        &surface,
        rpc_request(
            "admin.state.put",
            json!({
                "token": token,
                "domains": [{
                    "name": "example.test",
                    "catch_all": null,
                    "enabled": true,
                }],
                "accounts": [{
                    "address": "test@example.test",
                    "display_name": "Test (renamed)",
                    "quota_bytes": 0,
                    "admin": false,
                    "password": PASSWORD,
                }],
                "aliases": read_back["aliases"].clone(),
                "shared": [{
                    "address": "team@example.test",
                    "members": ["test@example.test"],
                }],
            }),
            json!(3),
        ),
    )
    .await;
    assert!(reply.get("error").is_none(), "{reply}");
    let settled = surface.app.store.load().expect("load");
    assert_eq!(
        settled.desired.accounts[0].id, account_before,
        "the second save keeps the same id"
    );
    assert_eq!(settled.desired.shared[0].id, shared_before);

    // A genuinely new account still gets an id of its own.
    let reply = call(
        &surface,
        rpc_request(
            "admin.state.put",
            json!({
                "token": token,
                "domains": [{
                    "name": "example.test",
                    "catch_all": null,
                    "enabled": true,
                }],
                "accounts": [
                    {
                        "address": "test@example.test",
                        "display_name": "Test",
                        "quota_bytes": 0,
                        "admin": false,
                        "password": PASSWORD,
                    },
                    {
                        "address": "second@example.test",
                        "display_name": "Second",
                        "quota_bytes": 0,
                        "admin": false,
                        "password": PASSWORD,
                    },
                ],
                "aliases": [],
                "shared": [{
                    "address": "team@example.test",
                    "members": ["test@example.test", "second@example.test"],
                }],
            }),
            json!(4),
        ),
    )
    .await;
    assert!(reply.get("error").is_none(), "{reply}");
    let grown = surface.app.store.load().expect("load");
    assert_eq!(grown.desired.accounts[0].id, account_before);
    let second = grown.desired.accounts[1].id;
    assert_ne!(second, account_before, "a new account is a new identity");
    assert_eq!(
        grown.desired.shared[0].members,
        vec![account_before, second]
    );

    // A shared mailbox whose member list is re-submitted but whose accounts
    // are not: the two-part panel save that used to answer
    // `references non-account member`. The member is not deleted by the write
    // (its account survives in the store), so the membership must survive too —
    // resolved against the stored account rather than refused.
    let reply = call(
        &surface,
        rpc_request(
            "admin.state.put",
            json!({
                "token": token,
                "domains": [{
                    "name": "example.test",
                    "catch_all": null,
                    "enabled": true,
                }],
                "accounts": [],
                "aliases": [],
                "shared": [{
                    "address": "team@example.test",
                    "members": ["test@example.test"],
                }],
            }),
            json!(9),
        ),
    )
    .await;
    assert!(
        reply.get("error").is_none(),
        "a member the write does not re-list still exists: {reply}"
    );
    let held = surface.app.store.load().expect("load");
    assert_eq!(
        held.desired.shared[0].id, shared_before,
        "the shared mailbox keeps its id even when no account is written"
    );
    assert!(
        held.desired.shared[0].members.contains(&account_before),
        "the membership resolved to the account that is in the store: {:?}",
        held.desired.shared[0].members
    );
}

/// The full application on a loopback socket of its own: the address to
/// reach it at. (A WebSocket handshake only survives a real server: the
/// upgrade extractor takes an extension the HTTP connection itself
/// inserts, so `tower::oneshot` answers 426 to every handshake.)
async fn serve(app: Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("address");
    tokio::spawn(async move {
        // ConnectInfo rides along exactly as `main` serves the router —
        // the ws handler extracts the peer for the ceremony rate limits.
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .expect("serve");
    });
    addr
}

/// One WebSocket handshake at `addr`, as a browser would open it: a raw
/// HTTP/1.1 upgrade request with every header the upgrade needs, the
/// `Host` given and the `Origin` given (`None` = the header is not sent
/// at all). Answers the head of the reply — status line and headers.
async fn upgrade_head(addr: SocketAddr, host: &str, origin: Option<&str>) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let mut request = format!(
        "GET /api/ws HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
    );
    if let Some(origin) = origin {
        request.push_str(&format!("Origin: {origin}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await.expect("send");
    // The head ends at the first empty line; the body (for an accepted
    // upgrade, the socket itself) is never read.
    let mut head = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let read = stream.read(&mut chunk).await.expect("read");
        assert!(
            read > 0,
            "closed before the head ended: {:?}",
            String::from_utf8_lossy(&head)
        );
        head.extend_from_slice(&chunk[..read]);
        if let Ok(text) = std::str::from_utf8(&head) {
            if let Some(end) = text.find("\r\n\r\n") {
                return text[..end].to_owned();
            }
        }
    }
}

/// The status code of a reply's head.
fn status_of(head: &str) -> u16 {
    head.split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status")
}

/// Whether the head carries the handshake's own acceptance header.
fn accepted(head: &str) -> bool {
    head.to_ascii_lowercase().contains("sec-websocket-accept:")
}

#[tokio::test]
async fn the_websocket_refuses_a_foreign_origin() {
    let (surface, _root) = surface("ws-origin").await;
    let addr = serve(ayane::api::full_router(surface)).await;
    let own = "mail.example.test";

    // MUT:ws-same-origin — the socket is upgraded only for this origin:
    // the `Origin` the browser names is the `Host` its request came to
    // (name and port; the case of the name is nobody's, and a port the
    // scheme makes the default goes unnamed on either side). The SPA's
    // page.
    for (host, origin) in [
        (own, "https://mail.example.test"),
        (own, "https://Mail.Example.Test"),
        ("127.0.0.1:3023", "http://127.0.0.1:3023"),
        ("mail.example.test:443", "https://mail.example.test"),
        ("mail.example.test:8443", "https://mail.example.test:8443"),
        ("[::1]:3023", "http://[::1]:3023"),
    ] {
        let head = upgrade_head(addr, host, Some(origin)).await;
        assert_eq!(status_of(&head), 101, "{origin} on {host}: {head}");
        assert!(accepted(&head), "{origin} on {host}: {head}");
    }
    // No `Origin` at all is not a browser: the MCP/WS tooling.
    let head = upgrade_head(addr, own, None).await;
    assert_eq!(status_of(&head), 101, "{head}");
    assert!(accepted(&head), "{head}");

    // Any other origin is refused before the handshake: another host,
    // another port, the `null` origin, a host that merely starts or ends
    // with ours, ours on another port, a scheme no page has — and an
    // origin with no `Host` to vouch for it.
    for (host, origin) in [
        (own, "https://evil.example"),
        (own, "https://mail.example.test:8443"),
        (own, "null"),
        (own, "https://mail.example.test.evil.example"),
        (own, "https://evil-mail.example.test"),
        (own, "ws://mail.example.test"),
        ("127.0.0.1:3023", "https://mail.example.test"),
        ("", "https://mail.example.test"),
    ] {
        let head = upgrade_head(addr, host, Some(origin)).await;
        assert_eq!(status_of(&head), 403, "{origin} on {host:?}: {head}");
        assert!(!accepted(&head), "{origin} on {host:?}: {head}");
    }
}

// ── the passkey ceremony surfaces ─────────────────────────────────────────

mod passkey_ceremony {
    use super::*;

    const PROBE_IP: &str = "10.1.1.1";

    /// Hand-rolled minimal CBOR for the `none` attestation format:
    /// { "fmt": "none", "attStmt": {}, "authData": <bytes> }.
    fn none_attestation_object(auth_data: &[u8]) -> Vec<u8> {
        let mut out = vec![0xa3]; // map of 3
        out.extend_from_slice(b"\x63fmt");
        out.extend_from_slice(b"\x64none");
        out.extend_from_slice(b"\x67attStmt");
        out.push(0xa0); // map of 0
        out.extend_from_slice(b"\x68authData");
        out.extend_from_slice(&[0x59]); // byte string, 2-byte length
        out.extend_from_slice(&(auth_data.len() as u16).to_be_bytes());
        out.extend_from_slice(auth_data);
        out
    }

    /// The registration counterpart of `client_data_json`: type
    /// `webauthn.create` over the same origin.
    fn create_client_data_json(challenge: &str) -> Vec<u8> {
        format!(
            r#"{{"type":"webauthn.create","challenge":"{challenge}","origin":"{ORIGIN}","crossOrigin":false,"secureContext":true}}"#
        )
        .into_bytes()
    }

    /// Call with a session token on the CONNECTION (the `account.passkey.*`
    /// rows resolve the caller from `ctx.token`, not from params).
    async fn call_with_ctx(
        surface: &RpcSurface,
        ctx: &mut ayane::rpc::WsContext,
        request: Value,
    ) -> Value {
        let text = ayane::transport::handle_one_for_tests(surface, ctx, &request.to_string())
            .await
            .expect("reply for request");
        serde_json::from_str(&text).expect("json reply")
    }

    /// `call`, from a named client address — the per-IP challenge throttle
    /// only counts ceremonies that arrived from a resolvable address.
    async fn call_from(surface: &RpcSurface, request: Value, ip: Option<&str>) -> Value {
        let mut ctx = ayane::rpc::WsContext::new();
        ctx.remote_ip = ip.map(str::to_owned);
        let text = ayane::transport::handle_one_for_tests(surface, &mut ctx, &request.to_string())
            .await
            .expect("reply for request");
        serde_json::from_str(&text).expect("json reply")
    }

    fn b64url(data: &[u8]) -> String {
        use kirino::auth::passport::webauthn as wa;
        wa::base64url_encode(data)
    }

    use coset::CborSerializable;

    /// A real ES256 pair: the signing half stays in the test, the public
    /// half is enrolled as the account's COSE credential row.
    fn enrolled_keypair(id_seed: u8) -> (String, p256::ecdsa::SigningKey, String) {
        use p256::elliptic_curve::Generate;
        let key = p256::ecdsa::SigningKey::generate();
        let sec1 = key.verifying_key().to_sec1_bytes();
        let cose = coset::CoseKeyBuilder::new_ec2_pub_key(
            coset::iana::EllipticCurve::P_256,
            sec1[1..33].to_vec(),
            sec1[33..65].to_vec(),
        )
        .algorithm(coset::iana::Algorithm::ES256)
        .build();
        let id = b64url(&[id_seed; 16]);
        (id, key, b64url(&cose.to_vec().expect("cose bytes")))
    }

    /// §7.2 authenticator data: rpIdHash, UP|UV, the reported counter.
    fn auth_data(counter: u32) -> Vec<u8> {
        use sha2::Digest;
        let mut data = sha2::Sha256::digest(RP_ID.as_bytes()).to_vec();
        data.push(0x05);
        data.extend_from_slice(&counter.to_be_bytes());
        data
    }

    fn client_data_json(challenge: &str) -> Vec<u8> {
        format!(
            r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"{ORIGIN}","crossOrigin":false,"secureContext":true}}"#
        )
        .into_bytes()
    }

    fn sign_assertion(key: &p256::ecdsa::SigningKey, auth: &[u8], client_data: &[u8]) -> String {
        use p256::ecdsa::signature::Signer;
        use sha2::Digest;
        let mut signed = auth.to_vec();
        signed.extend_from_slice(&sha2::Sha256::digest(client_data));
        let signature: p256::ecdsa::Signature = key.sign(&signed);
        b64url(&signature.to_der().to_bytes())
    }

    async fn surface_with(tag: &str, accounts: Vec<ayane_proto::Account>) -> (RpcSurface, PathBuf) {
        seeded_surface(tag, accounts, true).await
    }

    fn carrier(
        id_seed: u8,
        counter: u32,
    ) -> (ayane_proto::Account, String, p256::ecdsa::SigningKey) {
        let (id, key, cose) = enrolled_keypair(id_seed);
        let account = ayane_proto::Account {
            id: ACCOUNT_ID,
            address: ayane_proto::Address::parse("test@example.test").expect("addr"),
            display_name: "Test".to_owned(),
            quota_bytes: 0,
            totp: None,
            passkeys: vec![ayane_proto::PasskeyCredential {
                id: id.clone(),
                public_key_cose: cose,
                sign_counter: counter,
                name: "test key".to_owned(),
                created_at: 0,
                transports: Vec::new(),
            }],
            role: ayane_proto::AccountRole::User,
            admin: false,
            passkey_user_handle: Some("handle-1".to_owned()),
        };
        (account, id, key)
    }

    /// One full sign-in ceremony against `surface`: begin from the probe
    /// address, sign the issued challenge, assert.
    async fn sign_in(
        surface: &RpcSurface,
        id: &str,
        key: &p256::ecdsa::SigningKey,
        counter_report: u32,
    ) -> Value {
        let begin = call_from(
            surface,
            rpc_request(
                "session.passkeyBegin",
                json!({ "address": "test@example.test" }),
                json!(1),
            ),
            Some(PROBE_IP),
        )
        .await;
        let challenge = begin["result"]["challenge_b64"]
            .as_str()
            .expect("issued challenge")
            .to_owned();
        let auth = auth_data(counter_report);
        let client_data = client_data_json(&challenge);
        let signature = sign_assertion(key, &auth, &client_data);
        call_from(
            surface,
            rpc_request(
                "session.passkeyLogin",
                json!({
                    "id": id,
                    "authenticator_data_b64": b64url(&auth),
                    "client_data_json_b64": b64url(&client_data),
                    "signature_b64": signature,
                }),
                json!(2),
            ),
            Some(PROBE_IP),
        )
        .await
    }

    #[tokio::test]
    async fn a_valid_assertion_mints_the_owner_session_and_advances_the_counter() {
        let (account, id, key) = carrier(0x11, 5);
        let (surface, _root) = surface_with("passkey-mint", vec![account]).await;
        let reply = sign_in(&surface, &id, &key, 6).await;
        assert_eq!(
            reply["result"]["address"],
            json!("test@example.test"),
            "{reply}"
        );
        assert!(reply["result"]["token"].as_str().is_some(), "{reply}");
        // MUT:ceremony-mint-occupies-store — R10-B F3: the minted token
        // must be resolvable in the SESSION STORE the connection uses, not
        // minted into a throwaway; deleting the store write reddens this.
        let minted = reply["result"]["token"].as_str().unwrap().to_owned();
        surface
            .sessions
            .resolve(&minted)
            .expect("the ceremony's session occupies the store");
        // The counter write persisted: the admin view reads back 6.
        let token = admin_token(&surface).await;
        let state = call(
            &surface,
            rpc_request("admin.state.get", json!({ "token": token }), json!(3)),
        )
        .await;
        let counter = state["result"]["accounts"][0]["passkeys"][0]["sign_counter"]
            .as_u64()
            .expect("persisted counter");
        assert_eq!(counter, 6, "{state}");
    }

    #[tokio::test]
    async fn a_stalled_or_lowered_counter_is_refused() {
        let (account, id, key) = carrier(0x12, 5);
        let (surface, _root) = surface_with("passkey-stall", vec![account]).await;
        // Equal count — the clone signature.
        let reply = sign_in(&surface, &id, &key, 5).await;
        assert!(
            reply["error"].is_object(),
            "equal count must refuse: {reply}"
        );
        // A counter-capable authenticator suddenly reporting zero.
        let reply = sign_in(&surface, &id, &key, 0).await;
        assert!(
            reply["error"].is_object(),
            "zero on a counted key must refuse: {reply}"
        );
    }

    #[tokio::test]
    async fn a_counterless_authenticator_signs_in() {
        // Stored 0, reported 0: the (0, 0) shape a counter-less
        // authenticator always presents — accepted, replay-guarded by the
        // single-use challenge and the per-credential throttle instead.
        let (account, id, key) = carrier(0x13, 0);
        let (surface, _root) = surface_with("passkey-countless", vec![account]).await;
        let reply = sign_in(&surface, &id, &key, 0).await;
        assert!(reply["result"]["token"].as_str().is_some(), "{reply}");
    }

    #[tokio::test]
    async fn assertion_attempts_are_throttled_per_credential() {
        let (account, id, key) = carrier(0x14, 0);
        let (surface, _root) = surface_with("passkey-throttle", vec![account]).await;
        let mut last = serde_json::Value::Null;
        for attempt in 0..6 {
            last = sign_in(&surface, &id, &key, 0).await;
            if attempt < 5 {
                assert!(
                    last["result"]["token"].as_str().is_some(),
                    "attempt {attempt} should pass: {last}"
                );
            }
        }
        // The sixth attempt lands on the cap. Every ingredient of this
        // ceremony is valid on its own — the challenge is fresh and the
        // signature real — so the only possible refusal is the throttle,
        // and it names itself.
        assert_eq!(
            last["error"]["message"],
            json!("Passkey.Invalid: too many attempts for this credential"),
            "{last}"
        );
    }

    #[tokio::test]
    async fn challenge_issuance_is_throttled_per_address() {
        let (surface, _root) = surface_with("passkey-begin-throttle", demo_accounts()).await;
        let mut last = serde_json::Value::Null;
        for _ in 0..21 {
            last = call_from(
                &surface,
                rpc_request("session.passkeyBegin", json!({}), json!(1)),
                Some("10.9.9.9"),
            )
            .await;
        }
        assert!(
            last["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("too many challenges")),
            "the 21st challenge must refuse: {last}"
        );
    }

    #[tokio::test]
    async fn a_duplicate_enrolment_refusal_carries_its_own_code() {
        // MUT:already-registered-wire — the crafted-attestation ceremony
        // the first thirteen rounds deferred: registering the SAME
        // credential id twice must refuse with the NAMED code
        // (`Passkey.AlreadyRegistered` — the frontend's structured-path
        // match), never the generic `Passkey.Invalid`.
        let (surface, _root) = surface_with("dup-register-wire", demo_accounts()).await;
        let login = call(
            &surface,
            rpc_request(
                "session.login",
                json!({ "address": "test@example.test", "password": PASSWORD }),
                json!(1),
            ),
        )
        .await;
        let token = login["result"]["token"]
            .as_str()
            .expect("session")
            .to_owned();
        let mut ctx = ayane::rpc::WsContext::new();
        ctx.token = Some(token);
        ctx.remote_ip = Some(PROBE_IP.to_owned());

        let options = call_with_ctx(
            &surface,
            &mut ctx,
            rpc_request("account.passkey.options", json!({}), json!(2)),
        )
        .await;
        let challenge = options["result"]["challenge_b64"]
            .as_str()
            .expect("challenge")
            .to_owned();
        let (id, _key, cose_b64) = enrolled_keypair(0x21);
        let cose =
            kirino::auth::passport::webauthn::base64url_decode(cose_b64.as_str()).expect("cose");

        // CREATE authData: rpIdHash || UP|UV|AT || counter(0) || aaguid ||
        // credIdLen || credId || COSE key.
        let client_data = create_client_data_json(&challenge);
        let mut auth = {
            use sha2::Digest;
            sha2::Sha256::digest(RP_ID.as_bytes()).to_vec()
        };
        auth.push(0x45);
        auth.extend_from_slice(&0u32.to_be_bytes());
        auth.extend_from_slice(&[0u8; 16]);
        let cred_id =
            kirino::auth::passport::webauthn::base64url_decode(id.as_str()).expect("cred id");
        auth.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
        auth.extend_from_slice(&cred_id);
        auth.extend_from_slice(&cose);
        let attestation = none_attestation_object(&auth);

        let reply = call_with_ctx(
            &surface,
            &mut ctx,
            rpc_request(
                "account.passkey.register",
                json!({
                    "id": id,
                    "raw_id_b64": id,
                    "transports": [],
                    "attestation_object_b64": b64url(&attestation),
                    "client_data_json_b64": b64url(&client_data),
                    "name": "Test key",
                }),
                json!(3),
            ),
        )
        .await;
        assert!(reply.get("error").is_none(), "first enrolment: {reply}");
        assert_eq!(reply["result"]["enrolled"], json!(true), "{reply}");

        // The SAME credential id, a fresh ceremony: the named refusal.
        let options = call_with_ctx(
            &surface,
            &mut ctx,
            rpc_request("account.passkey.options", json!({}), json!(4)),
        )
        .await;
        let challenge = options["result"]["challenge_b64"]
            .as_str()
            .expect("challenge")
            .to_owned();
        let client_data = create_client_data_json(&challenge);
        let mut auth = {
            use sha2::Digest;
            sha2::Sha256::digest(RP_ID.as_bytes()).to_vec()
        };
        auth.push(0x45);
        auth.extend_from_slice(&0u32.to_be_bytes());
        auth.extend_from_slice(&[0u8; 16]);
        auth.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
        auth.extend_from_slice(&cred_id);
        auth.extend_from_slice(&cose);
        let attestation = none_attestation_object(&auth);
        let reply = call_with_ctx(
            &surface,
            &mut ctx,
            rpc_request(
                "account.passkey.register",
                json!({
                    "id": id,
                    "raw_id_b64": id,
                    "transports": [],
                    "attestation_object_b64": b64url(&attestation),
                    "client_data_json_b64": b64url(&client_data),
                    "name": "Test key",
                }),
                json!(5),
            ),
        )
        .await;
        let message = reply["error"]["message"].as_str().expect("refusal");
        assert!(
            message.starts_with("Passkey.AlreadyRegistered:"),
            "the named refusal, not the generic code: {message}"
        );
    }

    #[tokio::test]
    async fn a_credential_bound_twice_is_refused_at_assertion() {
        // The write path refuses duplicates; the raw store save here
        // builds the impossible state anyway, because the assertion side
        // must defend even against a store that predates the guard.
        let (first, id, _key) = carrier(0x15, 3);
        let (mut second, _id2, key2) = carrier(0x15, 3);
        second.id = uuid::Uuid::new_v4();
        second.address = ayane_proto::Address::parse("second@example.test").expect("addr");
        second.passkeys[0].id = first.passkeys[0].id.clone();
        let (surface, _root) = surface_with("passkey-multi-owner", vec![first, second]).await;
        let reply = sign_in(&surface, &id, &key2, 4).await;
        // The generic ceremony failure — ambiguous resolution is refused
        // before any bucket, counter, or session work happens.
        assert_eq!(
            reply["error"]["message"],
            json!("Passkey.Invalid: invalid credentials or credential not found"),
            "{reply}"
        );
        assert!(
            reply["result"].is_null(),
            "no session may exist for an ambiguous credential: {reply}"
        );
    }
}

// ── the audit slice's narrow write channel ───────────────────────────────

#[tokio::test]
async fn the_audit_write_keeps_what_it_does_not_name() {
    // A slice edit, not a state replacement: naming only `keywords` must
    // leave the master switch and the AI leg exactly as they were. This is
    // what makes a panel write safe — `admin.state.put` cannot do it (its
    // PutAccount.password is required, so a read-modify-write would reset
    // every password on the server).
    let (surface, _root) = surface("audit-slice").await;
    let token = admin_token(&surface).await;
    let seed = call(
        &surface,
        rpc_request(
            "admin.audit.put",
            json!({
                "token": token,
                "enabled": true,
                "keywords": ["invoice", "urgent"],
                "ai": { "enabled": true, "endpoint": "https://arona.test", "model": "m1" },
            }),
            json!(1),
        ),
    )
    .await;
    assert_eq!(seed["result"]["saved"], json!(true), "{seed}");

    let narrowed = call(
        &surface,
        rpc_request(
            "admin.audit.put",
            json!({ "token": token, "keywords": ["receipt"] }),
            json!(2),
        ),
    )
    .await;
    assert_eq!(narrowed["result"]["saved"], json!(true), "{narrowed}");

    let read = call(
        &surface,
        rpc_request("admin.audit.get", json!({ "token": token }), json!(3)),
    )
    .await;
    let audit = &read["result"];
    assert_eq!(audit["keywords"], json!(["receipt"]), "{read}");
    // Untouched by the narrowed write:
    assert_eq!(audit["enabled"], json!(true), "master switch kept: {read}");
    assert_eq!(
        audit["ai"]["endpoint"],
        json!("https://arona.test"),
        "{read}"
    );
    assert_eq!(audit["ai"]["model"], json!("m1"), "{read}");
}

#[tokio::test]
async fn the_audit_read_never_echoes_the_arona_token() {
    let (surface, _root) = surface("audit-token").await;
    let token = admin_token(&surface).await;
    let written = call(
        &surface,
        rpc_request(
            "admin.audit.put",
            json!({
                "token": token,
                "keywords": ["x"],
                "ai": { "api_token": "sk-do-not-echo" },
            }),
            json!(1),
        ),
    )
    .await;
    assert_eq!(written["result"]["saved"], json!(true), "{written}");
    // The write reply carries no credential ...
    assert!(!written.to_string().contains("sk-do-not-echo"), "{written}");
    // ... and neither does the read: only the presence flag.
    let read = call(
        &surface,
        rpc_request("admin.audit.get", json!({ "token": token }), json!(2)),
    )
    .await;
    assert!(!read.to_string().contains("sk-do-not-echo"), "{read}");
    assert_eq!(read["result"]["ai"]["hasToken"], json!(true), "{read}");
}

#[tokio::test]
async fn the_audit_slice_refuses_a_non_admin_session() {
    let (surface, _root) = surface("audit-gate").await;
    let login = call(
        &surface,
        rpc_request(
            "session.login",
            json!({ "address": "test@example.test", "password": PASSWORD }),
            json!(1),
        ),
    )
    .await;
    let token = login["result"]["token"].as_str().expect("token").to_owned();
    for method in ["admin.audit.get", "admin.audit.put"] {
        let reply = call(
            &surface,
            rpc_request(method, json!({ "token": token, "keywords": [] }), json!(2)),
        )
        .await;
        assert!(
            reply["error"]["message"].as_str().is_some(),
            "{method} must refuse a mailbox session: {reply}"
        );
    }
}

// ── the accounts/domains windows' narrow channels ────────────────────────
//
// The 用户管理 page's create/edit windows write ONE entity and hand the
// engine its apply in the same RPC. These pins hold the channels to their
// contract: create mints a usable sign-in (hash + apply, not just a state
// row), reset swaps the hash under the old account, the domain window
// never disturbs what it does not carry, and the gates hold.

#[tokio::test]
async fn an_account_window_creates_a_working_signin() {
    let (surface, _root) = surface("account-create").await;
    let token = admin_token(&surface).await;
    let reply = call(
        &surface,
        rpc_request(
            "admin.accounts.create",
            json!({
                "token": token,
                "address": "newbie@example.test",
                "display_name": "  Newbie  ",
                "password": "brand-new-passphrase",
                "quota_bytes": 1048576,
            }),
            json!(1),
        ),
    )
    .await;
    assert_eq!(
        reply["result"]["created"],
        json!("newbie@example.test"),
        "{reply}"
    );
    // Submit means EFFECT: the create's own apply report rides the reply.
    assert!(reply["result"]["applied"]["reloaded"].is_array(), "{reply}");

    // The roster carries the account with its trimmed display name…
    let state = call(
        &surface,
        rpc_request("admin.state.get", json!({ "token": token }), json!(2)),
    )
    .await;
    let rows = state["result"]["accounts"].as_array().expect("accounts");
    let row = rows
        .iter()
        .find(|row| row["address"] == json!("newbie@example.test"))
        .expect("created account in the roster");
    assert_eq!(row["display_name"], json!("Newbie"), "{state}");
    assert_eq!(row["quota_bytes"], json!(1048576), "{state}");
    assert_eq!(row["admin"], json!(false), "{state}");

    // …and the minted password signs in — the hash and the apply are real.
    let sign_in = call(
        &surface,
        rpc_request(
            "session.login",
            json!({ "address": "newbie@example.test", "password": "brand-new-passphrase" }),
            json!(3),
        ),
    )
    .await;
    assert!(
        sign_in["result"]["token"].is_string(),
        "the created account signs in: {sign_in}"
    );

    // A duplicate address is refused, not upserted.
    let again = call(
        &surface,
        rpc_request(
            "admin.accounts.create",
            json!({
                "token": token,
                "address": "newbie@example.test",
                "password": "another-passphrase",
            }),
            json!(4),
        ),
    )
    .await;
    assert_eq!(again["error"]["code"], json!(-32000), "{again}");
    assert!(
        again["error"]["message"]
            .as_str()
            .expect("error message")
            .contains("already exists"),
        "{again}"
    );

    // The self-service password rule holds for admin-minted ones too.
    let weak = call(
        &surface,
        rpc_request(
            "admin.accounts.create",
            json!({
                "token": token,
                "address": "weak@example.test",
                "password": "short",
            }),
            json!(5),
        ),
    )
    .await;
    assert_eq!(
        weak["error"]["message"],
        json!("Account.WeakPassword: the password must be at least 8 characters"),
        "{weak}"
    );
}

#[tokio::test]
async fn a_password_reset_swaps_the_hash_under_the_live_account() {
    let (surface, _root) = surface("account-reset").await;
    let token = admin_token(&surface).await;
    let reply = call(
        &surface,
        rpc_request(
            "admin.accounts.setPassword",
            json!({
                "token": token,
                "address": "test@example.test",
                "password": "rotated-passphrase",
            }),
            json!(1),
        ),
    )
    .await;
    assert_eq!(reply["result"]["saved"], json!(true), "{reply}");

    // The OLD password no longer signs in; the NEW one does.
    let old = call(
        &surface,
        rpc_request(
            "session.login",
            json!({ "address": "test@example.test", "password": PASSWORD }),
            json!(2),
        ),
    )
    .await;
    assert!(old["error"].is_object(), "old password refused: {old}");
    let fresh = call(
        &surface,
        rpc_request(
            "session.login",
            json!({ "address": "test@example.test", "password": "rotated-passphrase" }),
            json!(3),
        ),
    )
    .await;
    assert!(
        fresh["result"]["token"].is_string(),
        "new password signs in: {fresh}"
    );

    // An unknown account is refused (the window cannot mint by accident).
    let ghost = call(
        &surface,
        rpc_request(
            "admin.accounts.setPassword",
            json!({ "token": token, "address": "ghost@example.test", "password": "whatever-passphrase" }),
            json!(4),
        ),
    )
    .await;
    assert!(
        ghost["error"]["message"]
            .as_str()
            .expect("error message")
            .contains("no such account"),
        "{ghost}"
    );
}

#[tokio::test]
async fn a_domain_window_write_completes_and_preserves() {
    let (surface, _root) = surface("domain-put").await;
    let token = admin_token(&surface).await;
    // Bare local part completes against the domain being written.
    let put = call(
        &surface,
        rpc_request(
            "admin.domains.put",
            json!({
                "token": token,
                "name": "Second.Example.test",
                "catch_all": "postmaster",
                "enabled": true,
            }),
            json!(1),
        ),
    )
    .await;
    assert_eq!(put["result"]["saved"], json!(true), "{put}");
    assert_eq!(
        put["result"]["domain"],
        json!("second.example.test"),
        "{put}"
    );

    let state = call(
        &surface,
        rpc_request("admin.state.get", json!({ "token": token }), json!(2)),
    )
    .await;
    let domains = state["result"]["domains"].as_array().expect("domains");
    let row = domains
        .iter()
        .find(|row| row["name"] == json!("second.example.test"))
        .expect("domain normalised to lower case");
    assert_eq!(
        row["catch_all"],
        json!("postmaster@second.example.test"),
        "{state}"
    );
    assert_eq!(row["enabled"], json!(true), "{state}");

    // An update carries only what the window shows: enabled flips, the
    // catch-all is replaced, and nothing else about the row moves.
    let flip = call(
        &surface,
        rpc_request(
            "admin.domains.put",
            json!({
                "token": token,
                "name": "second.example.test",
                "catch_all": "",
                "enabled": false,
            }),
            json!(3),
        ),
    )
    .await;
    assert_eq!(flip["result"]["saved"], json!(true), "{flip}");
    let state = call(
        &surface,
        rpc_request("admin.state.get", json!({ "token": token }), json!(4)),
    )
    .await;
    let domains = state["result"]["domains"].as_array().expect("domains");
    let row = domains
        .iter()
        .find(|row| row["name"] == json!("second.example.test"))
        .expect("domain still present");
    assert_eq!(row["enabled"], json!(false), "{state}");
    assert_eq!(row["catch_all"], json!(null), "cleared catch-all: {state}");

    // The seed's FIRST domain is untouched by the second domain's writes.
    assert!(
        domains
            .iter()
            .any(|row| row["name"] == json!("example.test")),
        "{state}"
    );

    // Deleting an unknown domain is refused; deleting a real one lands.
    let ghost = call(
        &surface,
        rpc_request(
            "admin.domains.delete",
            json!({ "token": token, "name": "ghost.example.test" }),
            json!(5),
        ),
    )
    .await;
    assert!(
        ghost["error"]["message"]
            .as_str()
            .expect("error message")
            .contains("no such domain"),
        "{ghost}"
    );
    let gone = call(
        &surface,
        rpc_request(
            "admin.domains.delete",
            json!({ "token": token, "name": "second.example.test" }),
            json!(6),
        ),
    )
    .await;
    assert_eq!(
        gone["result"]["deleted"],
        json!("second.example.test"),
        "{gone}"
    );
    let state = call(
        &surface,
        rpc_request("admin.state.get", json!({ "token": token }), json!(7)),
    )
    .await;
    let domains = state["result"]["domains"].as_array().expect("domains");
    assert!(
        domains
            .iter()
            .all(|row| row["name"] != json!("second.example.test")),
        "deleted domain leaves the roster: {state}"
    );
}

#[tokio::test]
async fn the_account_and_domain_windows_refuse_a_non_admin() {
    let (surface, _root) = surface("entity-gate").await;
    let login = call(
        &surface,
        rpc_request(
            "session.login",
            json!({ "address": "test@example.test", "password": PASSWORD }),
            json!(1),
        ),
    )
    .await;
    let token = login["result"]["token"].as_str().expect("token").to_owned();
    for (method, params) in [
        (
            "admin.accounts.create",
            json!({ "address": "x@example.test", "password": "whatever-passphrase" }),
        ),
        (
            "admin.accounts.setPassword",
            json!({ "address": "test@example.test", "password": "whatever-passphrase" }),
        ),
        ("admin.domains.put", json!({ "name": "x.example.test" })),
        ("admin.domains.delete", json!({ "name": "example.test" })),
    ] {
        let mut body = params;
        body["token"] = json!(token);
        let reply = call(&surface, rpc_request(method, body, json!(2))).await;
        assert_eq!(
            reply["error"]["code"],
            json!(-32000),
            "{method} must refuse a non-admin: {reply}"
        );
        assert!(
            reply["error"]["message"]
                .as_str()
                .expect("error message")
                .starts_with("Admin.Forbidden"),
            "{method} must refuse at the GATE (before any write or apply): {reply}"
        );
    }
}

// ── the login-policy contract (2026-12-02 ruling) ────────────────────────
//
// The sign-in page offers exactly TWO credentials — the mailbox and
// Celestia ID. The discovery document therefore carries NO passkey
// descriptor, EVEN WHEN the deployment has a relying-party configuration
// (an enrolled account's passkey still signs in through the ceremony
// RPCs; it is just not a login lane the sign-in page offers). This is the
// executable pin for that ruling: a reversal that re-adds the descriptor
// turns this red.

#[tokio::test]
async fn the_discovery_names_celestia_and_never_a_passkey_lane() {
    // THE production shape: a catalog WITH the family IdP (login_policy's
    // empty-catalog early return cannot shadow this pin) and a relying
    // party configured (the ceremony genuinely works). The 2026-12-02
    // ruling: methods name celestia and NEVER passkey — on both faces.
    let (surface, _root) = seeded_surface_with_catalog(
        "policy-two-lanes",
        demo_accounts(),
        true,
        Some(celestia_catalog()),
    )
    .await;

    let reply = call(
        &surface,
        rpc_request("session.loginPolicy", json!({}), json!(1)),
    )
    .await;
    let policy = &reply["result"];
    assert_eq!(policy["password"], json!(true), "{reply}");
    let methods = policy["methods"].as_array().expect("methods list");
    assert_eq!(methods.len(), 1, "exactly the celestia lane: {reply}");
    assert_eq!(methods[0]["provider"], json!("celestia"), "{reply}");
    // The label IS the branding the 2026-12-02 ruling was about: a relabel
    // (`"Celestia"`, a localized string, a blank) would drift the lane's
    // name without touching anything else this pin checks. `kind` is the
    // protocol shape the browser switches on. Both are pinned separately
    // from `provider` so a serializer change cannot ride through.
    assert_eq!(methods[0]["kind"], json!("oauth"), "{reply}");
    assert_eq!(methods[0]["label"], json!("celestia"), "{reply}");
    assert_eq!(methods[0]["id"], json!("celestia"), "{reply}");

    // The HTTP face serves the same document (one contract, two faces) —
    // same entries, same absence.
    let router = ayane::api::full_router(surface.clone());
    let response = router
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/auth/login-methods")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    let http: Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(http, *policy, "the two surfaces must agree");
    assert!(
        !http.to_string().contains("passkey"),
        "no passkey lane anywhere in the document: {http}"
    );
}

// ── the RBAC ladder: graded gates, group uplift, the role channel ──────
//
// The management surface opens its READ channels at auditor authority and
// its WRITE channels at admin. Authority is computed LIVE from the
// account's role and its group memberships, so every flip here bites a
// session that is already open — the property the whole ladder rests on.

/// The demo account's id, read through the management surface.
async fn demo_account_id(surface: &RpcSurface, admin: &str) -> String {
    let reply = call(
        surface,
        rpc_request("admin.state.get", json!({ "token": admin }), json!(0)),
    )
    .await;
    reply["result"]["accounts"][0]["id"]
        .as_str()
        .expect("account id")
        .to_owned()
}

/// Arrange the demo account's role the way an admin would — through the
/// role channel (the store is under the surface's exclusive lock, so a
/// test arranges state over RPC, never by reopening the file). comment-gate-ok: the redb exclusive lock refuses a second opener and the arrangement shape is its own proof
/// comment-gate-ok: the redb exclusive lock refuses a second opener and
/// the arrangement shape is its own proof — callers assert via replies.
async fn set_role_of(surface: &RpcSurface, admin: &str, role: &str) {
    let reply = call(
        surface,
        rpc_request(
            "admin.accounts.setRole",
            json!({ "token": admin, "address": "test@example.test", "role": role }),
            json!(0),
        ),
    )
    .await;
    assert_eq!(reply["result"]["saved"], true, "arrange role: {reply}");
}

/// Arrange the demo account's `testers` group membership: `Some(grant)`
/// creates or re-grants the group with the account as its member, `None`
/// deletes it. Everything rides the admin channels — same lock reason.
async fn set_group_grant_of(surface: &RpcSurface, admin: &str, grant: Option<&str>) {
    let state = call(
        surface,
        rpc_request("admin.state.get", json!({ "token": admin }), json!(0)),
    )
    .await;
    let existing = state["result"]["groups"]
        .as_array()
        .expect("groups array")
        .iter()
        .find(|group| group["name"] == "testers")
        .and_then(|group| group["id"].as_str().map(str::to_owned));
    match (grant, existing) {
        (Some(grant), Some(id)) => {
            let reply = call(
                surface,
                rpc_request(
                    "admin.groups.put",
                    json!({ "token": admin, "id": id, "name": "testers", "grant": grant }),
                    json!(0),
                ),
            )
            .await;
            assert_eq!(reply["result"]["saved"], true, "re-grant: {reply}");
            let member = demo_account_id(surface, admin).await;
            let reply = call(
                surface,
                rpc_request(
                    "admin.groups.setMembers",
                    json!({ "token": admin, "id": id, "members": [member] }),
                    json!(0),
                ),
            )
            .await;
            assert_eq!(reply["result"]["saved"], true, "re-member: {reply}");
        }
        (Some(grant), None) => {
            let reply = call(
                surface,
                rpc_request(
                    "admin.groups.put",
                    json!({ "token": admin, "name": "testers", "grant": grant }),
                    json!(0),
                ),
            )
            .await;
            assert_eq!(reply["result"]["saved"], true, "create group: {reply}");
            let state = call(
                surface,
                rpc_request("admin.state.get", json!({ "token": admin }), json!(0)),
            )
            .await;
            let id = state["result"]["groups"]
                .as_array()
                .expect("groups array")
                .iter()
                .find(|group| group["name"] == "testers")
                .and_then(|group| group["id"].as_str().map(str::to_owned))
                .expect("created group id");
            let member = demo_account_id(surface, admin).await;
            let reply = call(
                surface,
                rpc_request(
                    "admin.groups.setMembers",
                    json!({ "token": admin, "id": id, "members": [member] }),
                    json!(0),
                ),
            )
            .await;
            assert_eq!(reply["result"]["saved"], true, "member: {reply}");
        }
        (None, Some(id)) => {
            let reply = call(
                surface,
                rpc_request(
                    "admin.groups.delete",
                    json!({ "token": admin, "id": id }),
                    json!(0),
                ),
            )
            .await;
            assert_eq!(reply["result"]["deleted"], true, "delete group: {reply}");
        }
        (None, None) => {}
    }
}

/// Log the demo account in and return its session token.
async fn plain_login(surface: &RpcSurface) -> String {
    let reply = call(
        surface,
        rpc_request(
            "session.login",
            json!({ "address": "test@example.test", "password": PASSWORD }),
            json!(1),
        ),
    )
    .await;
    reply["result"]["token"].as_str().expect("token").to_owned()
}

#[tokio::test]
async fn the_read_tier_opens_to_an_auditor_and_writes_stay_refused() {
    let (surface, _root) = surface("rbac-graded").await;
    let admin = admin_token(&surface).await;
    set_role_of(&surface, &admin, "auditor").await;
    let token = plain_login(&surface).await;

    // The read tier: state, audit, traffic all answer.
    let reply = call(
        &surface,
        rpc_request("admin.state.get", json!({ "token": token }), json!(2)),
    )
    .await;
    assert_eq!(
        reply["error"],
        json!(null),
        "an auditor reads the state: {reply}"
    );
    let reply = call(
        &surface,
        rpc_request("admin.policy.get", json!({ "token": token }), json!(3)),
    )
    .await;
    assert_eq!(
        reply["error"],
        json!(null),
        "an auditor reads policy: {reply}"
    );

    // A write channel refuses the same session, BY NAME.
    let reply = call(
        &surface,
        rpc_request(
            "admin.accounts.setPassword",
            json!({ "token": token, "address": "test@example.test", "password": "another-password" }),
            json!(4),
        ),
    )
    .await;
    assert_eq!(
        reply["error"]["message"], "Admin.Forbidden: admin account required",
        "a write channel stays admin-only: {reply}"
    );
    // …and the role channel too (granting authority is the tightest door).
    let reply = call(
        &surface,
        rpc_request(
            "admin.accounts.setRole",
            json!({ "token": token, "address": "test@example.test", "role": "admin" }),
            json!(5),
        ),
    )
    .await;
    assert_eq!(
        reply["error"]["code"], -32000,
        "auditor cannot setRole: {reply}"
    );
}

#[tokio::test]
async fn a_group_lifts_a_plain_user_to_read_only_and_dropping_the_membership_drops_the_grant() {
    let (surface, _root) = surface("rbac-group-lift").await;
    let admin = admin_token(&surface).await;
    let token = plain_login(&surface).await;

    // A plain user reads nothing.
    let reply = call(
        &surface,
        rpc_request("admin.state.get", json!({ "token": token }), json!(1)),
    )
    .await;
    assert_eq!(
        reply["error"]["message"], "Admin.Forbidden: auditor authority required",
        "a plain user is below the read tier: {reply}"
    );

    // The group lifts them to read-only — with no re-login: the gate is
    // computed live.
    set_group_grant_of(&surface, &admin, Some("auditor")).await;
    let reply = call(
        &surface,
        rpc_request("admin.state.get", json!({ "token": token }), json!(2)),
    )
    .await;
    assert_eq!(
        reply["error"],
        json!(null),
        "the group lifts to read: {reply}"
    );
    // …and a write is still out of reach.
    let reply = call(
        &surface,
        rpc_request(
            "admin.accounts.setRole",
            json!({ "token": token, "address": "test@example.test", "role": "admin" }),
            json!(3),
        ),
    )
    .await;
    assert_eq!(
        reply["error"]["code"], -32000,
        "group lift never grants admin: {reply}"
    );

    // Dropping the membership drops the grant, again live.
    set_group_grant_of(&surface, &admin, None).await;
    let reply = call(
        &surface,
        rpc_request("admin.state.get", json!({ "token": token }), json!(4)),
    )
    .await;
    assert_eq!(
        reply["error"]["message"], "Admin.Forbidden: auditor authority required",
        "no membership, no grant: {reply}"
    );
}

#[tokio::test]
async fn set_role_is_the_only_channel_that_can_grant_admin() {
    let (surface, _root) = surface("rbac-role-channel").await;
    // An admin mints an auditor…
    let admin = admin_token(&surface).await;
    let reply = call(
        &surface,
        rpc_request(
            "admin.accounts.setRole",
            json!({ "token": admin, "address": "test@example.test", "role": "auditor" }),
            json!(1),
        ),
    )
    .await;
    assert_eq!(reply["result"]["saved"], true, "{reply}");
    assert_eq!(reply["result"]["role"], "auditor");

    // …whose very next whoami answers with the tier, and whose mirror is
    // consistent (an old binary reading the state keeps its people).
    let token = plain_login(&surface).await;
    let reply = call(
        &surface,
        rpc_request("session.whoami", json!({ "token": token }), json!(2)),
    )
    .await;
    assert_eq!(reply["result"]["authority"], "auditor", "{reply}");
    assert_eq!(reply["result"]["admin"], false);

    // The promotion: the same channel, live, to admin.
    let reply = call(
        &surface,
        rpc_request(
            "admin.accounts.setRole",
            json!({ "token": admin, "address": "test@example.test", "role": "admin" }),
            json!(3),
        ),
    )
    .await;
    assert_eq!(reply["result"]["saved"], true, "{reply}");
    let reply = call(
        &surface,
        rpc_request("session.whoami", json!({ "token": token }), json!(4)),
    )
    .await;
    assert_eq!(reply["result"]["authority"], "admin", "{reply}");
    assert_eq!(reply["result"]["admin"], true);

    // …and the state's mirror never disagrees with the role (the read carries both fields). comment-gate-ok: the mirror shape is pinned by the proto unit test admin_mirror_mismatch_is_refused
    let reply = call(
        &surface,
        rpc_request("admin.state.get", json!({ "token": admin }), json!(5)),
    )
    .await;
    let account = &reply["result"]["accounts"][0];
    assert_eq!(account["role"], "admin", "{reply}");
    assert_eq!(account["admin"], true, "{reply}");
}

#[tokio::test]
async fn the_groups_channels_manage_the_roster_and_refuse_junk() {
    let (surface, _root) = surface("rbac-groups-crud").await;
    let admin = admin_token(&surface).await;

    // Create.
    let reply = call(
        &surface,
        rpc_request(
            "admin.groups.put",
            json!({ "token": admin, "name": " Night shift ", "grant": "auditor" }),
            json!(1),
        ),
    )
    .await;
    assert_eq!(reply["result"]["saved"], true, "{reply}");

    // The state carries it, trimmed, with an id to target.
    let reply = call(
        &surface,
        rpc_request("admin.state.get", json!({ "token": admin }), json!(2)),
    )
    .await;
    let group = &reply["result"]["groups"][0];
    assert_eq!(group["name"], "Night shift");
    assert_eq!(group["grant"], "auditor");
    let id = group["id"].as_str().expect("id").to_owned();

    // A duplicate name (case-insensitively) is refused; so is an orphan
    // member and a bad grant word.
    for (params, why) in [
        (
            json!({ "token": admin, "name": "night SHIFT", "grant": "auditor" }),
            "duplicate name",
        ),
        (
            json!({ "token": admin, "name": "ops", "grant": "admin" }),
            "admin is not group-grantable",
        ),
        (
            json!({ "token": admin, "name": "ops", "grant": "spectator" }),
            "unknown grant",
        ),
    ] {
        let reply = call(&surface, rpc_request("admin.groups.put", params, json!(3))).await;
        assert_eq!(reply["error"]["code"], -32000, "{why}: {reply}");
    }
    let reply = call(
        &surface,
        rpc_request(
            "admin.groups.setMembers",
            json!({ "token": admin, "id": id, "members": [uuid::Uuid::new_v4().to_string()] }),
            json!(4),
        ),
    )
    .await;
    assert_eq!(reply["error"]["message"], "Admin.StateRejected: user group `Night shift` is malformed: a member names no account on this instance", "{reply}");

    // Rename in place (memberships survive; the id is the key).
    let reply = call(
        &surface,
        rpc_request(
            "admin.groups.put",
            json!({ "token": admin, "id": id, "name": "noc" }),
            json!(5),
        ),
    )
    .await;
    assert_eq!(reply["result"]["saved"], true, "{reply}");
    let reply = call(
        &surface,
        rpc_request("admin.state.get", json!({ "token": admin }), json!(6)),
    )
    .await;
    assert_eq!(reply["result"]["groups"][0]["name"], "noc");

    // Delete: the group (and its memberships) are gone.
    let reply = call(
        &surface,
        rpc_request(
            "admin.groups.delete",
            json!({ "token": admin, "id": id }),
            json!(7),
        ),
    )
    .await;
    assert_eq!(reply["result"]["deleted"], true, "{reply}");
    let reply = call(
        &surface,
        rpc_request("admin.state.get", json!({ "token": admin }), json!(8)),
    )
    .await;
    assert_eq!(reply["result"]["groups"].as_array().map(Vec::len), Some(0));
    // A second delete names no group.
    let reply = call(
        &surface,
        rpc_request(
            "admin.groups.delete",
            json!({ "token": admin, "id": id }),
            json!(9),
        ),
    )
    .await;
    assert_eq!(
        reply["error"]["message"], "Admin.MalformedState: no such group",
        "{reply}"
    );
}

#[tokio::test]
async fn whoami_names_the_authority_the_session_holds() {
    let (surface, _root) = surface("rbac-whoami").await;
    // The admin-token override: authority admin, mirror admin.
    let admin = admin_token(&surface).await;
    let reply = call(
        &surface,
        rpc_request("session.whoami", json!({ "token": admin }), json!(1)),
    )
    .await;
    assert_eq!(reply["result"]["authority"], "admin", "{reply}");
    assert_eq!(reply["result"]["admin"], true);

    // A plain mailbox session: authority user (the read tier stays shut).
    let token = plain_login(&surface).await;
    let reply = call(
        &surface,
        rpc_request("session.whoami", json!({ "token": token }), json!(2)),
    )
    .await;
    assert_eq!(reply["result"]["authority"], "user", "{reply}");
    assert_eq!(reply["result"]["admin"], false);
}

// ==========================================================================
// The plana wire (`kind` frames) on the WS face: dual mode, the migration
// counters, the handshake, and dialect parity. Each source arm names its
// MUT anchor (transport.rs / state.rs / deployment.rs); the PR's mutation
// table carries the cut -> red -> restore evidence per row.
// ==========================================================================

/// A `kind`-frame request: what the wire's new dialect looks like.
fn kind_request(method: &str, params: Value, id: &str) -> Value {
    json!({ "jsonrpc": "2.0", "kind": "call", "id": id, "method": method, "params": params })
}

/// One GET against a router, parsed as JSON.
async fn get_json(app: &Router, uri: &str) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri(uri)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    let status = response.status();
    let body = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    (status, serde_json::from_slice(&body).expect("json body"))
}

/// Pin (1): an old (legacy) frame is STILL answered, with the old envelope,
/// and `legacy_frames` moves. MUT:wire-legacy-count — deleting the legacy
/// counting arm freezes the counter (red here); deleting the legacy
/// dialect of the reply (MUT:wire-classify) forces kind replies onto old
/// peers and the kind-absence assertion reds.
#[tokio::test]
async fn a_legacy_call_is_still_answered_and_counted() {
    let (surface, _) = surface("wire-legacy-frame").await;
    let before = surface.app.wire.health();
    let reply = call(&surface, rpc_request("session.ping", json!({}), json!(1))).await;
    assert_eq!(reply["result"]["ok"], json!(true), "{reply}");
    assert!(
        reply.get("kind").is_none(),
        "the old envelope carries no kind member: {reply}",
    );
    let after = surface.app.wire.health();
    assert_eq!(after.legacy_frames, before.legacy_frames + 1);
    assert_eq!(after.ambiguous_frames, before.ambiguous_frames);
}

/// Pin (2): a kind call is answered with a kind reply, its UUID id is
/// echoed, and nothing is counted legacy — results and errors alike.
#[tokio::test]
async fn a_kind_call_is_answered_in_kind_and_not_counted_legacy() {
    let (surface, _) = surface("wire-kind-call").await;
    let before = surface.app.wire.health();
    let id = uuid::Uuid::new_v4().to_string();
    let reply = call(&surface, kind_request("session.ping", json!({}), &id)).await;
    assert_eq!(reply["kind"], json!("reply"), "{reply}");
    assert_eq!(reply["id"], json!(id), "{reply}");
    assert_eq!(reply["jsonrpc"], "2.0");
    assert_eq!(reply["result"]["ok"], json!(true));
    // Errors ride the same dialect: unknown method stays -32601, kind.
    let reply = call(&surface, kind_request("nope.nope", json!({}), &id)).await;
    assert_eq!(reply["kind"], json!("reply"), "{reply}");
    assert_eq!(reply["error"]["code"], json!(-32601));
    let after = surface.app.wire.health();
    assert_eq!(
        after.legacy_frames, before.legacy_frames,
        "kind frames are not legacy"
    );
}

/// Pin (3): a legacy frame pairing contradictory members (a method with a
/// result) is counted ambiguous AND refused, the family law plana's own
/// WS face enforces — it would otherwise be read twice. It still counted
/// as legacy: it WAS in the legacy shape.
#[tokio::test]
async fn a_contradictory_legacy_frame_is_counted_and_refused() {
    let (surface, _) = surface("wire-ambiguous").await;
    let before = surface.app.wire.health();
    let frame =
        json!({ "jsonrpc": "2.0", "id": 3, "method": "session.ping", "result": { "ok": true } });
    let reply = call(&surface, frame).await;
    assert_eq!(reply["error"]["code"], json!(-32600), "{reply}");
    assert_eq!(reply["id"], json!(3), "the refusal echoes the id");
    let after = surface.app.wire.health();
    assert_eq!(after.ambiguous_frames, before.ambiguous_frames + 1);
    assert_eq!(after.legacy_frames, before.legacy_frames + 1);
}

/// Pin (4): every dispatch method the unauthenticated surface can reach
/// answers IDENTICALLY in both dialects — same result, same error — and
/// `session.login` agrees modulo the token it freshly mints.
#[tokio::test]
async fn every_wire_method_answers_identically_in_both_dialects() {
    let (surface, _) = surface("dual-parity").await;
    let cases: Vec<(&str, Value)> = vec![
        ("session.ping", json!({})),
        ("session.loginPolicy", json!({})),
        ("session.whoami", json!({})),
        ("mail.list", json!({})),
        ("admin.state.get", json!({})),
        ("nope.nope", json!({})),
    ];
    for (method, params) in &cases {
        let legacy = call(&surface, rpc_request(method, params.clone(), json!(42))).await;
        let id = uuid::Uuid::new_v4().to_string();
        let kind = call(&surface, kind_request(method, params.clone(), &id)).await;
        assert_eq!(kind["result"], legacy["result"], "{method} result parity");
        assert_eq!(kind["error"], legacy["error"], "{method} error parity");
        assert_eq!(kind["kind"], json!("reply"), "{method} reply is kind");
        assert!(legacy.get("kind").is_none(), "{method} legacy envelope");
    }
    // The one method whose payload carries a fresh secret: parity on
    // everything but the minted token.
    let login = json!({ "address": "test@example.test", "password": PASSWORD });
    let legacy = call(
        &surface,
        rpc_request("session.login", login.clone(), json!(43)),
    )
    .await;
    let id = uuid::Uuid::new_v4().to_string();
    let kind = call(&surface, kind_request("session.login", login, &id)).await;
    assert_eq!(kind["result"]["factors"], legacy["result"]["factors"]);
    assert_eq!(
        kind["result"]["totp_required"],
        legacy["result"]["totp_required"]
    );
    assert_eq!(
        kind["result"]["token"].is_null(),
        legacy["result"]["token"].is_null(),
        "the token arm is the same arm in both dialects",
    );
    assert_eq!(kind["error"], legacy["error"]);
}

/// The handshake: `rpc.negotiate` is answered by the wire layer (not
/// dispatched into the mail table; plana-rpc-server intercepts it the same
/// way, server.rs:896), naming the protocol version, this build's
/// features, the caller's declared set and the configured dialect — in the
/// caller's own envelope either way.
/// comment-gate-ok: no dedicated cut — the reply's envelope rides the same
/// dialect arm pins (1)/(2) already pin; the params law is asserted here
/// directly (unknown feature, wrong protocol_version).
#[tokio::test]
async fn the_handshake_names_the_dialect_and_the_features() {
    let (surface, _) = surface("wire-negotiate").await;
    let id = uuid::Uuid::new_v4().to_string();
    let reply = call(
        &surface,
        kind_request("rpc.negotiate", json!({ "features": ["kind"] }), &id),
    )
    .await;
    assert_eq!(reply["kind"], json!("reply"), "{reply}");
    assert_eq!(reply["result"]["protocol_version"], json!(1));
    assert_eq!(reply["result"]["features"], json!(["kind"]), "{reply}");
    assert_eq!(reply["result"]["client_features"], json!(["kind"]));
    assert_eq!(reply["result"]["wire_mode"], json!("dual"));
    // A legacy negotiate in dual keeps the legacy envelope.
    let reply = call(&surface, rpc_request("rpc.negotiate", json!({}), json!(9))).await;
    assert!(reply.get("kind").is_none(), "{reply}");
    assert_eq!(reply["result"]["wire_mode"], json!("dual"));
    assert_eq!(reply["result"]["client_features"], json!([]));
    // Unknown feature and an unsupported protocol version are invalid
    // params; the version refusal names the version this build speaks.
    let reply = call(
        &surface,
        kind_request("rpc.negotiate", json!({ "features": ["task"] }), &id),
    )
    .await;
    assert_eq!(reply["error"]["code"], json!(-32602), "{reply}");
    let reply = call(
        &surface,
        kind_request("rpc.negotiate", json!({ "protocol_version": 2 }), &id),
    )
    .await;
    assert_eq!(reply["error"]["code"], json!(-32602));
    assert_eq!(reply["error"]["data"]["protocol_version"], json!(1));
}

/// `legacy` mode answers even kind frames in the old envelope: the mode
/// controls what the server EMITS, and an operator who pinned legacy
/// means it. (The frame still parses — plana's law — the reply is what
/// stays old.)
#[tokio::test]
async fn legacy_mode_answers_kind_calls_in_the_old_envelope() {
    let (mut surface, _) = surface("wire-legacy-mode").await;
    *Arc::get_mut(&mut surface.app.wire).expect("sole holder") =
        ayane::transport::WireFace::new(ayane::config::WireMode::Legacy);
    let id = uuid::Uuid::new_v4().to_string();
    let reply = call(&surface, kind_request("session.ping", json!({}), &id)).await;
    assert!(reply.get("kind").is_none(), "{reply}");
    assert_eq!(reply["result"]["ok"], json!(true));
}

/// `strict` refuses the legacy shape outright — the migration's end — and
/// keeps answering kind calls.
#[tokio::test]
async fn strict_refuses_the_legacy_shape_and_keeps_kind() {
    let (mut surface, _) = surface("wire-strict").await;
    *Arc::get_mut(&mut surface.app.wire).expect("sole holder") =
        ayane::transport::WireFace::new(ayane::config::WireMode::Strict);
    let reply = call(&surface, rpc_request("session.ping", json!({}), json!(1))).await;
    assert_eq!(reply["error"]["code"], json!(-32600), "{reply}");
    let id = uuid::Uuid::new_v4().to_string();
    let reply = call(&surface, kind_request("session.ping", json!({}), &id)).await;
    assert_eq!(reply["result"]["ok"], json!(true), "{reply}");
}

/// Notifications stay silent in both dialects — the pre-wire contract,
/// kept as-is (accepted, left unanswered). comment-gate-ok: no new arm —
/// the old handler returned None for id-less frames; non-regression guard.
/// comment-gate-ok: pre-existing contract, no new arm — the old handler
/// returned None for id-less frames; this pin guards non-regression only.
#[tokio::test]
async fn notifications_stay_silent_in_both_dialects() {
    let (surface, _) = surface("wire-notify").await;
    let mut ctx = ayane::rpc::WsContext::new();
    let legacy = ayane::transport::handle_one_for_tests(
        &surface,
        &mut ctx,
        &json!({ "jsonrpc": "2.0", "method": "mail.markSeen" }).to_string(),
    )
    .await;
    assert_eq!(legacy, None);
    let kind = ayane::transport::handle_one_for_tests(
        &surface,
        &mut ctx,
        &json!({ "jsonrpc": "2.0", "kind": "event", "method": "mail.markSeen" }).to_string(),
    )
    .await;
    assert_eq!(kind, None);
}

/// Pin (5), wired end to end: one legacy and one kind frame through the
/// dispatch, then the REAL `/api/health` — the counters the WS face
/// bumped are the ones the health payload reports.
#[tokio::test]
async fn health_counts_the_frames_the_ws_face_read() {
    let (surface, _) = surface("wire-health").await;
    let _ = call(&surface, rpc_request("session.ping", json!({}), json!(1))).await;
    let id = uuid::Uuid::new_v4().to_string();
    let _ = call(&surface, kind_request("session.ping", json!({}), &id)).await;
    let app = ayane::api::full_router(surface);
    let (status, value) = get_json(&app, "/api/health").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["wire"]["mode"], json!("dual"));
    assert_eq!(value["wire"]["legacy_frames"], json!(1));
    assert_eq!(value["wire"]["ambiguous_frames"], json!(0));
}
