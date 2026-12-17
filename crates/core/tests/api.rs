//! API-level tests: routing, auth, state round-trip and the apply loop,
//! all against a temporary store and a recording driver — no engine needed.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use axum::response::Response;
use axum::Router;
use tower::ServiceExt;

use ayane::config::Config;
use ayane::driver::RecordingDriver;
use ayane::state::AppState;
use ayane_store::RedbStateStore;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ayane-api-{tag}-{}", uuid::Uuid::new_v4()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

struct Fixture {
    app: Router,
    state_dir: PathBuf,
    /// The same store instance the app under test holds: the seed tests
    /// write factors the API cannot (that is the point — enrolment is
    /// the account's own surface, not the bulk editor's).
    store: std::sync::Arc<dyn ayane_store::StateStore>,
}

fn fixture(tag: &str, token: Option<&str>) -> Fixture {
    let root = temp_dir(tag);
    let store: std::sync::Arc<dyn ayane_store::StateStore> =
        std::sync::Arc::new(RedbStateStore::open(root.join("store.redb")).expect("store"));
    let driver = RecordingDriver::new(root.join("docker-compose.yml"));
    std::fs::write(root.join("docker-compose.yml"), "name: ayane\n").expect("compose stub");
    let config = Config {
        listen: "127.0.0.1:3023".parse().expect("listen"),
        log_filter: String::new(),
        state_dir: root.join("state"),
        admin_token: token.map(str::to_owned),
        webauthn_rp_id: None,
        webauthn_origins: Vec::new(),
        webauthn_rp_name: None,
        compose_file: root.join("docker-compose.yml"),
        cert_file: None,
        rpc_wire_mode: Default::default(),
        // The mail section is off in every control-plane test: the default
        // `MailConfig` is what an installation that has not enabled it gets,
        // and a test that does not opt in must not bind a port.
        mail: ayane::config::MailConfig::default(),
    };
    let app = ayane::app(AppState {
        store: store.clone(),
        driver: Arc::new(driver),
        config: Arc::new(config),
        auth: Arc::new(ayane::auth::AuthState::local()),
        // was before the mail engine existed.
        mail_health: None,
        pending_totp: std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        wire: ayane::transport::WireFace::dual(),
    });
    Fixture {
        app,
        state_dir: root.join("state"),
        store,
    }
}

async fn get(app: &Router, uri: &str, token: Option<&str>) -> (StatusCode, serde_json::Value) {
    let mut builder = Request::builder().uri(uri);
    if let Some(token) = token {
        builder = builder.header("x-admin-token", token);
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::empty()).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let body = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    let value = if body.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&body).expect("json body")
    };
    (status, value)
}

/// One GET and the whole reply, headers included (`get` keeps only what
/// a JSON body needs).
async fn get_raw(app: &Router, uri: &str) -> Response {
    app.clone()
        .oneshot(
            Request::builder()
                .uri(uri)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response")
}

/// The reply's `content-type`, for when the body's kind is the point.
fn content_type(response: &Response) -> &str {
    response
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
}

async fn put_state(app: &Router, token: &str) -> (StatusCode, serde_json::Value) {
    let body = serde_json::json!({
        "domains": [
            {"name": "example.test", "catch_all": "inbox@example.test", "enabled": true}
        ],
        "accounts": [
            {"address": "alice@example.test", "display_name": "Alice",
             "quota_bytes": 0, "password": "ayane-dev-pass-1"},
            {"address": "boss@example.test", "display_name": "Boss",
             "quota_bytes": 0, "password": "ayane-dev-pass-2"},
            {"address": "inbox@example.test", "display_name": "Inbox",
             "quota_bytes": 0, "password": "ayane-dev-pass-3"}
        ],
        "aliases": [
            {"source": "sales@example.test", "targets": ["boss@example.test"]}
        ],
        "shared": [],
        "policy": {"default_action": "reject", "allowlist": [], "denylist": []}
    });
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/state")
                .header("x-admin-token", token)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    let status = response.status();
    let body = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    (status, serde_json::from_slice(&body).expect("json"))
}

#[tokio::test]
async fn health_is_open_and_reports_the_engine_stack() {
    let fixture = fixture("health", None);
    let (status, value) = get(&fixture.app, "/api/health", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["service"], "ayane");
    assert_eq!(value["status"], "ok");
    // The wire block: the dialect this boot answers in (the config file's
    // `ayane.rpc_wire_mode`, default dual) and the two migration counters,
    // zero before any WS traffic. MUT:wire-health-fields — deleting the
    // member reds this: a strict cutover judged without the counters is a
    // guess, not an audit.
    assert_eq!(value["wire"]["mode"], "dual");
    assert_eq!(value["wire"]["legacy_frames"], 0);
    assert_eq!(value["wire"]["ambiguous_frames"], 0);
    // The mail plane is the self-written engine (`ayane-smtpd`) on both the
    // SMTP and the IMAP face; the retired Postfix/Dovecot rig names must
    // never come back, and the rspamd sidecar stays the filter.
    assert_eq!(value["engine"]["mta"], "ayane-smtpd");
    assert_eq!(value["engine"]["imap"], "ayane-smtpd");
    assert_eq!(value["engine"]["filter"], "rspamd");
    // The engine row the webmail status bar renders: the version line
    // `<semver> <branch>:<hash7>` the build pipeline stamps in. A build
    // outside the pipeline stamps `dev`; either way the line is present
    // and names the semver.
    let engine_version = value["engine_version"].as_str().expect("engine_version");
    assert!(
        engine_version.starts_with(env!("CARGO_PKG_VERSION")),
        "engine_version {engine_version:?} does not start with the crate semver"
    );
    // The network block: the transport the panel rides, and the region
    // the deployment declares — derived exactly the way production
    // derives it, so a host that exports AYANE_NETWORK_REGION (as the
    // rollout checklist tells operators to) sees its own answer here
    // instead of a test that only passes on region-less shells.
    assert_eq!(value["network"]["transport"], "ws");
    let declared = std::env::var("AYANE_NETWORK_REGION")
        .ok()
        .map(|region| region.trim().to_owned())
        .filter(|region| !region.is_empty())
        .unwrap_or_else(|| "XX".to_owned());
    assert_eq!(value["network"]["region"], declared);
}

// MUT:api-fallback-never-spa
#[tokio::test]
async fn an_unknown_api_route_is_a_json_404_never_the_spa() {
    let fixture = fixture("fallback", None);

    // A path under `/api/` that no route matched is a missing API route:
    // the uniform error body with a 404 — never `index.html` with a 200.
    for uri in ["/api/v1/does-not-exist", "/api/auth/nope"] {
        let response = get_raw(&fixture.app, uri).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{uri}");
        assert!(
            content_type(&response).starts_with("application/json"),
            "{uri}: {}",
            content_type(&response)
        );
        let body = to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("body");
        let value: serde_json::Value = serde_json::from_slice(&body).expect("json body");
        assert!(
            value["error"]
                .as_str()
                .is_some_and(|error| error.contains(uri)),
            "{uri}: {value}"
        );
    }

    // A client route is still the SPA's document.
    let response = get_raw(&fixture.app, "/inbox/x").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        content_type(&response).starts_with("text/html"),
        "{}",
        content_type(&response)
    );
}

#[tokio::test]
async fn management_requires_the_admin_token() {
    let fixture = fixture("auth", Some("sekret"));
    let (status, _) = get(&fixture.app, "/api/v1/state", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = get(&fixture.app, "/api/v1/state", Some("wrong")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Bearer form on the Authorization header must work identically.
    let response = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/state")
                .header("authorization", "Bearer sekret")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let response = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/state")
                .header("authorization", "Bearer wrong")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let (status, value) = get(&fixture.app, "/api/v1/state", Some("sekret")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["domains"].as_array().map(Vec::len), Some(0));
}

#[tokio::test]
async fn management_is_disabled_without_a_configured_token() {
    let fixture = fixture("no-token", None);
    let (status, value) = get(&fixture.app, "/api/v1/state", Some("anything")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(value["error"].as_str().unwrap().contains("ADMIN_TOKEN"));
}

#[tokio::test]
async fn put_state_stores_and_redacts() {
    let fixture = fixture("put", Some("sekret"));
    let (status, ack) = put_state(&fixture.app, "sekret").await;
    assert_eq!(status, StatusCode::OK, "ack {ack}");
    assert_eq!(ack["domains"], 1);
    assert_eq!(ack["accounts"], 3);
    assert_eq!(ack["aliases"], 1);

    let (status, state) = get(&fixture.app, "/api/v1/state", Some("sekret")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(state["accounts"].as_array().map(Vec::len), Some(3));
    assert_eq!(state["domains"][0]["catch_all"], "inbox@example.test");
    let serialized = state.to_string();
    assert!(
        !serialized.contains("ayane-dev-pass"),
        "GET state must never expose passwords: {serialized}"
    );
}

/// A TOTP factor survives a bulk state save and its secret never leaves
/// the process on a state read. This is the regression pin for the two
/// audit findings the enrolment feature introduced and this fix closed:
/// a `PUT` that carried no factor must not unenrol one (a lockout in one
/// panel click), and a `GET` that echoed the secret would hand every
/// bearer code to whoever can read the admin panel.
#[tokio::test]
async fn totp_factor_survives_state_put_and_its_secret_never_reads_back() {
    let fixture = fixture("totp-put", Some("sekret"));
    // First a bulk save to lay the three accounts down (the store starts
    // empty), then seed one of them with an enrolled factor directly —
    // enrolment is the account's own surface, not the bulk editor's.
    let (status, ack) = put_state(&fixture.app, "sekret").await;
    assert_eq!(status, StatusCode::OK, "ack {ack}");
    seeded_account_with_factor(&fixture, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 42);

    // The READ masks the secret but keeps the factor visible.
    let (status, state) = get(&fixture.app, "/api/v1/state", Some("sekret")).await;
    assert_eq!(status, StatusCode::OK);
    let alice_view = state["accounts"]
        .as_array()
        .expect("accounts")
        .iter()
        .find(|account| account["address"] == "alice@example.test")
        .expect("alice in read");
    assert_eq!(alice_view["totp"]["secret"], "__redacted__");
    assert_eq!(alice_view["totp"]["last_step"], 42);
    let serialized = state.to_string();
    assert!(
        !serialized.contains("GEZDGNBVGY3TQOJQ"),
        "GET state must never expose a TOTP secret: {serialized}"
    );

    // The WRITE carries no factor at all (PutAccount has no such field)
    // — yet the stored factor must survive untouched.
    let (status, ack) = put_state(&fixture.app, "sekret").await;
    assert_eq!(status, StatusCode::OK, "ack {ack}");
    let stored = fixture.store.load().expect("stored after put");
    let alice = stored
        .desired
        .accounts
        .iter()
        .find(|account| account.address.as_str() == "alice@example.test")
        .expect("alice after put");
    let factor = alice.totp.as_ref().expect("factor survives the bulk save");
    assert_eq!(factor.secret, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    assert_eq!(factor.last_step, 42);
}

/// Write `secret`/`last_step` onto alice's account through the same
/// store instance the app holds, replacing the whole snapshot (a store
/// save is snapshot-shaped; the caller passes the freshly loaded one).
fn seeded_account_with_factor(fixture: &Fixture, secret: &str, last_step: u64) {
    let stored = fixture.store.load().expect("stored");
    let mut seeded = stored.clone();
    let account = seeded
        .desired
        .accounts
        .iter_mut()
        .find(|account| account.address.as_str() == "alice@example.test")
        .expect("alice");
    account.totp = Some(ayane_proto::TotpFactor {
        secret: secret.to_owned(),
        last_step,
    });
    fixture.store.save(&seeded).expect("seed");
}

/// The apply's file snapshot (`state_dir/desired-state.json`) never
/// carries a TOTP secret: the file is the one state surface an ordinary
/// admin click WRITES (apply), it was world-readable at 0o644, and the
/// secret is a bearer second factor. This is the file-level pin the
/// GET-body pin could not cover — the same handler writes a file the
/// HTTP response never shows.
#[tokio::test]
async fn apply_snapshot_carries_no_totp_secret_and_is_owner_only() {
    let fixture = fixture("totp-apply", Some("sekret"));
    // Lay the accounts down first (the store starts empty), then enrol.
    let (status, ack) = put_state(&fixture.app, "sekret").await;
    assert_eq!(status, StatusCode::OK, "ack {ack}");
    seeded_account_with_factor(&fixture, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 7);

    let response = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/apply")
                .header("x-admin-token", "sekret")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);

    let snapshot = fixture.state_dir.join("desired-state.json");
    let bytes = std::fs::read(&snapshot).expect("snapshot exists after apply");
    let text = String::from_utf8(bytes).expect("utf8 snapshot");
    assert!(
        !text.contains("GEZDGNBVGY3TQOJQ"),
        "the apply snapshot must never carry a TOTP secret: {text}"
    );
    // The factor is stripped outright (the consumers need no factors);
    // what remains is the serde-default `null` placeholder — no secret,
    // no shape to fill in.
    assert!(
        !text.contains("\"totp\": {"),
        "the snapshot strips the factor outright (consumers need no factors): {text}"
    );
    let permissions = std::fs::metadata(&snapshot)
        .expect("metadata")
        .permissions();
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&permissions) & 0o777,
        0o600,
        "the snapshot is operational state, owner-only"
    );
}

#[tokio::test]
async fn put_state_rejects_short_passwords_and_bad_state() {
    let fixture = fixture("put-invalid", Some("sekret"));
    let body = serde_json::json!({
        "domains": [{"name": "example.test", "catch_all": null, "enabled": true}],
        "accounts": [
            {"address": "alice@example.test", "display_name": "A",
             "quota_bytes": 0, "password": "short"}
        ],
        "aliases": [], "shared": [],
        "policy": {"default_action": "reject", "allowlist": [], "denylist": []}
    });
    let response = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/state")
                .header("x-admin-token", "sekret")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Foreign catch-all must also be rejected with 422.
    let body = serde_json::json!({
        "domains": [{"name": "example.test", "catch_all": "inbox@other.test", "enabled": true}],
        "accounts": [
            {"address": "alice@example.test", "display_name": "A",
             "quota_bytes": 0, "password": "ayane-dev-pass-1"}
        ],
        "aliases": [], "shared": [],
        "policy": {"default_action": "reject", "allowlist": [], "denylist": []}
    });
    let response = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/state")
                .header("x-admin-token", "sekret")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn apply_writes_config_then_rewrites_nothing() {
    let fixture = fixture("apply", Some("sekret"));
    put_state(&fixture.app, "sekret").await;

    let response = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/apply")
                .header("x-admin-token", "sekret")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let report: serde_json::Value = serde_json::from_slice(
        &to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("body"),
    )
    .expect("report");
    let changed: Vec<_> = report["files"]
        .as_array()
        .expect("files")
        .iter()
        .filter(|f| f["changed"] == serde_json::Value::Bool(true))
        .collect();
    // Eight rendered maps, plus the routing snapshot the delivery consumer and
    // the split-process listener read (`desired-state.json`).
    assert_eq!(changed.len(), 9, "first apply writes every file: {report}");
    // The sender-login map rides every apply (2026-11-25): it is the table
    // reject_sender_login_mismatch consults on the submission ports.
    let login = fixture.state_dir.join("config/postfix/sender_login");
    let login_map = std::fs::read_to_string(&login).expect("sender_login");
    assert!(
        login_map.contains("alice@example.test alice@example.test"),
        "{login_map}"
    );

    let passwd = fixture.state_dir.join("config/dovecot/passwd");
    let contents = std::fs::read_to_string(&passwd).expect("passwd");
    assert!(contents.contains("alice@example.test:{SHA512-CRYPT}$6$rounds=10000$"));
    let mode = std::fs::metadata(&passwd)
        .expect("meta")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600, "passwd must be 0600, got {mode:o}");
    let maps = std::fs::read_to_string(fixture.state_dir.join("config/postfix/virtual_mailboxes"))
        .expect("maps");
    assert!(maps.contains("boss@example.test OK\n"));
    // The Gmail-style variant map is always written, and is empty (a no-op
    // table) while every inbound switch is off.
    let variants = fixture.state_dir.join("config/postfix/variant_aliases");
    assert_eq!(std::fs::read_to_string(&variants).expect("variant map"), "");

    let response = fixture
        .app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/apply")
                .header("x-admin-token", "sekret")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let report: serde_json::Value = serde_json::from_slice(
        &to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("body"),
    )
    .expect("report 2");
    let changed: Vec<_> = report["files"]
        .as_array()
        .expect("files")
        .iter()
        .filter(|f| f["changed"] == serde_json::Value::Bool(true))
        .collect();
    assert!(
        changed.is_empty(),
        "second apply must rewrite nothing: {report}"
    );
    // One service now: the SMTP listeners, hot-swapped. Postfix, Dovecot and
    // rspamd are not in the process (or in the path) any more, so a report that
    // still named three would be naming daemons nothing reloads.
    assert_eq!(
        report["reloaded"].as_array().map(Vec::len),
        Some(1),
        "the one service this engine reloads: {report}"
    );
    assert_eq!(report["reloaded"][0]["service"], "smtp", "{report}");
}

/// A state PUT that omits `password` must not reset the stored one — the
/// 2026-12-02 incident: a full-state replacement carrying placeholder
/// strings reset two system mailboxes that were never meant to have a
/// password. Passwordless accounts (the ruled shape for every human
/// mailbox) make the omission the NORMAL case, so this is the guard.
#[tokio::test]
async fn put_state_without_a_password_keeps_the_stored_hash() {
    let fixture = fixture("put-keep", Some("sekret"));
    let (status, _) = put_state(&fixture.app, "sekret").await;
    assert_eq!(status, StatusCode::OK);
    let before = fixture
        .store
        .load()
        .expect("load")
        .password_hash(&ayane_proto::Address::parse("alice@example.test").expect("addr"))
        .expect("alice has a hash")
        .to_owned();

    // The same accounts, no `password` field at all.
    let body = serde_json::json!({
        "domains": [{"name": "example.test", "catch_all": "inbox@example.test", "enabled": true}],
        "accounts": [
            {"address": "alice@example.test", "display_name": "Alice", "quota_bytes": 0},
            {"address": "boss@example.test", "display_name": "Boss", "quota_bytes": 0},
            {"address": "inbox@example.test", "display_name": "Inbox", "quota_bytes": 0}
        ],
        "aliases": [{"source": "sales@example.test", "targets": ["boss@example.test"]}],
        "shared": [],
        "policy": {"default_action": "reject", "allowlist": [], "denylist": []}
    });
    let response = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/state")
                .header("x-admin-token", "sekret")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    // MUT:put-state-keeps-hashes — an omitted password keeps the hash it
    // had; a replacement is not a reset.
    let after = fixture
        .store
        .load()
        .expect("load")
        .password_hash(&ayane_proto::Address::parse("alice@example.test").expect("addr"))
        .expect("alice still has a hash")
        .to_owned();
    assert_eq!(after, before, "the stored hash survived the replacement");
}

/// A NEW account submitted without a password is legal and passwordless —
/// the shape every mailbox has under the federated sign-in.
#[tokio::test]
async fn put_state_accepts_a_passwordless_account() {
    let fixture = fixture("put-passwordless", Some("sekret"));
    let body = serde_json::json!({
        "domains": [{"name": "example.test", "catch_all": null, "enabled": true}],
        "accounts": [
            {"address": "octo@example.test", "display_name": "Octo", "quota_bytes": 0}
        ],
        "aliases": [], "shared": [],
        "policy": {"default_action": "reject", "allowlist": [], "denylist": []}
    });
    let response = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/state")
                .header("x-admin-token", "sekret")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let stored = fixture.store.load().expect("load");
    assert!(
        stored
            .password_hash(&ayane_proto::Address::parse("octo@example.test").expect("addr"))
            .is_none(),
        "no hash was invented for it"
    );
    assert_eq!(stored.desired.accounts.len(), 1);
}

/// `clear_password: true` is the explicit way to drop a stored hash.
#[tokio::test]
async fn put_state_clear_password_drops_the_hash() {
    let fixture = fixture("put-clear", Some("sekret"));
    let (status, _) = put_state(&fixture.app, "sekret").await;
    assert_eq!(status, StatusCode::OK);
    let body = serde_json::json!({
        "domains": [{"name": "example.test", "catch_all": "inbox@example.test", "enabled": true}],
        "accounts": [
            {"address": "alice@example.test", "display_name": "Alice",
             "quota_bytes": 0, "clear_password": true},
            {"address": "boss@example.test", "display_name": "Boss", "quota_bytes": 0},
            {"address": "inbox@example.test", "display_name": "Inbox", "quota_bytes": 0}
        ],
        "aliases": [{"source": "sales@example.test", "targets": ["boss@example.test"]}],
        "shared": [],
        "policy": {"default_action": "reject", "allowlist": [], "denylist": []}
    });
    let response = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/state")
                .header("x-admin-token", "sekret")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let stored = fixture.store.load().expect("load");
    assert!(
        stored
            .password_hash(&ayane_proto::Address::parse("alice@example.test").expect("addr"))
            .is_none(),
        "the explicit clear dropped it"
    );
    // The other two kept theirs (omission is not a reset).
    assert!(stored
        .password_hash(&ayane_proto::Address::parse("boss@example.test").expect("addr"))
        .is_some());
}
