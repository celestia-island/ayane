//! Federated sign-in end to end, without a provider: the browser routes
//! (discovery, start, callback) under `tower::oneshot`, the RPC surface
//! through the test seam, and kirino's `HttpFetcher` replaced by a scripted
//! transport. The protocol (PKCE, state, token exchange) is kirino's; what
//! is pinned here is ayane's policy around it — binding, single use, the
//! purpose of an attempt, link-only first sign-in, the locked session (the
//! mailbox password as the account's second factor) and the locked
//! snapshot writes — and, at the end, the sign-in log: one event per
//! point, read through a thread-local subscriber, and nothing a round trip
//! carried ever on a line.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::body::{to_bytes, Body};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::Router;
use kirino::auth::identity::external::{ExternalIdentity, ExternalIdentityStore};
use kirino::auth::passport::oauth::HttpFetcher;
use serde_json::{json, Value};
use tower::ServiceExt;
use tracing_subscriber::prelude::*;
use url::Url;

use ayane::auth::{
    AuthState, FetchFailure, IdentityLinks, ProviderCatalog, GITHUB_CLIENT_ID_ENV,
    GOOGLE_CLIENT_ID_ENV, PUBLIC_BASE_URL_ENV,
};
use ayane::rpc::WsContext;
use ayane::state::AppState;
use ayane::transport::RpcSurface;
use ayane_store::{
    password, ExternalLink, RedbStateStore, StateStore, StoreError, StoredState, Template,
};

const PASSWORD: &str = "correct-horse-battery";
const ADMIN: &str = "admin-secret-token";
const BASE: &str = "https://mail.example.test";
/// GitHub's subject the scripted provider answers with.
const SUBJECT: u64 = 12345;
/// A second identity the scripted IdP answers for (bob's).
const BOB_SUBJECT: u64 = 67890;
/// An identity nobody links (the refusal cases).
const UNLINKED_SUBJECT: u64 = 11111;
/// alice's own provider identity, distinct from the one under test.
const ALICE_SUBJECT: u64 = 22222;
/// The identity bob links when a test needs a second mailbox's link.
const LINKED_SUBJECT: u64 = 33333;
/// The access token the scripted provider mints — a secret the sign-in log
/// must never carry (MUT:no-secret-in-log).
const ACCESS_TOKEN: &str = "at-scripted";
/// The ID token the scripted provider mints alongside it.
const ID_TOKEN: &str = "idt-scripted";
/// The email the scripted userinfo carries.
const EMAIL: &str = "octocat@example.com";

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ayane-federated-{tag}-{}", uuid::Uuid::new_v4()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// The provider, scripted: one access token, one subject. A test may arm
/// one leg to fail with an error of its choosing (`fail`).
///
/// comment-gate-ok: test harness, not the code under test.
#[derive(Default)]
struct Scripted {
    subject: AtomicU64,
    calls: Mutex<Vec<String>>,
    /// The next call of a leg (`"token"` / `"userinfo"`) answers this
    /// error instead — once.
    failure: Mutex<Option<(&'static str, anyhow::Error)>>,
    /// What the provider answers for `email_verified`. The first-sign-in
    /// claim matches only a VERIFIED address, so the refusal case flips
    /// this off.
    email_verified: AtomicBool,
    /// The `username`/`preferred_username` claim (the production IdP
    /// answers with the account's own handle — `langyo` — which is what
    /// the username matching path keys on).
    username: Mutex<String>,
}

impl Scripted {
    /// Make the next call of `leg` fail with `error`.
    fn fail(&self, leg: &'static str, error: anyhow::Error) {
        *self.failure.lock().expect("failure") = Some((leg, error));
    }

    /// The armed failure for `leg`, if this is the call it was armed for.
    fn take_failure(&self, leg: &str) -> Option<anyhow::Error> {
        let mut armed = self.failure.lock().expect("failure");
        match armed.as_ref() {
            Some((armed_leg, _)) if *armed_leg == leg => armed.take().map(|(_, error)| error),
            _ => None,
        }
    }
}

#[async_trait]
impl HttpFetcher for Scripted {
    async fn post_form(&self, url: &Url, params: &[(&str, &str)]) -> anyhow::Result<Value> {
        let fields: HashMap<&str, &str> = params.iter().copied().collect();
        // The token request kirino builds spends the PKCE verifier.
        assert!(fields.get("code_verifier").is_some_and(|v| v.len() >= 43));
        assert_eq!(fields.get("grant_type"), Some(&"authorization_code"));
        self.calls
            .lock()
            .expect("calls")
            .push(format!("form {}", url.path()));
        if let Some(error) = self.take_failure("token") {
            return Err(error);
        }
        Ok(json!({ "access_token": ACCESS_TOKEN, "token_type": "Bearer", "id_token": ID_TOKEN }))
    }

    async fn post_json(&self, url: &Url, body: &Value) -> anyhow::Result<Value> {
        assert!(body["code_verifier"]
            .as_str()
            .is_some_and(|v| v.len() >= 43));
        assert!(
            body.get("client_secret").is_none(),
            "a public client sends no secret"
        );
        self.calls
            .lock()
            .expect("calls")
            .push(format!("json {}", url.path()));
        if let Some(error) = self.take_failure("token") {
            return Err(error);
        }
        Ok(json!({ "access_token": ACCESS_TOKEN, "token_type": "Bearer", "id_token": ID_TOKEN }))
    }

    async fn get_bearer(&self, url: &Url, access_token: &str) -> anyhow::Result<Value> {
        assert_eq!(url.as_str(), "https://api.github.com/user");
        assert_eq!(access_token, ACCESS_TOKEN);
        self.calls
            .lock()
            .expect("calls")
            .push("bearer /user".to_owned());
        if let Some(error) = self.take_failure("userinfo") {
            return Err(error);
        }
        let username = self.username.lock().expect("username mutex").clone();
        Ok(json!({
            "id": self.subject.load(Ordering::SeqCst),
            "login": "octocat",
            "username": username,
            "preferred_username": username,
            "name": "The Octocat",
            "email": EMAIL,
            "email_verified": self.email_verified.load(Ordering::SeqCst),
        }))
    }
}

struct Fixture {
    app: Router,
    surface: RpcSurface,
    store: Arc<RedbStateStore>,
    http: Arc<Scripted>,
    _root: PathBuf,
}

/// The fixture with GitHub as a public client and no other provider.
fn fixture(tag: &str) -> Fixture {
    fixture_with(tag, false)
}

/// The fixture: GitHub as a public client, plus Google (a public client
/// too) when `google` is set — the two-provider deployment the
/// wrong-route refusals need, since a route only exists for a configured
/// provider.
fn fixture_with(tag: &str, google: bool) -> Fixture {
    // Before any sign-in event can be emitted (see `LogLayer`).
    subscriber_once();
    let root = temp_dir(tag);
    let store = Arc::new(RedbStateStore::open(root.join("store.redb")).expect("store"));
    let mk = |raw: &str, admin: bool| ayane_proto::Account {
        id: uuid::Uuid::new_v4(),
        address: ayane_proto::Address::parse(raw).expect("address"),
        display_name: raw.split('@').next().unwrap_or(raw).to_owned(),
        quota_bytes: 0,
        role: if admin {
            ayane_proto::AccountRole::Admin
        } else {
            ayane_proto::AccountRole::User
        },
        totp: None,
        passkeys: Vec::new(),
        passkey_user_handle: None,
        admin,
    };
    let alice = mk("alice@example.test", true);
    let bob = mk("bob@example.test", false);
    let mut hashes = HashMap::new();
    for account in [&alice, &bob] {
        hashes.insert(
            account.address.to_string(),
            password::hash_password(PASSWORD).expect("hash"),
        );
    }
    store
        .save(&StoredState {
            desired: ayane_proto::DesiredState {
                domains: vec![ayane_proto::MailDomain {
                    name: "example.test".to_owned(),
                    catch_all: None,
                    enabled: true,
                    dkim: None,
                }],
                accounts: vec![alice, bob],
                ..Default::default()
            },
            password_hashes: hashes,
            external_identities: Vec::new(),
        })
        .expect("seed");
    let config = ayane::config::Config {
        webauthn_rp_id: None,
        webauthn_origins: Vec::new(),
        webauthn_rp_name: None,
        listen: "127.0.0.1:3023".parse().expect("listen"),
        log_filter: String::new(),
        state_dir: root.join("state"),
        admin_token: Some(ADMIN.to_owned()),
        compose_file: root.join("docker-compose.yml"),
        cert_file: None,
        rpc_wire_mode: Default::default(),
        // The mail section is off in every control-plane test: the default
        // `MailConfig` is what an installation that has not enabled it gets,
        // and a test that does not opt in must not bind a port.
        mail: ayane::config::MailConfig::default(),
    };
    // GitHub as a public client; Google only when asked for.
    let catalog = ProviderCatalog::from_env_with(|name| match name {
        GITHUB_CLIENT_ID_ENV => Some("cid-github".to_owned()),
        GOOGLE_CLIENT_ID_ENV if google => Some("cid-google".to_owned()),
        PUBLIC_BASE_URL_ENV => Some(BASE.to_owned()),
        _ => None,
    })
    .expect("catalog");
    let http = Arc::new(Scripted {
        subject: AtomicU64::new(SUBJECT),
        username: Mutex::new(String::new()),
        email_verified: AtomicBool::new(true),
        calls: Mutex::new(Vec::new()),
        failure: Mutex::new(None),
    });
    let app = AppState {
        store: store.clone(),
        driver: Arc::new(ayane::driver::RecordingDriver::new(
            root.join("docker-compose.yml"),
        )),
        config: Arc::new(config),
        auth: Arc::new(AuthState::new(catalog, http.clone())),
        mail_health: None,
        pending_totp: std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        wire: ayane::transport::WireFace::dual(),
    };
    let surface = RpcSurface {
        app: app.clone(),
        sessions: Arc::new(ayane::session::SessionStore::new()),
    };
    let router = ayane::api::full_router(surface.clone());
    Fixture {
        app: router,
        surface,
        store,
        http,
        _root: root,
    }
}

/// One call on a fresh, unauthenticated connection.
async fn call(surface: &RpcSurface, method: &str, params: Value) -> Value {
    call_on(surface, &mut WsContext::new(), method, params).await
}

/// One call on `ctx` — a connection that may already carry a session.
async fn call_on(surface: &RpcSurface, ctx: &mut WsContext, method: &str, params: Value) -> Value {
    let text = ayane::transport::handle_one_for_tests(
        surface,
        ctx,
        &json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string(),
    )
    .await
    .expect("reply");
    serde_json::from_str(&text).expect("json")
}

/// `GET uri` with at most one extra header.
async fn request_with(
    app: &Router,
    uri: &str,
    header: Option<(&str, String)>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut builder = Request::builder().uri(uri);
    if let Some((name, value)) = header {
        builder = builder.header(name, value);
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::empty()).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let headers = response.headers().clone();
    let body = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    (status, headers, body.to_vec())
}

async fn request(
    app: &Router,
    uri: &str,
    cookie: Option<&str>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    request_with(app, uri, cookie.map(|value| ("cookie", value.to_owned()))).await
}

/// `GET /api/v1/state` carrying one credential header: the status alone.
async fn rest_status(app: &Router, header: &'static str, value: String) -> StatusCode {
    request_with(app, "/api/v1/state", Some((header, value)))
        .await
        .0
}

fn location(headers: &HeaderMap) -> String {
    headers
        .get("location")
        .expect("a redirect")
        .to_str()
        .expect("location")
        .to_owned()
}

fn query_value(url: &str, key: &str) -> Option<String> {
    let parsed = Url::parse(url).expect("url");
    parsed
        .query_pairs()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.into_owned())
}

/// The `ayane_oauth_binding` cookie the start route set (its raw value).
fn binding_of(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("ayane_oauth_binding="))
        .map(|value| {
            value
                .split(';')
                .next()
                .unwrap_or("")
                .split_once('=')
                .map(|(_, v)| v.to_owned())
                .unwrap_or_default()
        })
        .filter(|value| !value.is_empty())
}

/// `session.oauthBegin` alone: the `href` it answers (ticket unspent).
async fn begin(fx: &Fixture, params: Value) -> String {
    let begun = call(&fx.surface, "session.oauthBegin", params).await;
    begun["result"]["href"]
        .as_str()
        .unwrap_or_else(|| panic!("{begun}"))
        .to_owned()
}

/// `GET href`: spend the ticket; the authorize redirect's `Location` and
/// the binding cookie value the browser now holds.
async fn navigate(fx: &Fixture, href: &str) -> (String, String) {
    let (status, headers, _) = request(&fx.app, href, None).await;
    assert_eq!(status, StatusCode::FOUND);
    let target = location(&headers);
    assert!(
        target.starts_with("https://github.com/login/oauth/authorize?"),
        "{target}"
    );
    // The authorization request carries PKCE and the redirect, never a secret.
    for pair in [
        "code_challenge_method=S256",
        "code_challenge=",
        "state=",
        "client_id=cid-github",
    ] {
        assert!(target.contains(pair), "{target} lacks {pair}");
    }
    assert!(
        target.contains(&format!(
            "redirect_uri={}",
            urlencode(&format!("{BASE}/api/auth/oauth/github/callback"))
        )),
        "{target}"
    );
    let binding = binding_of(&headers).expect("the start route sets the binding cookie");
    (target, binding)
}

/// `session.oauthBegin` → `GET href`: the href, the authorize redirect's
/// `Location` and the binding cookie value.
async fn start(fx: &Fixture, params: Value) -> (String, String, String) {
    let href = begin(fx, params).await;
    assert!(href.starts_with("/api/auth/oauth/github?ticket="), "{href}");
    let (target, binding) = navigate(fx, &href).await;
    (href, target, binding)
}

/// The provider's redirect back, for the `state` of an authorize redirect,
/// sent with `cookie` (the raw binding value; `None` = no cookie).
async fn callback(fx: &Fixture, authorize: &str, query: &str, cookie: Option<&str>) -> String {
    let state = query_value(authorize, "state").expect("state in the authorize URL");
    let uri = format!("/api/auth/oauth/github/callback?{query}&state={state}");
    let header = cookie.map(|value| format!("ayane_oauth_binding={value}"));
    let (_, headers, _) = request(&fx.app, &uri, header.as_deref()).await;
    location(&headers)
}

/// Drive one attempt from `session.oauthBegin` to the callback with the
/// browser that started it; the callback's `Location`.
async fn round_trip(fx: &Fixture, params: Value, query: &str) -> String {
    let (_, authorize, binding) = start(fx, params).await;
    callback(fx, &authorize, query, Some(&binding)).await
}

/// `address` signs in through the provider: its identity (`subject`) is
/// linked, the round trip runs, the handoff is claimed. The session token
/// — LOCKED, the mailbox password still owed.
async fn locked_provider_session(fx: &Fixture, address: &str, subject: u64) -> String {
    IdentityLinks::new(fx.store.clone())
        .link(
            &ExternalIdentity::opaque("github", subject.to_string()),
            account_id(fx, address),
        )
        .await
        .expect("pre-link");
    fx.http.subject.store(subject, Ordering::SeqCst);
    let landed = round_trip(fx, json!({ "provider": "github" }), "code=code-1").await;
    let code = landed
        .strip_prefix("/login?handoff=")
        .unwrap_or_else(|| panic!("{landed}"))
        .to_owned();
    let claim = call(&fx.surface, "session.claimHandoff", json!({ "code": code })).await;
    assert_eq!(claim["result"]["address"], address, "{claim}");
    assert_eq!(claim["result"]["needs_mailbox_password"], true, "{claim}");
    claim["result"]["token"].as_str().expect("token").to_owned()
}

/// A provider session for `address`, UNLOCKED.
///
/// The same REAL round trip as [`locked_provider_session`] (pre-linked
/// identity → provider hop → handoff → claim), then the mailbox password
/// proves the lock. Tests of the account surface (link / unlink / the link
/// log) need an unlocked session: the surface refuses a locked one, and the
/// password entrance that used to hand them one is closed under the
/// federated sign-in (2026-12-02).
///
/// The pre-link the round trip needs is TRANSIENT: when this call created
/// it, it is removed again before returning, and the scripted IdP goes back
/// to the subject it answered with before. Callers assert on the link
/// table, so a helper that left its scaffolding behind would change what
/// they measure.
async fn provider_session(fx: &Fixture, address: &str, subject: u64) -> String {
    let identity = ExternalIdentity::opaque("github", subject.to_string());
    let had_link = IdentityLinks::new(fx.store.clone())
        .find_user(&identity)
        .await
        .expect("links")
        .is_some();
    let previous_subject = fx.http.subject.load(Ordering::SeqCst);
    let token = locked_provider_session(fx, address, subject).await;
    if !had_link {
        IdentityLinks::new(fx.store.clone())
            .unlink(&identity, account_id(fx, address))
            .await
            .expect("transient link removed");
    }
    fx.http.subject.store(previous_subject, Ordering::SeqCst);
    let unlocked = call(
        &fx.surface,
        "session.unlockMailbox",
        json!({ "token": token, "password": PASSWORD }),
    )
    .await;
    assert!(
        unlocked["error"].is_null(),
        "the mailbox password unlocks the provider session: {unlocked}"
    );
    token
}

/// Percent-encoding the way `url` writes a query value (enough for a URL).
fn urlencode(raw: &str) -> String {
    Url::parse_with_params("http://x/", [("r", raw)])
        .expect("url")
        .query()
        .and_then(|q| q.strip_prefix("r="))
        .unwrap_or_default()
        .to_owned()
}

fn cookie_flags(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .map(str::to_owned)
        .collect()
}

#[tokio::test]
async fn the_discovery_document_names_the_configured_providers() {
    let fx = fixture("discovery");
    let (status, _, body) = request(&fx.app, "/api/auth/login-methods", None).await;
    assert_eq!(status, StatusCode::OK);
    let policy: Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(policy["mode"], "federated");
    assert_eq!(policy["password"], true);
    assert_eq!(policy["methods"][0]["provider"], "github");
    assert_eq!(policy["methods"][0]["href"], "/api/auth/oauth/github");
    assert_eq!(policy["methods"].as_array().expect("list").len(), 1);
    // The RPC answers the same document.
    let reply = call(&fx.surface, "session.loginPolicy", json!({})).await;
    assert_eq!(reply["result"], policy);
}

#[tokio::test]
async fn a_ticket_starts_exactly_one_attempt() {
    // Two providers, so that "another provider's route" is a route that
    // exists: the refusal below is the ticket's mismatch, not an unknown
    // provider.
    let fx = fixture_with("ticket", true);
    let (href, _, binding) = start(&fx, json!({ "provider": "github" })).await;
    assert!(!binding.is_empty());
    // MUT:ticket-single-use — the href is spent; a second navigation of
    // the very same URL never reaches the provider again.
    let (status, headers, _) = request(&fx.app, &href, None).await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(location(&headers), "/login?oauth_error=state");
    assert!(binding_of(&headers).is_none(), "no new binding is issued");

    // MUT:ticket-provider-before-spend — a ticket minted for GitHub and
    // presented on Google's route is refused BY NAME and is NOT consumed:
    // the same wrong turn can be taken twice and cost the browser nothing.
    let href = begin(&fx, json!({ "provider": "github" })).await;
    let ticket = href.split("ticket=").nth(1).expect("ticket").to_owned();
    for _ in 0..2 {
        let (status, headers, _) = request(
            &fx.app,
            &format!("/api/auth/oauth/google?ticket={ticket}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FOUND);
        assert_eq!(location(&headers), "/login?oauth_error=mismatch_provider");
        assert!(
            binding_of(&headers).is_none(),
            "no binding is issued on a refusal"
        );
    }
    // The ticket outlives the refusals: on ITS provider's route it still
    // starts the attempt…
    navigate(&fx, &href).await;
    // …exactly once: after that one successful use the ticket is dead.
    let (status, headers, _) = request(&fx.app, &href, None).await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(location(&headers), "/login?oauth_error=state");
    assert!(binding_of(&headers).is_none());

    // No ticket at all reads the same way.
    let (status, headers, _) = request(&fx.app, "/api/auth/oauth/github", None).await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(location(&headers), "/login?oauth_error=state");
    // An unknown provider is refused by name, and before anything is
    // spent: a real ticket in that request is still good afterwards.
    let href = begin(&fx, json!({ "provider": "github" })).await;
    let ticket = href.split("ticket=").nth(1).expect("ticket").to_owned();
    let (status, headers, _) = request(
        &fx.app,
        &format!("/api/auth/oauth/gitlab?ticket={ticket}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(location(&headers), "/login?oauth_error=unknown_provider");
    assert!(binding_of(&headers).is_none());
    navigate(&fx, &href).await;
}

#[tokio::test]
async fn oauth_begin_is_a_sign_in_whatever_token_is_around() {
    let fx = fixture("purpose");
    // The connection is authenticated as bob…
    let mut ctx = WsContext::new();
    // bob signs in through his linked provider identity — the password
    // entrance is closed under the federated sign-in (2026-12-02).
    let token = provider_session(&fx, "bob@example.test", BOB_SUBJECT).await;
    // Pin the session on THIS connection (the helper signed in on its own).
    let pinned = call_on(
        &fx.surface,
        &mut ctx,
        "session.whoami",
        json!({ "token": token }),
    )
    .await;
    assert!(pinned["error"].is_null(), "{pinned}");
    // …but the identity the provider answers with next is one NOBODY
    // linked, which is what the round trips below are about (bob's own
    // subject got linked by the sign-in above).
    fx.http.subject.store(UNLINKED_SUBJECT, Ordering::SeqCst);
    // MUT:oauth-begin-always-login — the purpose is the method's. A session
    // on the connection, or a token in the params, must not turn
    // `session.oauthBegin` into a link for that mailbox: an attempt started
    // here is a sign-in, lands on the login page, and stores no link.
    for params in [
        json!({ "provider": "github" }),
        json!({ "provider": "github", "token": token }),
    ] {
        let begun = call_on(&fx.surface, &mut ctx, "session.oauthBegin", params.clone()).await;
        let href = begun["result"]["href"]
            .as_str()
            .unwrap_or_else(|| panic!("{begun}"));
        let (authorize, binding) = navigate(&fx, href).await;
        let landed = callback(&fx, &authorize, "code=code-1", Some(&binding)).await;
        assert_eq!(landed, "/login?oauth_error=unlinked", "{params}");
    }
    // The sign-ins stored nothing (the helper's own scaffolding link is
    // removed again before it returns).
    assert!(
        fx.store
            .load()
            .expect("load")
            .external_identities
            .is_empty(),
        "the sign-in round trips link nothing"
    );
    // Linking is the authenticated method's, and only that.
    let linked = call_on(
        &fx.surface,
        &mut ctx,
        "session.linkIdentity",
        json!({ "provider": "github" }),
    )
    .await;
    let href = linked["result"]["href"]
        .as_str()
        .unwrap_or_else(|| panic!("{linked}"));
    let (authorize, binding) = navigate(&fx, href).await;
    let landed = callback(&fx, &authorize, "code=code-1", Some(&binding)).await;
    assert_eq!(landed, "/account?linked=github");
    let links = fx.store.load().expect("load").external_identities;
    // One link, bob's: the one this authenticated link just wrote. The
    // scaffolding link the helper signed him in by is removed again.
    assert_eq!(links.len(), 1, "{links:?}");
    assert_eq!(links[0].address.as_str(), "bob@example.test", "{links:?}");
    assert!(
        links
            .iter()
            .any(|link| link.subject == UNLINKED_SUBJECT.to_string()),
        "the link under test was written: {links:?}"
    );
}

#[tokio::test]
async fn the_binding_cookie_is_http_only_lax_scoped_and_secure() {
    let fx = fixture("cookie");
    let begun = call(
        &fx.surface,
        "session.oauthBegin",
        json!({ "provider": "github" }),
    )
    .await;
    let href = begun["result"]["href"].as_str().expect("href").to_owned();
    let (_, headers, _) = request(&fx.app, &href, None).await;
    let set = cookie_flags(&headers);
    assert_eq!(set.len(), 1, "{set:?}");
    let cookie = &set[0];
    // MUT:binding-cookie-flags — the binding must be unreachable from
    // script (HttpOnly), scoped to the OAuth routes, short-lived, and
    // Secure because the public base URL is https.
    for flag in [
        "HttpOnly",
        "SameSite=Lax",
        "Path=/api/auth/oauth",
        "Max-Age=600",
        "Secure",
    ] {
        assert!(cookie.contains(flag), "{cookie} lacks {flag}");
    }
}

#[tokio::test]
async fn the_callback_requires_the_browser_that_started_the_attempt() {
    let fx = fixture("binding");
    // MUT:binding-required — without the binding cookie the callback is
    // refused BEFORE any token is exchanged.
    let (_, authorize, _) = start(&fx, json!({ "provider": "github" })).await;
    let target = callback(&fx, &authorize, "code=code-1", None).await;
    assert_eq!(target, "/login?oauth_error=binding");
    assert!(
        fx.http.calls.lock().expect("calls").is_empty(),
        "no token was exchanged"
    );

    // Mismatched cookie: same refusal, still no exchange.
    let (_, authorize, _) = start(&fx, json!({ "provider": "github" })).await;
    let target = callback(&fx, &authorize, "code=code-1", Some("not-the-binding")).await;
    assert_eq!(target, "/login?oauth_error=binding");
    assert!(fx.http.calls.lock().expect("calls").is_empty());

    // MUT:binding-per-attempt — another attempt's binding is a mismatch too.
    let (_, first, first_binding) = start(&fx, json!({ "provider": "github" })).await;
    let (_, second, second_binding) = start(&fx, json!({ "provider": "github" })).await;
    let target = callback(&fx, &first, "code=code-1", Some(&second_binding)).await;
    assert_eq!(target, "/login?oauth_error=binding");
    // The attempt a wrong browser presented is spent with the refusal: its
    // own browser cannot pick it up afterwards either (fail closed).
    let target = callback(&fx, &first, "code=code-1", Some(&first_binding)).await;
    assert_eq!(target, "/login?oauth_error=state");
    assert!(fx.http.calls.lock().expect("calls").is_empty());
    // The other attempt was never presented and still works for its browser.
    let target = callback(&fx, &second, "code=code-1", Some(&second_binding)).await;
    assert_eq!(target, "/login?oauth_error=unlinked");
    assert_eq!(fx.http.calls.lock().expect("calls").len(), 2);
}

#[tokio::test]
async fn an_unlinked_identity_signs_nobody_in() {
    let fx = fixture("unlinked");
    let target = round_trip(&fx, json!({ "provider": "github" }), "code=code-1").await;
    // MUT:link-only-first-sign-in — no mailbox exists for this identity
    // and none is created: the SPA gets a closed reason, nothing else.
    assert_eq!(target, "/login?oauth_error=unlinked");
    assert!(
        !target.contains("handoff="),
        "no handoff for an unlinked identity"
    );
    let state = fx.store.load().expect("load");
    assert!(state.external_identities.is_empty());
    assert_eq!(
        state.desired.accounts.len(),
        2,
        "no mailbox was provisioned"
    );
}

#[tokio::test]
async fn a_linked_identity_hands_off_into_a_locked_session() {
    let fx = fixture("linked");
    let links = IdentityLinks::new(fx.store.clone());
    let alice = fx.store.load().expect("load").desired.accounts[0].id;
    links
        .link(
            &ExternalIdentity::opaque("github", SUBJECT.to_string()),
            alice,
        )
        .await
        .expect("pre-link");

    let (_, authorize, binding) = start(
        &fx,
        json!({ "provider": "github", "returnTo": "/inbox?box=Sent" }),
    )
    .await;
    let state = query_value(&authorize, "state").expect("state");
    let uri = format!("/api/auth/oauth/github/callback?code=code-1&state={state}");
    let (status, headers, _) = request(
        &fx.app,
        &uri,
        Some(&format!("ayane_oauth_binding={binding}")),
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    let target = location(&headers);
    assert!(target.starts_with("/login?handoff="), "{target}");
    // No token ever rides a URL: the handoff is a one-time code.
    assert!(
        !target.contains("at-scripted") && !target.contains("token="),
        "{target}"
    );
    // The binding cookie is cleared on the way out.
    let cleared = cookie_flags(&headers);
    assert!(
        cleared.iter().any(|c| c.contains("Max-Age=0")),
        "{cleared:?}"
    );
    let code = target.split("handoff=").nth(1).expect("code").to_owned();

    // Nothing can claim it over the RPC before the SPA does — and the
    // claim is one-time.
    let claim = call(&fx.surface, "session.claimHandoff", json!({ "code": code })).await;
    let result = &claim["result"];
    assert_eq!(result["address"], "alice@example.test");
    assert_eq!(result["needs_mailbox_password"], true);
    assert_eq!(result["return_to"], "/inbox?box=Sent");
    // `admin` is the authority the session HOLDS: none while the mailbox
    // is locked, though alice's account is an administrator (the full
    // probe is `a_locked_provider_session_administers_nothing_until_the_mailbox_password_is_proven`).
    assert_eq!(result["admin"], false);
    let token = result["token"].as_str().expect("token").to_owned();
    assert_eq!(token.len(), 64, "a 32-byte session token in hex");
    // MUT:handoff-one-time — the code is spent.
    let again = call(&fx.surface, "session.claimHandoff", json!({ "code": code })).await;
    assert_eq!(
        again["error"]["message"],
        "Session.HandoffInvalid: the sign-in handoff is unknown, spent or expired"
    );

    // Mail refuses while the mailbox is locked.
    let mail = call(&fx.surface, "mail.list", json!({ "token": token })).await;
    // MUT:mail-locked — the provider proved the identity, not the mailbox.
    assert_eq!(
        mail["error"]["message"],
        "Session.MailboxLocked: the mailbox is locked: enter the mailbox password"
    );
    // The lock is what is under test, and it answers before the parameters
    // are read — so the id here only has to be *shaped* like one the webui
    // sends (a maildir file name), not to name a real message.
    let star = call(
        &fx.surface,
        "mail.star",
        json!({ "token": token, "uid": "1700000000.M1P2Q3.host:2,", "mailbox": "INBOX" }),
    )
    .await;
    assert!(star["error"]["message"]
        .as_str()
        .unwrap_or("")
        .starts_with("Session.MailboxLocked:"));
    let who = call(&fx.surface, "session.whoami", json!({ "token": token })).await;
    assert_eq!(who["result"]["needs_mailbox_password"], true);

    // A wrong password is refused and leaves the session locked.
    let wrong = call(
        &fx.surface,
        "session.unlockMailbox",
        json!({ "token": token, "password": "nope" }),
    )
    .await;
    assert_eq!(
        wrong["error"]["message"],
        "Session.InvalidCredentials: mailbox password is wrong"
    );
    let mail = call(&fx.surface, "mail.list", json!({ "token": token })).await;
    assert!(mail["error"]["message"]
        .as_str()
        .unwrap_or("")
        .starts_with("Session.MailboxLocked:"));

    // The right one unlocks: mail now reaches the reader.
    let unlocked = call(
        &fx.surface,
        "session.unlockMailbox",
        json!({ "token": token, "password": PASSWORD }),
    )
    .await;
    assert_eq!(unlocked["result"]["ok"], true);
    // Unlocked, the administrator's authority is the session's again.
    let who = call(&fx.surface, "session.whoami", json!({ "token": token })).await;
    assert_eq!(who["result"]["admin"], true);
    assert_eq!(who["result"]["needs_mailbox_password"], false);
    // The read path is a walk over the deployment's maildirs, so an
    // account whose maildir nothing has written yet lists as empty — the
    // unlock is what the answer proves was honoured.
    let mail = call(&fx.surface, "mail.list", json!({ "token": token })).await;
    assert!(mail.get("error").is_none(), "{mail}");
    assert_eq!(mail["result"]["total"], 0, "{mail}");
    assert_eq!(mail["result"]["unread"], 0, "{mail}");
    // Nothing left to unlock.
    let again = call(
        &fx.surface,
        "session.unlockMailbox",
        json!({ "token": token, "password": PASSWORD }),
    )
    .await;
    assert_eq!(
        again["error"]["message"],
        "Session.MailboxNotLocked: this session owes no mailbox password"
    );

    // The sign-in through the link was recorded.
    let listed = links.list_for_user(alice).await.expect("list");
    assert!(listed[0].last_login_at.is_some());
}

#[tokio::test]
async fn a_foreign_return_address_is_dropped_and_a_same_origin_one_kept() {
    let fx = fixture("return");
    let links = IdentityLinks::new(fx.store.clone());
    let alice = fx.store.load().expect("load").desired.accounts[0].id;
    links
        .link(
            &ExternalIdentity::opaque("github", SUBJECT.to_string()),
            alice,
        )
        .await
        .expect("pre-link");
    for (asked, expected) in [
        ("https://evil.example/inbox", Value::Null),
        ("/inbox", json!("/inbox")),
    ] {
        let begun = call(
            &fx.surface,
            "session.oauthBegin",
            json!({ "provider": "github", "returnTo": asked }),
        )
        .await;
        let href = begun["result"]["href"].as_str().expect("href").to_owned();
        let (_, headers, _) = request(&fx.app, &href, None).await;
        let binding = binding_of(&headers).expect("binding");
        let target = location(&headers);
        let state = query_value(&target, "state").expect("state");
        let uri = format!("/api/auth/oauth/github/callback?code=c&state={state}");
        let (_, headers, _) = request(
            &fx.app,
            &uri,
            Some(&format!("ayane_oauth_binding={binding}")),
        )
        .await;
        let code = location(&headers)
            .split("handoff=")
            .nth(1)
            .expect("handoff")
            .to_owned();
        let claim = call(&fx.surface, "session.claimHandoff", json!({ "code": code })).await;
        assert_eq!(claim["result"]["return_to"], expected, "{asked}");
    }
}

#[tokio::test]
async fn a_link_sign_in_stores_the_identity_for_the_authenticated_mailbox() {
    let fx = fixture("link");
    // bob signs in with his password…
    let token = provider_session(&fx, "bob@example.test", BOB_SUBJECT).await;
    // …and links GitHub from the account page.
    let begun = call(
        &fx.surface,
        "session.linkIdentity",
        json!({ "token": token, "provider": "github" }),
    )
    .await;
    let href = begun["result"]["href"].as_str().expect("href").to_owned();
    let (_, headers, _) = request(&fx.app, &href, None).await;
    let binding = binding_of(&headers).expect("binding");
    let state = query_value(&location(&headers), "state").expect("state");
    let uri = format!("/api/auth/oauth/github/callback?code=c&state={state}");
    let (status, headers, _) = request(
        &fx.app,
        &uri,
        Some(&format!("ayane_oauth_binding={binding}")),
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    // MUT:link-purpose — the callback knows (from the state) that this
    // attempt was a link, and lands on the account page, not the login.
    assert_eq!(location(&headers), "/account?linked=github");
    let state = fx.store.load().expect("load");
    assert_eq!(state.external_identities.len(), 1);
    assert_eq!(
        state.external_identities[0].address.as_str(),
        "bob@example.test"
    );
    assert_eq!(state.external_identities[0].subject, SUBJECT.to_string());

    // Listed for bob, absent for alice; unlink removes it.
    let listed = call(&fx.surface, "session.identities", json!({ "token": token })).await;
    assert_eq!(listed["result"]["identities"][0]["provider"], "github");
    let alice_token = provider_session(&fx, "alice@example.test", ALICE_SUBJECT).await;
    let hers = call(
        &fx.surface,
        "session.identities",
        json!({ "token": alice_token }),
    )
    .await;
    assert_eq!(hers["result"]["identities"], json!([]));

    // alice cannot take the identity over: it is bob's.
    let begun = call(
        &fx.surface,
        "session.linkIdentity",
        json!({ "token": alice_token, "provider": "github" }),
    )
    .await;
    let href = begun["result"]["href"].as_str().expect("href").to_owned();
    let (_, headers, _) = request(&fx.app, &href, None).await;
    let binding = binding_of(&headers).expect("binding");
    let state = query_value(&location(&headers), "state").expect("state");
    let uri = format!("/api/auth/oauth/github/callback?code=c&state={state}");
    let (status, headers, _) = request(
        &fx.app,
        &uri,
        Some(&format!("ayane_oauth_binding={binding}")),
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    // MUT:one-identity-one-account — refused, and the link stays bob's.
    assert_eq!(location(&headers), "/account?oauth_error=already_linked");
    let state = fx.store.load().expect("load");
    assert_eq!(state.external_identities.len(), 1);
    assert_eq!(
        state.external_identities[0].address.as_str(),
        "bob@example.test"
    );

    let removed = call(
        &fx.surface,
        "session.unlinkIdentity",
        json!({ "token": token, "provider": "github" }),
    )
    .await;
    assert_eq!(removed["result"]["removed"], true);
    assert!(fx
        .store
        .load()
        .expect("load")
        .external_identities
        .is_empty());
    // Now alice may link it.
    let begun = call(
        &fx.surface,
        "session.linkIdentity",
        json!({ "token": alice_token, "provider": "github" }),
    )
    .await;
    let href = begun["result"]["href"].as_str().expect("href").to_owned();
    let (_, headers, _) = request(&fx.app, &href, None).await;
    let binding = binding_of(&headers).expect("binding");
    let state = query_value(&location(&headers), "state").expect("state");
    let uri = format!("/api/auth/oauth/github/callback?code=c&state={state}");
    let (status, headers, _) = request(
        &fx.app,
        &uri,
        Some(&format!("ayane_oauth_binding={binding}")),
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(location(&headers), "/account?linked=github");
    let links = IdentityLinks::new(fx.store.clone());
    assert_eq!(
        links
            .find_user(&ExternalIdentity::opaque("github", SUBJECT.to_string()))
            .await
            .expect("lookup")
            .expect("linked")
            .identity,
        ExternalIdentity::opaque("github", SUBJECT.to_string())
    );
}

#[tokio::test]
async fn linking_requires_a_session_and_offered_providers() {
    let fx = fixture("gates");
    let anonymous = call(
        &fx.surface,
        "session.linkIdentity",
        json!({ "provider": "github" }),
    )
    .await;
    assert_eq!(
        anonymous["error"]["message"],
        "Session.Required: login first"
    );
    let listed = call(&fx.surface, "session.identities", json!({})).await;
    assert_eq!(listed["error"]["message"], "Session.Required: login first");
    let token = provider_session(&fx, "bob@example.test", BOB_SUBJECT).await;
    // Only the configured providers can start; the rest never reach a ticket.
    let unknown = call(
        &fx.surface,
        "session.linkIdentity",
        json!({ "token": token, "provider": "google" }),
    )
    .await;
    assert_eq!(
        unknown["error"]["message"],
        "Session.OAuthProviderUnknown: provider google is not offered here"
    );
    let unknown = call(
        &fx.surface,
        "session.oauthBegin",
        json!({ "provider": "gitlab" }),
    )
    .await;
    assert!(unknown["error"]["message"]
        .as_str()
        .unwrap_or("")
        .starts_with("Session.OAuthProviderUnknown:"));
    // A never-issued handoff mints nothing.
    let bogus = call(
        &fx.surface,
        "session.claimHandoff",
        json!({ "code": "made-up" }),
    )
    .await;
    assert!(bogus["error"]["message"]
        .as_str()
        .unwrap_or("")
        .starts_with("Session.HandoffInvalid:"));
}

#[tokio::test]
async fn a_provider_outage_is_a_closed_reason() {
    let fx = fixture("outage");
    // A subject the provider never yields for a real account still maps
    // onto the protocol: here the scripted provider simply works, so the
    // failure is upstream of it — an unknown state.
    let (_, authorize, binding) = start(&fx, json!({ "provider": "github" })).await;
    let state = query_value(&authorize, "state").expect("state");
    // Replays with a state that was never issued → closed reason, no prose.
    let uri = "/api/auth/oauth/github/callback?code=code-1&state=never-issued";
    let (status, headers, _) = request(
        &fx.app,
        uri,
        Some(&format!("ayane_oauth_binding={binding}")),
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(location(&headers), "/login?oauth_error=state");
    assert!(fx.http.calls.lock().expect("calls").is_empty());
    // The real state still works afterwards (the binding matches).
    let uri = format!("/api/auth/oauth/github/callback?code=code-1&state={state}");
    let (status, headers, _) = request(
        &fx.app,
        &uri,
        Some(&format!("ayane_oauth_binding={binding}")),
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(location(&headers), "/login?oauth_error=unlinked");
    // A provider-side denial is a closed reason too.
    let (_, authorize, binding) = start(&fx, json!({ "provider": "github" })).await;
    let state = query_value(&authorize, "state").expect("state");
    let uri = format!("/api/auth/oauth/github/callback?error=access_denied&error_description=user+denied+token+xyz&state={state}");
    let (status, headers, _) = request(
        &fx.app,
        &uri,
        Some(&format!("ayane_oauth_binding={binding}")),
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(location(&headers), "/login?oauth_error=denied");
    // …and the provider's prose is never echoed into the Location.
    assert!(!location(&headers).contains("token+xyz"));
}

#[tokio::test]
async fn link_errors_go_back_to_the_account_page() {
    let fx = fixture("link-errors");
    // A link attempt whose account vanished between begin and callback.
    let token = provider_session(&fx, "bob@example.test", BOB_SUBJECT).await;
    let begun = call(
        &fx.surface,
        "session.linkIdentity",
        json!({ "token": token, "provider": "github" }),
    )
    .await;
    let href = begun["result"]["href"].as_str().expect("href").to_owned();
    let (_, headers, _) = request(&fx.app, &href, None).await;
    let binding = binding_of(&headers).expect("binding");
    let state = query_value(&location(&headers), "state").expect("state");
    let mut stored = fx.store.load().expect("load");
    stored
        .desired
        .accounts
        .retain(|account| account.address.as_str() != "bob@example.test");
    fx.store.save(&stored).expect("save");
    let uri = format!("/api/auth/oauth/github/callback?code=c&state={state}");
    let (status, headers, _) = request(
        &fx.app,
        &uri,
        Some(&format!("ayane_oauth_binding={binding}")),
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(location(&headers), "/account?oauth_error=link_failed");
    // Nothing was written for the vanished account.
    assert!(fx
        .store
        .load()
        .expect("load")
        .external_identities
        .is_empty());
}

// ── the mailbox password as the account's second factor ─────────────────

#[tokio::test]
async fn a_locked_provider_session_administers_nothing_until_the_mailbox_password_is_proven() {
    let fx = fixture("locked-admin");
    // alice administers the service and links GitHub.
    let links = IdentityLinks::new(fx.store.clone());
    let alice = fx.store.load().expect("load").desired.accounts[0].id;
    links
        .link(
            &ExternalIdentity::opaque("github", SUBJECT.to_string()),
            alice,
        )
        .await
        .expect("pre-link");
    let landed = round_trip(&fx, json!({ "provider": "github" }), "code=code-1").await;
    let code = landed
        .strip_prefix("/login?handoff=")
        .unwrap_or_else(|| panic!("{landed}"))
        .to_owned();
    let claim = call(&fx.surface, "session.claimHandoff", json!({ "code": code })).await;
    let token = claim["result"]["token"].as_str().expect("token").to_owned();
    assert_eq!(claim["result"]["address"], "alice@example.test");
    assert_eq!(claim["result"]["needs_mailbox_password"], true);

    // MUT:locked-no-admin — the provider proved who the visitor is, and
    // that is the first factor only. While the mailbox password is owed,
    // every privileged surface refuses with the mail methods' own words —
    // a read, and three writes — though the account is an administrator.
    let locked = "Session.MailboxLocked: the mailbox is locked: enter the mailbox password";
    let probes: [(&str, Value); 4] = [
        ("admin.state.get", json!({})),
        (
            "admin.policy.put",
            json!({ "allowlist": [], "denylist": ["spam@example.org"] }),
        ),
        (
            "admin.accounts.setRole",
            json!({ "address": "bob@example.test", "role": "admin" }),
        ),
        ("admin.mcp.put", json!({ "tools": ["state.get"] })),
    ];
    for (method, params) in &probes {
        let mut params = params.clone();
        params["token"] = json!(token);
        let reply = call(&fx.surface, method, params).await;
        assert_eq!(reply["error"]["message"], locked, "{method}");
        assert!(reply.get("result").is_none(), "{method}: {reply}");
    }
    // Nothing was written behind the refusals.
    let stored = fx.store.load().expect("load");
    assert!(!stored
        .desired
        .accounts
        .iter()
        .any(|account| account.address.as_str() == "bob@example.test" && account.admin));
    assert!(stored.desired.policy.denylist.is_empty());
    assert!(stored.desired.mcp.tools.is_empty());
    // The flag the SPA gates on reports the authority held, not the grant.
    let who = call(&fx.surface, "session.whoami", json!({ "token": token })).await;
    assert_eq!(who["result"]["admin"], false);
    assert_eq!(who["result"]["needs_mailbox_password"], true);

    // MUT:rest-token-only — the REST management face is gated on the
    // configured admin token alone (its middleware never consults the
    // session store): a session token opens nothing there, locked or not.
    for (header, value) in [
        ("x-admin-token", token.clone()),
        ("authorization", format!("Bearer {token}")),
    ] {
        let status = rest_status(&fx.app, header, value).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{header}");
    }

    // The second factor: the mailbox password, proven once.
    let unlocked = call(
        &fx.surface,
        "session.unlockMailbox",
        json!({ "token": token, "password": PASSWORD }),
    )
    .await;
    assert_eq!(unlocked["result"]["ok"], true);
    for (method, params) in &probes {
        let mut params = params.clone();
        params["token"] = json!(token);
        let reply = call(&fx.surface, method, params).await;
        assert!(reply.get("error").is_none(), "{method}: {reply}");
    }
    let stored = fx.store.load().expect("load");
    assert_eq!(stored.desired.accounts.len(), 2);
    assert!(stored
        .desired
        .accounts
        .iter()
        .any(|account| account.address.as_str() == "bob@example.test" && account.admin));
    assert_eq!(stored.desired.policy.denylist.len(), 1);
    assert_eq!(stored.desired.mcp.tools, ["state.get"]);
    let who = call(&fx.surface, "session.whoami", json!({ "token": token })).await;
    assert_eq!(who["result"]["admin"], true);
    assert_eq!(who["result"]["needs_mailbox_password"], false);
    // Unlocked or not, the REST face still takes the admin token only.
    let status = rest_status(&fx.app, "x-admin-token", token).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let status = rest_status(&fx.app, "x-admin-token", ADMIN.to_owned()).await;
    assert_eq!(status, StatusCode::OK);
}

// ── the second factor is the session's own ──────────────────────────────

/// The account id of `address` in the fixture's store.
fn account_id(fx: &Fixture, address: &str) -> uuid::Uuid {
    fx.store
        .load()
        .expect("load")
        .desired
        .accounts
        .iter()
        .find(|account| account.address.as_str() == address)
        .expect("account")
        .id
}

/// Whether `address` is an administrator in the store, set and saved.
fn set_admin(fx: &Fixture, address: &str, admin: bool) {
    let mut stored = fx.store.load().expect("load");
    let account = stored
        .desired
        .accounts
        .iter_mut()
        .find(|account| account.address.as_str() == address)
        .expect("account");
    // The ROLE carries the grant (the bool is its mirror); flipping the
    // mirror alone would not lift anyone.
    account.role = if admin {
        ayane_proto::AccountRole::Admin
    } else {
        ayane_proto::AccountRole::User
    };
    account.admin = admin;
    fx.store.save(&stored).expect("save");
}

/// The provider's redirect back for a link attempt started by
/// `session.linkIdentity`: the `Location` the browser lands on.
async fn link_round_trip(fx: &Fixture, href: &str) -> String {
    let (authorize, binding) = navigate(fx, href).await;
    callback(fx, &authorize, "code=code-1", Some(&binding)).await
}

#[tokio::test]
async fn the_mailbox_password_is_proven_for_the_sessions_own_address() {
    const BOB_PASSWORD: &str = "bob-keeps-a-password-of-his-own";
    let fx = fixture("own-address");
    // Bob's password is his own: the two mailboxes share no secret.
    let mut stored = fx.store.load().expect("load");
    stored.password_hashes.insert(
        "bob@example.test".to_owned(),
        password::hash_password(BOB_PASSWORD).expect("hash"),
    );
    fx.store.save(&stored).expect("save");
    let alice = locked_provider_session(&fx, "alice@example.test", SUBJECT).await;
    let bob = locked_provider_session(&fx, "bob@example.test", 678).await;
    let refused = "Session.InvalidCredentials: mailbox password is wrong";

    // MUT:unlock-own-address — the password is verified against the hash
    // of the SESSION's own mailbox and of no other. Bob's CORRECT password
    // — naming his address or not — opens nothing on alice's session, and
    // alice's opens nothing on bob's; each answers exactly what a wrong
    // password answers, with no hint that another address was involved.
    for params in [
        json!({ "token": alice, "password": BOB_PASSWORD }),
        json!({ "token": alice, "password": BOB_PASSWORD, "address": "bob@example.test" }),
        json!({ "token": bob, "password": PASSWORD }),
        json!({ "token": bob, "password": PASSWORD, "address": "alice@example.test" }),
        json!({ "token": alice, "password": "nope" }),
    ] {
        let reply = call(&fx.surface, "session.unlockMailbox", params.clone()).await;
        assert_eq!(reply["error"]["message"], refused, "{params}");
        assert!(reply.get("result").is_none(), "{params}: {reply}");
    }
    // Both sessions are exactly as locked as before, and still their own.
    for (token, address) in [(&alice, "alice@example.test"), (&bob, "bob@example.test")] {
        let who = call(&fx.surface, "session.whoami", json!({ "token": token })).await;
        assert_eq!(who["result"]["address"], address);
        assert_eq!(who["result"]["needs_mailbox_password"], true, "{address}");
    }
    let mail = call(&fx.surface, "mail.list", json!({ "token": alice })).await;
    assert!(mail["error"]["message"]
        .as_str()
        .unwrap_or("")
        .starts_with("Session.MailboxLocked:"));

    // The dispatcher reads the two fields by name and in the same order
    // as before: a missing password is malformed before any session is
    // consulted, and a password alone has no session to prove anything of.
    let reply = call(
        &fx.surface,
        "session.unlockMailbox",
        json!({ "token": alice }),
    )
    .await;
    assert_eq!(
        reply["error"]["message"],
        "Session.MalformedParams: password is required"
    );
    let reply = call(
        &fx.surface,
        "session.unlockMailbox",
        json!({ "password": "x" }),
    )
    .await;
    assert_eq!(reply["error"]["message"], "Session.Required: login first");

    // Each mailbox's own password opens its own session, and only it.
    for (token, address, own) in [
        (&alice, "alice@example.test", PASSWORD),
        (&bob, "bob@example.test", BOB_PASSWORD),
    ] {
        let unlocked = call(
            &fx.surface,
            "session.unlockMailbox",
            json!({ "token": token, "password": own }),
        )
        .await;
        assert_eq!(unlocked["result"]["ok"], true, "{address}: {unlocked}");
        assert_eq!(unlocked["result"]["address"], address);
        let who = call(&fx.surface, "session.whoami", json!({ "token": token })).await;
        assert_eq!(who["result"]["needs_mailbox_password"], false, "{address}");
    }
}

#[tokio::test]
async fn every_session_reply_reports_the_authority_the_session_holds() {
    let fx = fixture("authority-held");
    // alice administers the service and links GitHub.
    let links = IdentityLinks::new(fx.store.clone());
    links
        .link(
            &ExternalIdentity::opaque("github", SUBJECT.to_string()),
            account_id(&fx, "alice@example.test"),
        )
        .await
        .expect("pre-link");
    let landed = round_trip(&fx, json!({ "provider": "github" }), "code=code-1").await;
    let code = landed
        .strip_prefix("/login?handoff=")
        .unwrap_or_else(|| panic!("{landed}"))
        .to_owned();
    // The callback recorded alice as an administrator. Her grant is then
    // withdrawn while the handoff waits: every reply from here on must
    // read the authority LIVE.
    set_admin(&fx, "alice@example.test", false);
    let claim = call(&fx.surface, "session.claimHandoff", json!({ "code": code })).await;
    let token = claim["result"]["token"].as_str().expect("token").to_owned();
    // MUT:whoami-authority-held — `admin` is the authority the session
    // HOLDS, as `sessions.is_admin` reads it: none while the mailbox
    // password is owed, and afterwards the live account table's answer —
    // never the flag as it stood when the session was minted. The same
    // in `claimHandoff`, `whoami` and the reply of the unlock itself.
    assert_eq!(claim["result"]["admin"], false, "{claim}");
    assert_eq!(claim["result"]["needs_mailbox_password"], true);
    let who = call(&fx.surface, "session.whoami", json!({ "token": token })).await;
    assert_eq!(who["result"]["admin"], false);

    let unlocked = call(
        &fx.surface,
        "session.unlockMailbox",
        json!({ "token": token, "password": PASSWORD }),
    )
    .await;
    assert_eq!(unlocked["result"]["ok"], true, "{unlocked}");
    // The record minted with the session says administrator; the unlock
    // bought none of it back.
    assert_eq!(unlocked["result"]["admin"], false, "{unlocked}");
    let who = call(&fx.surface, "session.whoami", json!({ "token": token })).await;
    assert_eq!(who["result"]["admin"], false);
    assert_eq!(who["result"]["needs_mailbox_password"], false);

    // Granted again, the next reply already carries it.
    set_admin(&fx, "alice@example.test", true);
    let who = call(&fx.surface, "session.whoami", json!({ "token": token })).await;
    assert_eq!(who["result"]["admin"], true);
}

#[tokio::test]
async fn oauth_begin_ignores_an_address_in_the_params() {
    let fx = fixture("begin-address");
    // alice is linked; bob is signed in with his password, so a token of
    // his lies around too.
    let links = IdentityLinks::new(fx.store.clone());
    links
        .link(
            &ExternalIdentity::opaque("github", SUBJECT.to_string()),
            account_id(&fx, "alice@example.test"),
        )
        .await
        .expect("pre-link");
    let token = provider_session(&fx, "bob@example.test", BOB_SUBJECT).await;
    let only_alices = |fx: &Fixture| {
        let links = fx.store.load().expect("load").external_identities;
        assert_eq!(links.len(), 1, "{links:?}");
        assert_eq!(links[0].address.as_str(), "alice@example.test");
        assert_eq!(links[0].subject, SUBJECT.to_string());
    };

    // MUT:oauth-begin-no-address-channel — an `address` in the params
    // names no mailbox: the ticket is a sign-in's, whatever else rides
    // along. Completed, it signs the identity's LINKED mailbox in (alice)
    // — it never links the identity to the address it was handed (bob) —
    // and stores nothing.
    for params in [
        json!({ "provider": "github", "address": "bob@example.test" }),
        json!({ "provider": "github", "address": "bob@example.test", "token": token }),
    ] {
        let landed = round_trip(&fx, params.clone(), "code=code-1").await;
        assert!(landed.starts_with("/login?handoff="), "{params}: {landed}");
        let code = landed.split("handoff=").nth(1).expect("handoff").to_owned();
        let claim = call(&fx.surface, "session.claimHandoff", json!({ "code": code })).await;
        assert_eq!(
            claim["result"]["address"], "alice@example.test",
            "{params}: {claim}"
        );
        assert_eq!(claim["result"]["needs_mailbox_password"], true);
        only_alices(&fx);
    }

    // Nobody linked (another subject at the provider): the same params
    // are still a sign-in — refused as unlinked, never turned into a link
    // for the address they name.
    fx.http.subject.store(999, Ordering::SeqCst);
    let landed = round_trip(
        &fx,
        json!({ "provider": "github", "address": "bob@example.test", "token": token }),
        "code=code-1",
    )
    .await;
    assert_eq!(landed, "/login?oauth_error=unlinked");
    only_alices(&fx);
    // …and the address is not required either: the method's own params.
    let begun = call(
        &fx.surface,
        "session.oauthBegin",
        json!({ "provider": "github", "returnTo": "/inbox" }),
    )
    .await;
    assert!(begun["result"]["href"]
        .as_str()
        .unwrap_or("")
        .starts_with("/api/auth/oauth/github?ticket="));
    let begun = call(&fx.surface, "session.oauthBegin", json!({})).await;
    assert_eq!(
        begun["error"]["message"],
        "Session.MalformedParams: provider is required"
    );
}

#[tokio::test]
async fn a_locked_provider_session_cannot_change_its_linked_sign_ins() {
    let fx = fixture("locked-links");
    // alice signed in through GitHub: the one link is what let her in,
    // and her session owes the mailbox password.
    let token = locked_provider_session(&fx, "alice@example.test", SUBJECT).await;
    let locked = "Session.MailboxLocked: the mailbox is locked: enter the mailbox password";

    // MUT:locked-no-link-changes — the mailbox password is the account's
    // second factor for changing its ways in, exactly as for admin: while
    // it is owed, neither linking nor unlinking runs.
    for method in ["session.linkIdentity", "session.unlinkIdentity"] {
        let reply = call(
            &fx.surface,
            method,
            json!({ "token": token, "provider": "github" }),
        )
        .await;
        assert_eq!(reply["error"]["message"], locked, "{method}");
        assert!(reply.get("result").is_none(), "{method}: {reply}");
    }
    // Nothing moved: the link is alice's still.
    let links = fx.store.load().expect("load").external_identities;
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].address.as_str(), "alice@example.test");
    // Listing is a read; the locked mailbox can still see what is linked.
    let listed = call(&fx.surface, "session.identities", json!({ "token": token })).await;
    assert_eq!(listed["result"]["identities"][0]["provider"], "github");

    // The second factor: the mailbox password, proven once.
    let unlocked = call(
        &fx.surface,
        "session.unlockMailbox",
        json!({ "token": token, "password": PASSWORD }),
    )
    .await;
    assert_eq!(unlocked["result"]["ok"], true, "{unlocked}");
    // Unlinked…
    let removed = call(
        &fx.surface,
        "session.unlinkIdentity",
        json!({ "token": token, "provider": "github" }),
    )
    .await;
    assert_eq!(removed["result"]["removed"], true, "{removed}");
    assert!(fx
        .store
        .load()
        .expect("load")
        .external_identities
        .is_empty());
    // …and linked again, the whole way to the provider and back.
    let begun = call(
        &fx.surface,
        "session.linkIdentity",
        json!({ "token": token, "provider": "github" }),
    )
    .await;
    let href = begun["result"]["href"]
        .as_str()
        .unwrap_or_else(|| panic!("{begun}"))
        .to_owned();
    let landed = link_round_trip(&fx, &href).await;
    assert_eq!(landed, "/account?linked=github");
    let links = fx.store.load().expect("load").external_identities;
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].address.as_str(), "alice@example.test");
}

// ── slice writes under the store's lock ──────────────────────────────────

/// A store that lands a prepared link in the real store at the moment of
/// the next write it is asked for — an unlocked `save` or a locked
/// `update`. For a handler that `load`ed earlier, an unlocked `save` thus
/// overwrites a link that committed in between (the lost update); a
/// locked `update` finds it already there and keeps it.
struct Interleaving {
    inner: Arc<RedbStateStore>,
    /// Links to commit just before the next write.
    incoming: Mutex<Vec<ExternalLink>>,
}

impl Interleaving {
    fn land(&self) {
        let incoming = std::mem::take(&mut *self.incoming.lock().expect("incoming"));
        if incoming.is_empty() {
            return;
        }
        self.inner
            .update(&mut |state| {
                state.external_identities.extend(incoming.iter().cloned());
                Ok(())
            })
            .expect("land the link");
    }
}

impl StateStore for Interleaving {
    fn load(&self) -> Result<StoredState, StoreError> {
        self.inner.load()
    }

    fn save(&self, state: &StoredState) -> Result<(), StoreError> {
        self.land();
        self.inner.save(state)
    }

    fn update(
        &self,
        edit: &mut dyn FnMut(&mut StoredState) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        self.land();
        self.inner.update(edit)
    }

    fn list_templates(&self, owner: &str) -> Result<Vec<Template>, StoreError> {
        self.inner.list_templates(owner)
    }

    fn save_template(&self, template: &Template) -> Result<(), StoreError> {
        self.inner.save_template(template)
    }

    fn delete_template(&self, owner: &str, id: &str) -> Result<(), StoreError> {
        self.inner.delete_template(owner, id)
    }

    fn shared_imap_password(&self, address: &str) -> Result<String, StoreError> {
        self.inner.shared_imap_password(address)
    }
}

#[tokio::test]
async fn admin_slice_writes_do_not_drop_a_link_committed_meanwhile() {
    // MUT:locked-admin-write — `admin.accounts.setRole`, `admin.policy.put`
    // and `admin.mcp.put` edit the snapshot through the store's locked
    // read-modify-write. Each one below runs while a link commits: the
    // handler's own change AND the link must both come out of it. An
    // unlocked `load` → edit → `save` writes back the snapshot from before
    // the link and the link is gone.
    let mut fx = fixture("lost-link");
    let interleave = Arc::new(Interleaving {
        inner: fx.store.clone(),
        incoming: Mutex::new(Vec::new()),
    });
    fx.surface = RpcSurface {
        app: AppState {
            store: interleave.clone(),
            ..fx.surface.app.clone()
        },
        sessions: fx.surface.sessions.clone(),
    };
    fx.app = ayane::api::full_router(fx.surface.clone());
    let token = provider_session(&fx, "alice@example.test", SUBJECT).await;

    let link = |n: usize| ExternalLink {
        provider: "github".to_owned(),
        issuer: None,
        subject: format!("sub-{n}"),
        address: ayane_proto::Address::parse("alice@example.test").expect("address"),
        // The row's timestamp, read from JSON: the field's type is the
        // store's own (the one kirino's contract carries), so this test
        // declares no dependency of its own and consults no clock.
        created_at: serde_json::from_value(json!("2026-11-01T00:00:00Z")).expect("timestamp"),
        last_login_at: None,
    };
    type Edit = (&'static str, Value, fn(&StoredState) -> bool);
    let edits: [Edit; 3] = [
        (
            "admin.accounts.setRole",
            json!({ "address": "bob@example.test", "role": "admin" }),
            |stored| {
                stored.desired.accounts.iter().any(|account| {
                    account.address.as_str() == "bob@example.test"
                        && account.role == ayane_proto::AccountRole::Admin
                })
            },
        ),
        (
            "admin.policy.put",
            json!({ "allowlist": [], "denylist": ["spam@example.org"] }),
            |stored| !stored.desired.policy.denylist.is_empty(),
        ),
        (
            "admin.mcp.put",
            json!({ "tools": ["state.get"] }),
            |stored| stored.desired.mcp.tools == ["state.get"],
        ),
    ];
    for (index, (method, mut params, took)) in edits.into_iter().enumerate() {
        interleave
            .incoming
            .lock()
            .expect("incoming")
            .push(link(index));
        params["token"] = json!(token);
        let reply = call(&fx.surface, method, params).await;
        assert_eq!(reply["result"]["saved"], true, "{method}: {reply}");
        let stored = fx.store.load().expect("load");
        assert!(took(&stored), "{method}: its own change must persist");
        assert!(
            stored.external_identities.iter().any(|row| {
                row.subject == format!("sub-{index}")
                    && row.address.as_str() == "alice@example.test"
            }),
            "{method} dropped the link committed meanwhile: {:?}",
            stored.external_identities
        );
    }
    // All three links and all three edits, together, in one snapshot.
    let stored = fx.store.load().expect("load");
    assert_eq!(stored.external_identities.len(), 3);
    // The refusals keep the lock discipline too: a rule that fails writes
    // nothing — here the link committed meanwhile survives a refused edit.
    interleave.incoming.lock().expect("incoming").push(link(9));
    let refused = call(
        &fx.surface,
        "admin.accounts.setRole",
        json!({ "token": token, "address": "nobody@example.test", "role": "admin" }),
    )
    .await;
    assert_eq!(
        refused["error"]["message"],
        "Admin.MalformedState: no such account"
    );
    let stored = fx.store.load().expect("load");
    assert_eq!(stored.external_identities.len(), 4);
    assert!(!stored
        .desired
        .accounts
        .iter()
        .any(|account| account.address.as_str() == "nobody@example.test"));
}

// ── the sign-in log ──────────────────────────────────────────────────────

/// Every `tracing` event emitted on this thread while a [`Log`] is
/// installed, as its `name=value` pairs (the level as `level=…`, the
/// message as `message=…`).
///
/// comment-gate-ok: test harness, not the code under test.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<Vec<String>>>>);

// Where the current thread's events go: `Some` for as long as a capture
// is installed on it, `None` otherwise.
thread_local! {
    static CAPTURE: std::cell::RefCell<Option<Log>> =
        const { std::cell::RefCell::new(None) };
}

/// The binary's one subscriber: every event goes to the current thread's
/// capture, if it has one. A GLOBAL default is what makes the capture
/// reliable, for a reason that is a fact about `tracing`, not about ayane.
/// comment-gate-ok: test harness — `tracing` caches a callsite's interest at its first hit, and a thread with no subscriber answers `never`, which would silence that callsite on a capturing thread forever after, whichever test ran first.
/// With a subscriber everywhere the interest is weighed per event, and the
/// thread-local slot says where an event goes (nowhere, outside a
/// capture), so parallel tests are untouched.
struct LogLayer;

impl LogLayer {
    /// One record into the current thread's capture, if it has one: the
    /// leading pairs (the level, and for a span its name), then whatever
    /// fields `record` writes.
    fn push(&self, lead: Vec<String>, record: impl FnOnce(&mut dyn tracing::field::Visit)) {
        CAPTURE.with(|slot| {
            if let Some(log) = slot.borrow().as_ref() {
                let mut pairs = lead;
                record(&mut Pairs(&mut pairs));
                log.0.lock().expect("log").push(pairs);
            }
        });
    }
}

impl<S> tracing_subscriber::Layer<S> for LogLayer
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    // comment-gate-ok: test harness — what the capture records is a fact about the harness, not about ayane.
    /// A span's fields at creation and at a later `record` go into the same
    /// buffer as the events (`span=<name>`, `on=new` / `on=record`), so the
    /// no-secrets pin reads a span field the way it reads an event field.
    fn on_new_span(
        &self,
        attrs: &tracing::span::Attributes<'_>,
        _id: &tracing::span::Id,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        self.push(
            vec![
                format!("level={}", attrs.metadata().level()),
                format!("span={}", attrs.metadata().name()),
                "on=new".to_owned(),
            ],
            |visitor| attrs.record(visitor),
        );
    }

    fn on_record(
        &self,
        id: &tracing::span::Id,
        values: &tracing::span::Record<'_>,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let Some(span) = ctx.span(id) else {
            return;
        };
        self.push(
            vec![
                format!("level={}", span.metadata().level()),
                format!("span={}", span.name()),
                "on=record".to_owned(),
            ],
            |visitor| values.record(visitor),
        );
    }

    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        self.push(
            vec![format!("level={}", event.metadata().level())],
            |visitor| event.record(visitor),
        );
    }
}

/// The process-wide subscriber, installed exactly once. Every fixture
/// calls it before any sign-in event can be emitted (see [`LogLayer`]).
fn subscriber_once() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        tracing::subscriber::set_global_default(tracing_subscriber::registry().with(LogLayer))
            .expect("the subscriber is installed once");
    });
}

/// Ends the capture of the thread it was made on.
struct CaptureGuard;

impl Drop for CaptureGuard {
    fn drop(&mut self) {
        CAPTURE.with(|slot| *slot.borrow_mut() = None);
    }
}

/// `tracing::field::Visit` writing `name=value`, strings as they are.
struct Pairs<'a>(&'a mut Vec<String>);

impl tracing::field::Visit for Pairs<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.push(format!("{}={value:?}", field.name()));
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.0.push(format!("{}={value}", field.name()));
    }
}

impl Log {
    /// Capturing this thread's events for as long as the guard lives.
    fn install() -> (Self, CaptureGuard) {
        subscriber_once();
        let log = Self::default();
        CAPTURE.with(|slot| *slot.borrow_mut() = Some(log.clone()));
        (log, CaptureGuard)
    }

    /// Forget everything captured so far.
    fn clear(&self) {
        self.0.lock().expect("log").clear();
    }

    /// How many events are captured so far — the `since` of a later
    /// [`Log::events_since`], so a case reads its own events without
    /// forgetting the ones before it.
    fn mark(&self) -> usize {
        self.0.lock().expect("log").len()
    }

    /// The events carrying `message`, each as its pairs.
    fn events(&self, message: &str) -> Vec<Vec<String>> {
        self.events_since(0, message)
    }

    /// The events carrying `message` among the first `since` … on.
    fn events_since(&self, since: usize, message: &str) -> Vec<Vec<String>> {
        self.0
            .lock()
            .expect("log")
            .iter()
            .skip(since)
            .filter(|pairs| {
                pairs
                    .iter()
                    .any(|pair| pair == &format!("message={message}"))
            })
            .cloned()
            .collect()
    }

    /// Every event, one line each.
    fn lines(&self) -> Vec<String> {
        self.0
            .lock()
            .expect("log")
            .iter()
            .map(|pairs| pairs.join(" "))
            .collect()
    }
}

/// One event's shape: its pairs sorted, without the elapsed time (a
/// duration is not comparable) — so a field set is asserted as a whole.
fn shape(pairs: &[String]) -> String {
    let mut kept: Vec<String> = pairs
        .iter()
        .filter(|pair| !pair.starts_with("elapsed_ms="))
        .cloned()
        .collect();
    kept.sort();
    kept.join(" | ")
}

/// The shapes of every event carrying `message`, sorted — comparable to a
/// list of expected shapes.
fn shapes(log: &Log, message: &str) -> Vec<String> {
    shapes_since(log, 0, message)
}

/// [`shapes`] over the events captured after `mark`.
fn shapes_since(log: &Log, mark: usize, message: &str) -> Vec<String> {
    let mut found: Vec<String> = log
        .events_since(mark, message)
        .iter()
        .map(|pairs| shape(pairs))
        .collect();
    found.sort();
    found
}

fn level_shape(message: &str, level: &str, pairs: &[&str]) -> String {
    let mut all: Vec<String> = pairs.iter().map(|pair| (*pair).to_owned()).collect();
    all.push(format!("level={level}"));
    all.push(format!("message={message}"));
    all.sort();
    all.join(" | ")
}

#[test]
fn the_capture_sees_span_fields_as_surely_as_event_fields() {
    // MUT:secret-in-span-field — the positive control for the no-secrets
    // pins: a span created, and later recorded, inside the capture lands
    // both records in the buffer the events go to, so a secret the code
    // under test routes into a span field is read the way one in an event
    // is.
    let (log, _guard) = Log::install();
    let span = tracing::info_span!(
        "control span",
        token = ACCESS_TOKEN,
        code = tracing::field::Empty
    );
    span.record("code", "authz-CODE-7q3X");
    let all = log.lines().join("\n");
    for pair in [
        "span=control span",
        "on=new",
        "token=at-scripted",
        "on=record",
        "code=authz-CODE-7q3X",
    ] {
        assert!(
            all.contains(pair),
            "{pair} missing from the capture:\n{all}"
        );
    }
}

#[tokio::test]
async fn the_sign_in_log_names_every_point_and_never_a_secret() {
    let fx = fixture("log-clean");
    let (log, _guard) = Log::install();
    // comment-gate-ok: fixture setup — which path the round trip takes,
    // not a claim about the code under test.
    // alice is linked, so the round trip runs every point to its end.
    IdentityLinks::new(fx.store.clone())
        .link(
            &ExternalIdentity::opaque("github", SUBJECT.to_string()),
            account_id(&fx, "alice@example.test"),
        )
        .await
        .expect("pre-link");
    let (href, authorize, binding) = start(
        &fx,
        json!({ "provider": "github", "returnTo": "/inbox?box=Sent" }),
    )
    .await;
    let state = query_value(&authorize, "state").expect("state");
    let ticket = href.split("ticket=").nth(1).expect("ticket").to_owned();
    let code = "authz-CODE-7q3X";
    let landed = callback(&fx, &authorize, &format!("code={code}"), Some(&binding)).await;
    let handoff = landed
        .strip_prefix("/login?handoff=")
        .unwrap_or_else(|| panic!("{landed}"))
        .to_owned();

    // MUT:log-points — one event per point and no second line for any of
    // them; each names the provider and its outcome.
    let lines = log.lines();
    assert_eq!(lines.len(), 5, "{lines:#?}");
    assert_eq!(
        shapes(&log, "provider sign-in start"),
        [level_shape(
            "provider sign-in start",
            "INFO",
            &[
                "provider=github",
                "outcome=begun",
                "purpose=login",
                "return_to_present=true"
            ]
        )]
    );
    // MUT:leg-elapsed — the callback and both provider legs carry their
    // elapsed time; the legs are named by their provider.
    for message in [
        "provider sign-in callback",
        "provider token exchange",
        "provider userinfo fetch",
    ] {
        let events = log.events(message);
        assert_eq!(events.len(), 1, "{message}: {events:?}");
        assert!(
            events[0].iter().any(|pair| pair.starts_with("elapsed_ms=")),
            "{message} without its elapsed time: {events:?}"
        );
    }
    assert_eq!(
        shapes(&log, "provider sign-in callback"),
        [level_shape(
            "provider sign-in callback",
            "INFO",
            &["provider=github", "outcome=ok", "purpose=login"]
        )]
    );
    assert_eq!(
        shapes(&log, "provider token exchange"),
        [level_shape(
            "provider token exchange",
            "INFO",
            &["provider=github", "outcome=ok"]
        )]
    );
    assert_eq!(
        shapes(&log, "provider userinfo fetch"),
        [level_shape(
            "provider userinfo fetch",
            "INFO",
            &["provider=github", "outcome=ok"]
        )]
    );
    assert_eq!(
        shapes(&log, "provider sign-in identity"),
        [level_shape(
            "provider sign-in identity",
            "INFO",
            &["provider=github", "outcome=session_minted", "purpose=login"]
        )]
    );

    // MUT:no-secret-in-log — nothing the round trip carried rides a line:
    // not the authorization code, not the state, not the binding cookie,
    // not the ticket, not the handoff, not a token, not the userinfo, not
    // the return path, not the mailbox.
    let all = lines.join("\n");
    for secret in [
        code,
        state.as_str(),
        binding.as_str(),
        ticket.as_str(),
        handoff.as_str(),
        ACCESS_TOKEN,
        ID_TOKEN,
        EMAIL,
        "/inbox?box=Sent",
        "alice@example.test",
    ] {
        assert!(
            !all.contains(secret),
            "{secret:?} reached the sign-in log:\n{all}"
        );
    }
}

#[tokio::test]
async fn a_refused_callback_is_logged_by_its_outcome_at_warn() {
    // Two providers: the mismatch case finishes a GitHub attempt on
    // Google's callback route.
    let fx = fixture_with("log-refused", true);
    let (log, _guard) = Log::install();
    let code = "authz-CODE-7q3X";
    let mut secrets = vec![code.to_owned()];

    // MUT:binding-mismatch-logged — the callback without its browser's
    // cookie is refused as before, and the refusal is a warn event naming
    // the outcome.
    let mark = log.mark();
    let (_, authorize, _) = start(&fx, json!({ "provider": "github" })).await;
    secrets.push(query_value(&authorize, "state").expect("state"));
    let landed = callback(&fx, &authorize, &format!("code={code}"), None).await;
    assert_eq!(landed, "/login?oauth_error=binding");
    assert_eq!(
        shapes_since(&log, mark, "provider sign-in callback"),
        [level_shape(
            "provider sign-in callback",
            "WARN",
            &["provider=github", "outcome=binding_mismatch"]
        )]
    );

    // MUT:binding-mismatch-logged — a foreign cookie: the same refusal, the
    // same event.
    let mark = log.mark();
    let (_, authorize, _) = start(&fx, json!({ "provider": "github" })).await;
    secrets.push(query_value(&authorize, "state").expect("state"));
    let landed = callback(
        &fx,
        &authorize,
        &format!("code={code}"),
        Some("not-the-binding"),
    )
    .await;
    assert_eq!(landed, "/login?oauth_error=binding");
    assert_eq!(
        shapes_since(&log, mark, "provider sign-in callback"),
        [level_shape(
            "provider sign-in callback",
            "WARN",
            &["provider=github", "outcome=binding_mismatch"]
        )]
    );

    // MUT:callback-outcome — a state that was never issued is unknown_state.
    let mark = log.mark();
    let (_, authorize, binding) = start(&fx, json!({ "provider": "github" })).await;
    secrets.push(query_value(&authorize, "state").expect("state"));
    secrets.push(binding.clone());
    let uri = format!("/api/auth/oauth/github/callback?code={code}&state=never-issued");
    let (_, headers, _) = request(
        &fx.app,
        &uri,
        Some(&format!("ayane_oauth_binding={binding}")),
    )
    .await;
    assert_eq!(location(&headers), "/login?oauth_error=state");
    assert_eq!(
        shapes_since(&log, mark, "provider sign-in callback"),
        [level_shape(
            "provider sign-in callback",
            "WARN",
            &["provider=github", "outcome=unknown_state"]
        )]
    );

    // MUT:callback-outcome — the provider answered with an error instead
    // of a code: the outcome is the refusal, the OAuth error code rides
    // along as a word, and the provider's description — prose — never does.
    let mark = log.mark();
    let (_, authorize, binding) = start(&fx, json!({ "provider": "github" })).await;
    secrets.push(query_value(&authorize, "state").expect("state"));
    secrets.push(binding.clone());
    let uri = format!(
        "/api/auth/oauth/github/callback?error=access_denied&error_description=user+denied+token+xyz&state={}",
        query_value(&authorize, "state").expect("state")
    );
    let (_, headers, _) = request(
        &fx.app,
        &uri,
        Some(&format!("ayane_oauth_binding={binding}")),
    )
    .await;
    assert_eq!(location(&headers), "/login?oauth_error=denied");
    assert_eq!(
        shapes_since(&log, mark, "provider sign-in callback"),
        [level_shape(
            "provider sign-in callback",
            "WARN",
            &[
                "provider=github",
                "outcome=provider_error",
                "oauth_error=access_denied"
            ]
        )]
    );

    // MUT:callback-outcome / MUT:provider-mismatch-outcome — a live attempt
    // of another provider, finished on this provider's route: the state was
    // known, so it is logged by the wire word (`mismatch_provider`), not as
    // an unknown state.
    let mark = log.mark();
    let (_, authorize, binding) = start(&fx, json!({ "provider": "github" })).await;
    secrets.push(query_value(&authorize, "state").expect("state"));
    secrets.push(binding.clone());
    let uri = format!(
        "/api/auth/oauth/google/callback?code={code}&state={}",
        query_value(&authorize, "state").expect("state")
    );
    let (_, headers, _) = request(
        &fx.app,
        &uri,
        Some(&format!("ayane_oauth_binding={binding}")),
    )
    .await;
    assert_eq!(location(&headers), "/login?oauth_error=mismatch_provider");
    assert_eq!(
        shapes_since(&log, mark, "provider sign-in callback"),
        [level_shape(
            "provider sign-in callback",
            "WARN",
            &["provider=google", "outcome=mismatch_provider"]
        )]
    );

    // MUT:identity-outcome — an unlinked identity: the protocol leg is
    // fine (the callback is ok at info), the identity is refused at warn.
    let mark = log.mark();
    let landed = round_trip(
        &fx,
        json!({ "provider": "github" }),
        &format!("code={code}"),
    )
    .await;
    assert_eq!(landed, "/login?oauth_error=unlinked");
    assert_eq!(
        shapes_since(&log, mark, "provider sign-in callback"),
        [level_shape(
            "provider sign-in callback",
            "INFO",
            &["provider=github", "outcome=ok", "purpose=login"]
        )]
    );
    assert_eq!(
        shapes_since(&log, mark, "provider sign-in identity"),
        [level_shape(
            "provider sign-in identity",
            "WARN",
            &["provider=github", "outcome=unlinked", "purpose=login"]
        )]
    );
    // MUT:callback-outcome — no refused callback's code, state or binding
    // reached a line — every case is still captured, nothing was cleared —
    // and neither did the provider's prose.
    let all = log.lines().join("\n");
    secrets.extend(["never-issued", "token+xyz", "user denied"].map(str::to_owned));
    for secret in &secrets {
        assert!(
            !all.contains(secret.as_str()),
            "{secret:?} reached the sign-in log:\n{all}"
        );
    }
}

#[tokio::test]
async fn a_failing_provider_leg_is_logged_by_its_outcome_with_its_elapsed_time() {
    let fx = fixture("log-legs");
    let (log, _guard) = Log::install();

    // MUT:leg-outcome — the token endpoint answers 401: the leg says so by
    // its status (never by the body), the callback by the transport, and no
    // userinfo leg runs.
    let mark = log.mark();
    fx.http
        .fail("token", anyhow::Error::new(FetchFailure::Status(401)));
    let landed = round_trip(&fx, json!({ "provider": "github" }), "code=c1").await;
    assert_eq!(landed, "/login?oauth_error=unreachable");
    assert_eq!(
        fx.http.calls.lock().expect("calls").len(),
        1,
        "the token leg ran; the userinfo leg never did"
    );
    let token = log.events_since(mark, "provider token exchange");
    assert_eq!(token.len(), 1, "{token:?}");
    assert!(
        token[0].iter().any(|pair| pair.starts_with("elapsed_ms=")),
        "{token:?}"
    );
    assert_eq!(
        shapes_since(&log, mark, "provider token exchange"),
        [level_shape(
            "provider token exchange",
            "WARN",
            &["provider=github", "outcome=http_status_401", "kind=unknown"]
        )]
    );
    assert!(log.events_since(mark, "provider userinfo fetch").is_empty());
    // The CALLBACK event carries no `kind`: it has no error object, only
    // the closed problem enum (its `outcome` already IS the class). The
    // kind rides the LEG events, which is where a transport failure is
    // diagnosed.
    assert_eq!(
        shapes_since(&log, mark, "provider sign-in callback"),
        [level_shape(
            "provider sign-in callback",
            "WARN",
            &["provider=github", "outcome=transport_error"]
        )]
    );
    assert!(log
        .events_since(mark, "provider sign-in identity")
        .is_empty());

    // MUT:leg-outcome — the userinfo read times out: the token leg is
    // fine, the userinfo leg says timeout, the callback is still
    // unreachable.
    let mark = log.mark();
    fx.http
        .fail("userinfo", anyhow::Error::new(FetchFailure::Timeout));
    let landed = round_trip(&fx, json!({ "provider": "github" }), "code=c2").await;
    assert_eq!(landed, "/login?oauth_error=unreachable");
    assert_eq!(
        shapes_since(&log, mark, "provider token exchange"),
        [level_shape(
            "provider token exchange",
            "INFO",
            &["provider=github", "outcome=ok"]
        )]
    );
    assert_eq!(
        shapes_since(&log, mark, "provider userinfo fetch"),
        [level_shape(
            "provider userinfo fetch",
            "WARN",
            &["provider=github", "outcome=timeout", "kind=unknown"]
        )]
    );
    assert!(log.events_since(mark, "provider userinfo fetch")[0]
        .iter()
        .any(|pair| pair.starts_with("elapsed_ms=")));

    // MUT:leg-outcome — a 2xx whose body is not JSON is neither a status
    // problem nor a transport failure: unreadable_answer.
    let mark = log.mark();
    fx.http
        .fail("token", anyhow::Error::new(FetchFailure::Unreadable));
    let landed = round_trip(&fx, json!({ "provider": "github" }), "code=c3").await;
    assert_eq!(landed, "/login?oauth_error=unreachable");
    assert_eq!(
        shapes_since(&log, mark, "provider token exchange"),
        [level_shape(
            "provider token exchange",
            "WARN",
            &[
                "provider=github",
                "outcome=unreadable_answer",
                "kind=unknown"
            ]
        )]
    );

    // MUT:leg-outcome — a typed transport failure is transport_error.
    let mark = log.mark();
    fx.http
        .fail("token", anyhow::Error::new(FetchFailure::Transport));
    let landed = round_trip(&fx, json!({ "provider": "github" }), "code=c4").await;
    assert_eq!(landed, "/login?oauth_error=unreachable");
    assert_eq!(
        shapes_since(&log, mark, "provider token exchange"),
        [level_shape(
            "provider token exchange",
            "WARN",
            &["provider=github", "outcome=transport_error", "kind=unknown"]
        )]
    );

    // MUT:leg-outcome — a transport whose error is prose, with a code and
    // a token in it, is logged by the type alone: transport_error, and the
    // prose never reaches a line.
    let mark = log.mark();
    let prose = format!(
        "POST https://idp.example/token?code=authz-CODE-7q3X failed; bearer {ACCESS_TOKEN}"
    );
    fx.http.fail("token", anyhow::Error::msg(prose.clone()));
    let landed = round_trip(&fx, json!({ "provider": "github" }), "code=c5").await;
    assert_eq!(landed, "/login?oauth_error=unreachable");
    assert_eq!(
        shapes_since(&log, mark, "provider token exchange"),
        [level_shape(
            "provider token exchange",
            "WARN",
            &["provider=github", "outcome=transport_error", "kind=unknown"]
        )]
    );
    // MUT:secret-in-span-field — the no-secrets read covers every case
    // above (nothing was cleared), events and spans alike: none of the
    // prose, the code or the token reached a line.
    let all = log.lines().join("\n");
    for secret in ["authz-CODE-7q3X", ACCESS_TOKEN, ID_TOKEN, "idp.example"] {
        assert!(
            !all.contains(secret),
            "{secret:?} reached the sign-in log:\n{all}"
        );
    }
}

#[tokio::test]
async fn a_link_and_a_refused_start_are_logged_too() {
    let fx = fixture("log-link");
    let (log, _guard) = Log::install();
    // MUT:return-presence-only — bob links GitHub from the account page:
    // the start says link (no return path), the identity says linked.
    let token = provider_session(&fx, "bob@example.test", BOB_SUBJECT).await;
    // The sign-in above is a round trip of its own; measure after it.
    let mark = log.mark();
    let begun = call(
        &fx.surface,
        "session.linkIdentity",
        json!({ "token": token, "provider": "github" }),
    )
    .await;
    let href = begun["result"]["href"].as_str().expect("href").to_owned();
    let landed = link_round_trip(&fx, &href).await;
    assert_eq!(landed, "/account?linked=github");
    // MUT:return-presence-only — a link has no return path; a sign-in's is
    // present without being spelled out.
    assert_eq!(
        shapes_since(&log, mark, "provider sign-in start"),
        [level_shape(
            "provider sign-in start",
            "INFO",
            &[
                "provider=github",
                "outcome=begun",
                "purpose=link",
                "return_to_present=false"
            ]
        )]
    );
    assert_eq!(
        shapes_since(&log, mark, "provider sign-in callback"),
        [level_shape(
            "provider sign-in callback",
            "INFO",
            &["provider=github", "outcome=ok", "purpose=link"]
        )]
    );
    assert_eq!(
        shapes_since(&log, mark, "provider sign-in identity"),
        [level_shape(
            "provider sign-in identity",
            "INFO",
            &["provider=github", "outcome=linked", "purpose=link"]
        )]
    );
    let ticket = href.split("ticket=").nth(1).expect("ticket").to_owned();
    log.clear();

    // MUT:start-refusal-logged — every refusal on the start route is a warn
    // event with the word the browser is redirected with, and the ticket
    // never is. The replayed href, no ticket at all, an unknown provider,
    // and a provider segment that is not a word.
    let (status, headers, _) = request(&fx.app, &href, None).await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(location(&headers), "/login?oauth_error=state");
    for (uri, landed) in [
        ("/api/auth/oauth/github", "/login?oauth_error=state"),
        (
            "/api/auth/oauth/gitlab",
            "/login?oauth_error=unknown_provider",
        ),
        (
            "/api/auth/oauth/git%20lab%3Fx%3D1",
            "/login?oauth_error=unknown_provider",
        ),
    ] {
        let (_, headers, _) = request(&fx.app, uri, None).await;
        assert_eq!(location(&headers), landed, "{uri}");
    }
    assert_eq!(
        shapes(&log, "provider sign-in start"),
        [
            level_shape(
                "provider sign-in start",
                "WARN",
                &["provider=github", "outcome=refused", "reason=state"]
            ),
            level_shape(
                "provider sign-in start",
                "WARN",
                &["provider=github", "outcome=refused", "reason=state"]
            ),
            level_shape(
                "provider sign-in start",
                "WARN",
                &[
                    "provider=gitlab",
                    "outcome=refused",
                    "reason=unknown_provider"
                ]
            ),
            level_shape(
                "provider sign-in start",
                "WARN",
                &[
                    "provider=malformed",
                    "outcome=refused",
                    "reason=unknown_provider"
                ]
            ),
        ]
    );
    // MUT:unknown-provider-unlogged — a callback on a provider this
    // deployment does not offer is refused by name and logged at warn.
    let mark = log.mark();
    let (_, headers, _) = request(
        &fx.app,
        "/api/auth/oauth/gitlab/callback?code=authz-CODE-7q3X&state=never-issued",
        None,
    )
    .await;
    assert_eq!(location(&headers), "/login?oauth_error=unknown_provider");
    assert_eq!(
        shapes_since(&log, mark, "provider sign-in callback"),
        [level_shape(
            "provider sign-in callback",
            "WARN",
            &["provider=gitlab", "outcome=unknown_provider"]
        )]
    );
    let all = log.lines().join("\n");
    assert!(!all.contains(&ticket), "the ticket reached the log:\n{all}");
    assert!(!all.contains("git lab"), "{all}");
    for secret in ["authz-CODE-7q3X", "never-issued"] {
        assert!(
            !all.contains(secret),
            "{secret:?} reached the sign-in log:\n{all}"
        );
    }
}

// ── the identity resolution's refusals ───────────────────────────────────

/// A store whose `load` answers an error once told to: what a snapshot
/// that cannot be read looks like to the identity resolution.
struct Flaky {
    inner: Arc<RedbStateStore>,
    refuse_load: AtomicBool,
}

impl StateStore for Flaky {
    fn load(&self) -> Result<StoredState, StoreError> {
        if self.refuse_load.load(Ordering::SeqCst) {
            return Err(StoreError::Backend(
                "the snapshot cannot be read".to_owned(),
            ));
        }
        self.inner.load()
    }

    fn save(&self, state: &StoredState) -> Result<(), StoreError> {
        self.inner.save(state)
    }

    fn update(
        &self,
        edit: &mut dyn FnMut(&mut StoredState) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        self.inner.update(edit)
    }

    fn list_templates(&self, owner: &str) -> Result<Vec<Template>, StoreError> {
        self.inner.list_templates(owner)
    }

    fn save_template(&self, template: &Template) -> Result<(), StoreError> {
        self.inner.save_template(template)
    }

    fn delete_template(&self, owner: &str, id: &str) -> Result<(), StoreError> {
        self.inner.delete_template(owner, id)
    }

    fn shared_imap_password(&self, address: &str) -> Result<String, StoreError> {
        self.inner.shared_imap_password(address)
    }
}

#[tokio::test]
async fn a_refused_identity_resolution_is_logged_by_its_reason() {
    let mut fx = fixture("log-refused-identity");
    let (log, _guard) = Log::install();
    let code = "authz-CODE-7q3X";
    let mut secrets = vec![code.to_owned(), "authz-CODE-7q3Y".to_owned()];

    // MUT:identity-refused-unlogged — the identity resolution's `refused`
    // outcome is a warn event naming the reason the browser is redirected
    // with, for each of its three reasons, and the mailbox address is
    // never a field. First `store`: a sign-in for a linked identity while
    // the snapshot cannot be read.
    let flaky = Arc::new(Flaky {
        inner: fx.store.clone(),
        refuse_load: AtomicBool::new(false),
    });
    fx.surface = RpcSurface {
        app: AppState {
            store: flaky.clone(),
            ..fx.surface.app.clone()
        },
        sessions: fx.surface.sessions.clone(),
    };
    fx.app = ayane::api::full_router(fx.surface.clone());
    IdentityLinks::new(fx.store.clone())
        .link(
            &ExternalIdentity::opaque("github", SUBJECT.to_string()),
            account_id(&fx, "alice@example.test"),
        )
        .await
        .expect("pre-link");
    flaky.refuse_load.store(true, Ordering::SeqCst);
    let mark = log.mark();
    let (href, authorize, binding) = start(&fx, json!({ "provider": "github" })).await;
    secrets.push(href.split("ticket=").nth(1).expect("ticket").to_owned());
    secrets.push(query_value(&authorize, "state").expect("state"));
    secrets.push(binding.clone());
    let landed = callback(&fx, &authorize, &format!("code={code}"), Some(&binding)).await;
    assert_eq!(landed, "/login?oauth_error=store");
    assert_eq!(
        shapes_since(&log, mark, "provider sign-in callback"),
        [level_shape(
            "provider sign-in callback",
            "INFO",
            &["provider=github", "outcome=ok", "purpose=login"]
        )]
    );
    assert_eq!(
        shapes_since(&log, mark, "provider sign-in identity"),
        [level_shape(
            "provider sign-in identity",
            "WARN",
            &[
                "provider=github",
                "outcome=refused",
                "reason=store",
                "purpose=login"
            ]
        )]
    );
    flaky.refuse_load.store(false, Ordering::SeqCst);

    // Then `already_linked`: a link attempt for an identity that belongs to
    // another mailbox — a fresh subject at the provider, since the fixture's
    // own is alice's now.
    // The sign-ins that authenticate each mailbox are round trips of their
    // own; the measured window opens after the last of them.
    let token = provider_session(&fx, "bob@example.test", BOB_SUBJECT).await;
    fx.http.subject.store(LINKED_SUBJECT, Ordering::SeqCst);
    let alice_token = provider_session(&fx, "alice@example.test", ALICE_SUBJECT).await;
    fx.http.subject.store(LINKED_SUBJECT, Ordering::SeqCst);
    let mark = log.mark();
    let begun = call(
        &fx.surface,
        "session.linkIdentity",
        json!({ "token": token, "provider": "github" }),
    )
    .await;
    let href = begun["result"]["href"].as_str().expect("href").to_owned();
    assert_eq!(link_round_trip(&fx, &href).await, "/account?linked=github");
    let token = alice_token;
    let begun = call(
        &fx.surface,
        "session.linkIdentity",
        json!({ "token": token, "provider": "github" }),
    )
    .await;
    let href = begun["result"]["href"].as_str().expect("href").to_owned();
    secrets.push(href.split("ticket=").nth(1).expect("ticket").to_owned());
    let (authorize, binding) = navigate(&fx, &href).await;
    secrets.push(query_value(&authorize, "state").expect("state"));
    secrets.push(binding.clone());
    let landed = callback(&fx, &authorize, "code=authz-CODE-7q3Y", Some(&binding)).await;
    assert_eq!(landed, "/account?oauth_error=already_linked");
    assert_eq!(
        shapes_since(&log, mark, "provider sign-in identity"),
        [
            level_shape(
                "provider sign-in identity",
                "INFO",
                &["provider=github", "outcome=linked", "purpose=link"]
            ),
            level_shape(
                "provider sign-in identity",
                "WARN",
                &[
                    "provider=github",
                    "outcome=refused",
                    "reason=already_linked",
                    "purpose=link"
                ]
            ),
        ]
    );

    // Then `link_failed`: the authenticated mailbox vanished between the
    // link attempt and its callback.
    // The sign-in that authenticates bob is a round trip of its own; the
    // measured window opens after it.
    let token = provider_session(&fx, "bob@example.test", BOB_SUBJECT).await;
    let mark = log.mark();
    let begun = call(
        &fx.surface,
        "session.linkIdentity",
        json!({ "token": token, "provider": "github" }),
    )
    .await;
    let href = begun["result"]["href"].as_str().expect("href").to_owned();
    secrets.push(href.split("ticket=").nth(1).expect("ticket").to_owned());
    let (authorize, binding) = navigate(&fx, &href).await;
    secrets.push(query_value(&authorize, "state").expect("state"));
    secrets.push(binding.clone());
    let mut stored = fx.store.load().expect("load");
    stored
        .desired
        .accounts
        .retain(|account| account.address.as_str() != "bob@example.test");
    fx.store.save(&stored).expect("save");
    let landed = callback(&fx, &authorize, "code=authz-CODE-7q3Z", Some(&binding)).await;
    assert_eq!(landed, "/account?oauth_error=link_failed");
    assert_eq!(
        shapes_since(&log, mark, "provider sign-in identity"),
        [level_shape(
            "provider sign-in identity",
            "WARN",
            &[
                "provider=github",
                "outcome=refused",
                "reason=link_failed",
                "purpose=link"
            ]
        )]
    );

    // MUT:identity-outcome — no ticket, state, binding or code reached a
    // line, and neither did a mailbox address.
    secrets.push("authz-CODE-7q3Z".to_owned());
    let all = log.lines().join("\n");
    for secret in &secrets {
        assert!(
            !all.contains(secret.as_str()),
            "{secret:?} reached the sign-in log:\n{all}"
        );
    }
    for address in ["alice@example.test", "bob@example.test"] {
        assert!(
            !all.contains(address),
            "{address} reached the sign-in log:\n{all}"
        );
    }
}

// ── First sign-in: claiming a pre-created mailbox (2026-12-02, option 1) ──

/// Seed a mailbox the administrator pre-created, matching [`EMAIL`] (the
/// address the scripted provider verifies). `passwordless` is the ruled
/// shape: a mailbox reached only through the federated sign-in.
/// The claim code out of the callback's Location: the query also carries
/// `address` and `name` for the form, and a strip-prefix alone would
/// swallow them into the "code" (the S0 the first cut of these tests
/// shipped with).
fn claim_code_of(landed: &str) -> String {
    landed
        .strip_prefix("/login?claim=")
        .unwrap_or_else(|| panic!("expected a claim code, got {landed}"))
        .split('&')
        .next()
        .expect("non-empty")
        .to_owned()
}

fn seed_precreated(
    fx: &Fixture,
    address: &str,
    display_name: &str,
    passwordless: bool,
) -> uuid::Uuid {
    let id = uuid::Uuid::new_v4();
    let mut stored = fx.store.load().expect("load");
    stored.desired.accounts.push(ayane_proto::Account {
        id,
        address: ayane_proto::Address::parse(address).expect("address"),
        display_name: display_name.to_owned(),
        quota_bytes: 0,
        totp: None,
        passkeys: Vec::new(),
        passkey_user_handle: None,
        role: ayane_proto::AccountRole::User,
        admin: false,
    });
    if !passwordless {
        stored.password_hashes.insert(
            address.to_owned(),
            password::hash_password(PASSWORD).expect("hash"),
        );
    }
    fx.store.save(&stored).expect("save");
    id
}

#[tokio::test]
async fn an_unlinked_identity_claims_a_precreated_mailbox() {
    let fx = fixture("claim");
    let id = seed_precreated(&fx, EMAIL, "Octo", true);
    fx.http.subject.store(UNLINKED_SUBJECT, Ordering::SeqCst);
    // MUT:claim-offers-the-form — an unlinked identity whose VERIFIED email
    // names a pre-created mailbox is not refused: the callback hands the
    // SPA a claim code instead.
    let landed = round_trip(&fx, json!({ "provider": "github" }), "code=code-1").await;
    let code = claim_code_of(&landed);
    let claimed = call(&fx.surface, "session.claimMailbox", json!({ "code": code })).await;
    assert!(claimed["error"].is_null(), "{claimed}");
    assert_eq!(claimed["result"]["address"], EMAIL, "{claimed}");
    // A PASSWORDLESS mailbox mints an unlocked session: there is no password
    // the unlock card could ever accept.
    assert_eq!(
        claimed["result"]["needs_mailbox_password"], false,
        "{claimed}"
    );
    // The link is written, and points at the pre-created account.
    let state = fx.store.load().expect("load");
    let link = state
        .external_identities
        .iter()
        .find(|link| link.address.as_str() == EMAIL)
        .unwrap_or_else(|| panic!("no link written: {:?}", state.external_identities));
    assert_eq!(link.subject, UNLINKED_SUBJECT.to_string());
    assert_eq!(
        state
            .desired
            .accounts
            .iter()
            .find(|account| account.id == id)
            .expect("account")
            .address
            .as_str(),
        EMAIL
    );
}

#[tokio::test]
async fn the_registration_form_sets_the_display_name() {
    let fx = fixture("claim-name");
    seed_precreated(&fx, EMAIL, "Octo", true);
    let landed = round_trip(&fx, json!({ "provider": "github" }), "code=code-1").await;
    let code = claim_code_of(&landed);
    let claimed = call(
        &fx.surface,
        "session.claimMailbox",
        json!({ "code": code, "display_name": "The Octocat" }),
    )
    .await;
    assert_eq!(
        claimed["result"]["display_name"], "The Octocat",
        "{claimed}"
    );
    let state = fx.store.load().expect("load");
    assert_eq!(
        state
            .desired
            .accounts
            .iter()
            .find(|account| account.address.as_str() == EMAIL)
            .expect("account")
            .display_name,
        "The Octocat"
    );
}

#[tokio::test]
async fn with_neither_a_username_nor_a_verified_email_nothing_is_claimed() {
    // The fixture IdP answers `username: ""` here (the production IdP
    // always names one), so NEITHER match key can fire: the email is
    // unverified (the email path needs `email_verified: true`) and there
    // is no username for the handle path.
    let fx = fixture("claim-unverified");
    seed_precreated(&fx, EMAIL, "Octo", true);
    fx.http.email_verified.store(false, Ordering::SeqCst);
    let landed = round_trip(&fx, json!({ "provider": "github" }), "code=code-1").await;
    assert_eq!(landed, "/login?oauth_error=unlinked");
    assert!(
        fx.store
            .load()
            .expect("load")
            .external_identities
            .is_empty(),
        "nothing was linked"
    );
}

#[tokio::test]
async fn an_ambiguous_username_claims_nothing() {
    // MUT:claim-unique-match — two mailboxes answering to one handle means
    // the administrator has to resolve it; the code never picks for them.
    let fx = fixture_with("claim-ambiguous", true);
    let mut stored = fx.store.load().expect("load");
    stored.desired.domains.push(ayane_proto::MailDomain {
        name: "second.example.test".to_owned(),
        catch_all: None,
        enabled: true,
        dkim: None,
    });
    fx.store.save(&stored).expect("save");
    seed_precreated(&fx, "octo@example.test", "One", true);
    seed_precreated(&fx, "octo@second.example.test", "Two", true);
    *fx.http.username.lock().expect("username mutex") = "octo".to_owned();
    fx.http.subject.store(UNLINKED_SUBJECT, Ordering::SeqCst);
    let landed = round_trip(&fx, json!({ "provider": "github" }), "code=code-1").await;
    assert_eq!(landed, "/login?oauth_error=unlinked");
    assert!(
        fx.store
            .load()
            .expect("load")
            .external_identities
            .is_empty(),
        "nothing was linked on ambiguity"
    );
}

#[tokio::test]
async fn the_production_idp_claims_by_username_without_email_verification() {
    // The EXACT production shape (2026-12-03): the family IdP answers
    // `username: langyo` and carries NO `email_verified` — its `email` is
    // a CONTACT address that will never equal the mailbox. The handle path
    // does not need the email's verification: the username IS the IdP
    // account's own handle, proven by signing in there.
    let fx = fixture("claim-username");
    seed_precreated(&fx, "langyo@acgsyzx.me", "Langyo", true);
    *fx.http.username.lock().expect("username mutex") = "langyo".to_owned();
    fx.http.subject.store(UNLINKED_SUBJECT, Ordering::SeqCst);
    fx.http.email_verified.store(false, Ordering::SeqCst);
    let landed = round_trip(&fx, json!({ "provider": "github" }), "code=code-1").await;
    let code = claim_code_of(&landed);
    let claimed = call(&fx.surface, "session.claimMailbox", json!({ "code": code })).await;
    assert!(claimed["error"].is_null(), "{claimed}");
    assert_eq!(
        claimed["result"]["address"], "langyo@acgsyzx.me",
        "{claimed}"
    );
    let links = fx.store.load().expect("load").external_identities;
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].subject, UNLINKED_SUBJECT.to_string());
    assert_eq!(links[0].address.as_str(), "langyo@acgsyzx.me");
}

#[tokio::test]
async fn an_email_that_names_no_mailbox_claims_nothing() {
    let fx = fixture("claim-nomatch");
    // No mailbox matches EMAIL: the claim path still creates nothing.
    let landed = round_trip(&fx, json!({ "provider": "github" }), "code=code-1").await;
    assert_eq!(landed, "/login?oauth_error=unlinked");
    let state = fx.store.load().expect("load");
    assert!(state.external_identities.is_empty());
    assert_eq!(state.desired.accounts.len(), 2, "no mailbox provisioned");
}

#[tokio::test]
async fn a_claim_code_is_spent_once() {
    let fx = fixture("claim-once");
    seed_precreated(&fx, EMAIL, "Octo", true);
    let landed = round_trip(&fx, json!({ "provider": "github" }), "code=code-1").await;
    let code = claim_code_of(&landed);
    let first = call(
        &fx.surface,
        "session.claimMailbox",
        json!({ "code": code.clone() }),
    )
    .await;
    assert!(first["error"].is_null(), "{first}");
    // MUT:claim-one-time — a spent code links nothing and mints nothing.
    let second = call(&fx.surface, "session.claimMailbox", json!({ "code": code })).await;
    assert_eq!(
        second["error"]["message"],
        "Session.ClaimInvalid: the sign-in claim is unknown, spent or expired"
    );
    assert_eq!(
        fx.store.load().expect("load").external_identities.len(),
        1,
        "the second attempt wrote nothing"
    );
}

#[tokio::test]
async fn a_claim_for_a_mailbox_that_vanished_links_nothing() {
    let fx = fixture("claim-vanished");
    seed_precreated(&fx, EMAIL, "Octo", true);
    let landed = round_trip(&fx, json!({ "provider": "github" }), "code=code-1").await;
    let code = claim_code_of(&landed);
    // The administrator removed the mailbox between the callback and the
    // form's submit.
    let mut stored = fx.store.load().expect("load");
    stored
        .desired
        .accounts
        .retain(|account| account.address.as_str() != EMAIL);
    fx.store.save(&stored).expect("save");
    let claimed = call(&fx.surface, "session.claimMailbox", json!({ "code": code })).await;
    assert_eq!(
        claimed["error"]["message"],
        "Session.ClaimInvalid: the mailbox no longer exists"
    );
    assert!(fx
        .store
        .load()
        .expect("load")
        .external_identities
        .is_empty());
}

/// MUT:federated-refuses-password — under the federated sign-in a mailbox
/// holds no password, so a password login is refused at the SERVER (the
/// login page not drawing the card is not a gate). The admin-token
/// entrance is a different method and still works. MUT added 2026-12-02
/// review R1 (F3): the headline change of this PR had no test at all.
#[tokio::test]
async fn a_password_login_is_refused_under_the_federated_sign_in() {
    let fx = fixture("federated-refuses-password");
    let refused = call(
        &fx.surface,
        "session.login",
        json!({ "address": "alice@example.test", "password": PASSWORD }),
    )
    .await;
    assert_eq!(
        refused["error"]["message"],
        "Session.PasswordLoginDisabled: password sign-in is not offered on this deployment"
    );
    // No session was minted for the attempt.
    let who = call(&fx.surface, "session.whoami", json!({})).await;
    assert_eq!(who["error"]["message"], "Session.Required: login first");
}

/// The whole point of the claim (2026-12-02 ruling, option 1): the session
/// it mints can actually READ its mail. A passwordless mailbox has no
/// password to prove, so the session-must-prove gate exempts it.
#[tokio::test]
async fn a_claimed_session_reads_its_mail() {
    let fx = fixture("claim-mail");
    seed_precreated(&fx, EMAIL, "Octo", true);
    fx.http.subject.store(UNLINKED_SUBJECT, Ordering::SeqCst);
    let landed = round_trip(&fx, json!({ "provider": "github" }), "code=code-1").await;
    let code = claim_code_of(&landed);
    let claimed = call(&fx.surface, "session.claimMailbox", json!({ "code": code })).await;
    let token = claimed["result"]["token"]
        .as_str()
        .expect("token")
        .to_owned();
    // MUT:claimed-session-mail-dead-end — if this is refused, the ruled
    // feature is a form that leads nowhere.
    let mail = call(&fx.surface, "mail.list", json!({ "token": token })).await;
    assert!(mail["error"].is_null(), "{mail}");
}

/// MUT:claim-name-bounded — an unauthenticated form cannot set an
/// unbounded or control-character display name; the claim itself still
/// completes (the field is dropped, not the claim).
#[tokio::test]
async fn a_claim_with_an_unbounded_name_is_trimmed_not_refused() {
    let fx = fixture("claim-name-bound");
    seed_precreated(&fx, EMAIL, "Octo", true);
    let landed = round_trip(&fx, json!({ "provider": "github" }), "code=code-1").await;
    let code = claim_code_of(&landed);
    let bogus = format!("{}{}", "\u{202e}".repeat(2), "x".repeat(400));
    let claimed = call(
        &fx.surface,
        "session.claimMailbox",
        json!({ "code": code, "display_name": bogus }),
    )
    .await;
    assert!(claimed["error"].is_null(), "{claimed}");
    // The stored name is the mailbox's own: the bogus one was dropped.
    let state = fx.store.load().expect("load");
    assert_eq!(
        state
            .desired
            .accounts
            .iter()
            .find(|account| account.address.as_str() == EMAIL)
            .expect("account")
            .display_name,
        "Octo"
    );
}

/// MUT:claimed-admin-demote-bites — a claimed session's admin authority
/// must come from the LIVE table (the no-password shortcut names the
/// token-override session only), so a demotion bites immediately. This is
/// the shape review R2 probed (a claimed admin stayed `admin:true` after
/// the table said no).
#[tokio::test]
async fn a_claimed_admin_loses_authority_when_demoted() {
    let fx = fixture("claim-demote");
    // The pre-created mailbox IS an admin (the shape the demotion tests).
    seed_precreated(&fx, EMAIL, "Octo", true);
    set_admin(&fx, EMAIL, true);
    fx.http.subject.store(UNLINKED_SUBJECT, Ordering::SeqCst);
    let landed = round_trip(&fx, json!({ "provider": "github" }), "code=code-1").await;
    let code = claim_code_of(&landed);
    let claimed = call(&fx.surface, "session.claimMailbox", json!({ "code": code })).await;
    assert_eq!(claimed["result"]["admin"], true, "{claimed}");
    // Demote in the live table…
    set_admin(&fx, EMAIL, false);
    // …and the session's authority answer follows the table, not the
    // mint-time snapshot.
    let who = call(
        &fx.surface,
        "session.whoami",
        json!({ "token": claimed["result"]["token"] }),
    )
    .await;
    assert_eq!(who["result"]["admin"], false, "{who}");
}

/// MUT:claim-with-password-locks — a pre-created mailbox that DOES carry a
/// hash (the administrator gave it one) is claimable, but the claimed
/// session starts LOCKED: the owner proves that password before mail reads
/// anything. The negative side of the claim flow (review R2 F-R2-4).
#[tokio::test]
async fn claiming_a_passworded_mailbox_starts_locked() {
    let fx = fixture("claim-passworded");
    seed_precreated(&fx, EMAIL, "Octo", false);
    fx.http.subject.store(UNLINKED_SUBJECT, Ordering::SeqCst);
    let landed = round_trip(&fx, json!({ "provider": "github" }), "code=code-1").await;
    let code = claim_code_of(&landed);
    let claimed = call(&fx.surface, "session.claimMailbox", json!({ "code": code })).await;
    assert!(claimed["error"].is_null(), "{claimed}");
    assert_eq!(
        claimed["result"]["needs_mailbox_password"], true,
        "{claimed}"
    );
    // The negative side: mail reads nothing until the password is proven.
    let mail = call(
        &fx.surface,
        "mail.list",
        json!({ "token": claimed["result"]["token"] }),
    )
    .await;
    assert!(
        mail["error"]["message"]
            .as_str()
            .unwrap_or("")
            .starts_with("Session.MailboxLocked:"),
        "{mail}"
    );
    // And proving it opens the mailbox (the claim is still complete).
    let unlocked = call(
        &fx.surface,
        "session.unlockMailbox",
        json!({ "token": claimed["result"]["token"], "password": PASSWORD }),
    )
    .await;
    assert!(unlocked["error"].is_null(), "{unlocked}");
    let mail = call(
        &fx.surface,
        "mail.list",
        json!({ "token": claimed["result"]["token"] }),
    )
    .await;
    assert!(mail["error"].is_null(), "{mail}");
}

// ── The editable local part (2026-12-03 ruling) ─────────────────────────

#[tokio::test]
async fn the_local_part_is_editable_and_provisions_a_new_mailbox() {
    // The ruling: the form's mailbox NAME is the visitor's to edit. The
    // claim matched `langyo@…` under the IdP handle; the visitor submits
    // `langyo-mail@…` — a mailbox that does not exist — and it is
    // provisioned right there (same hosted domain, no password, never an
    // admin), then linked and signed in.
    let fx = fixture("claim-edit");
    seed_precreated(&fx, "langyo@acgsyzx.me", "Langyo", true);
    *fx.http.username.lock().expect("username mutex") = "langyo".to_owned();
    fx.http.subject.store(UNLINKED_SUBJECT, Ordering::SeqCst);
    let landed = round_trip(&fx, json!({ "provider": "github" }), "code=code-1").await;
    let code = claim_code_of(&landed);
    let claimed = call(
        &fx.surface,
        "session.claimMailbox",
        json!({ "code": code, "local_part": "langyo-mail" }),
    )
    .await;
    assert!(claimed["error"].is_null(), "{claimed}");
    assert_eq!(
        claimed["result"]["address"], "langyo-mail@acgsyzx.me",
        "{claimed}"
    );
    let state = fx.store.load().expect("load");
    // MUT:claim-jit-provisions — the edited name became a real mailbox…
    assert!(
        state
            .desired
            .accounts
            .iter()
            .any(|account| account.address.as_str() == "langyo-mail@acgsyzx.me"),
        "the provisioned mailbox exists: {:?}",
        state.desired.accounts
    );
    // …passwordless, non-admin…
    assert!(
        !state.password_hashes.contains_key("langyo-mail@acgsyzx.me"),
        "no password was invented"
    );
    assert!(
        !state
            .desired
            .accounts
            .iter()
            .find(|account| account.address.as_str() == "langyo-mail@acgsyzx.me")
            .expect("account")
            .admin,
        "provisioning never grants admin"
    );
    // …and the identity is linked to it.
    assert!(
        state
            .external_identities
            .iter()
            .any(|link| link.address.as_str() == "langyo-mail@acgsyzx.me"),
        "the identity is linked to it"
    );
}

#[tokio::test]
async fn the_local_part_can_name_another_precreated_mailbox() {
    // Editing is also how a visitor picks a DIFFERENT pre-created mailbox
    // (the administrator made more than one).
    let fx = fixture("claim-edit-existing");
    seed_precreated(&fx, "langyo@acgsyzx.me", "Langyo", true);
    seed_precreated(&fx, "hi@acgsyzx.me", "Hi", true);
    *fx.http.username.lock().expect("username mutex") = "langyo".to_owned();
    let landed = round_trip(&fx, json!({ "provider": "github" }), "code=code-1").await;
    let code = claim_code_of(&landed);
    let claimed = call(
        &fx.surface,
        "session.claimMailbox",
        json!({ "code": code, "local_part": "hi" }),
    )
    .await;
    assert!(claimed["error"].is_null(), "{claimed}");
    assert_eq!(claimed["result"]["address"], "hi@acgsyzx.me", "{claimed}");
    let links = fx.store.load().expect("load").external_identities;
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].address.as_str(), "hi@acgsyzx.me");
}

#[tokio::test]
async fn an_invalid_local_part_is_refused_without_linking() {
    let fx = fixture("claim-edit-bad");
    seed_precreated(&fx, "langyo@acgsyzx.me", "Langyo", true);
    // The handle match needs the IdP to name the username (the production
    // IdP always does).
    *fx.http.username.lock().expect("username mutex") = "langyo".to_owned();
    fx.http.subject.store(UNLINKED_SUBJECT, Ordering::SeqCst);
    // MUT:claim-local-part-charset — each rejection SPENDS the code (the
    // take runs before validation by design: a claim is single-use even to
    // a rejected edit), so every case walks its own fresh round trip.
    // An EMPTY submission means "keep the matched address" (the form
    // always sends the local part; clearing it reads as no edit), so the
    // refusal list is every INVALID shape.
    let bad_names: Vec<String> = vec![
        ".dot".to_owned(),
        "dot.".to_owned(),
        "dou..ble".to_owned(),
        "sp ace".to_owned(),
        "ex!claim".to_owned(),
        "a".repeat(65),
    ];
    for bad in bad_names {
        let landed = round_trip(&fx, json!({ "provider": "github" }), "code=code-1").await;
        let code = claim_code_of(&landed);
        let claimed = call(
            &fx.surface,
            "session.claimMailbox",
            json!({ "code": code, "local_part": bad }),
        )
        .await;
        assert_eq!(
            claimed["error"]["message"],
            "Session.ClaimInvalid: the mailbox name may use letters, digits, dots, dashes and underscores",
            "{bad:?}: {claimed}"
        );
    }
}
