//! The management API.
//!
//! v1 is deliberately small: read the desired state, replace it wholesale,
//! apply it to the engine. CRUD-per-object endpoints arrive with the webmail;
//! a replace-whole-state primitive keeps the smoke path and configuration as
//! code working first, and every write path runs the same validation.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use axum::Router;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;

use ayane_proto::{Account, Address, Alias, DesiredState, MailDomain, Policy, SharedMailbox};
use ayane_store::{password, StoredState};

use crate::apply::{self, ApplyReport};
use crate::state::AppState;

/// The request body of `PUT /api/v1/state`.
///
/// Mirrors [`DesiredState`] but carries account passwords (write-only) and
/// shared-mailbox members as addresses (resolved to account ids server-side).
#[derive(Debug, Clone, Deserialize)]
pub struct PutState {
    /// Hosted domains.
    pub domains: Vec<MailDomain>,
    /// Regular mailboxes.
    pub accounts: Vec<PutAccount>,
    /// Forwarding rules.
    pub aliases: Vec<Alias>,
    /// Shared mailboxes.
    pub shared: Vec<PutShared>,
    /// Recipient policy.
    #[serde(default)]
    pub policy: Policy,
    /// Message audit configuration; absent keeps the stored value (a state
    /// replacement must not silently unconfigure the audit surface).
    pub audit: Option<ayane_proto::AuditConfig>,
    /// MCP tool-surface configuration; absent keeps the stored value.
    pub mcp: Option<ayane_proto::McpConfig>,
}

/// Carry the configured groups over a whole-state PUT, pruning every
/// membership whose account the body no longer lists. Without this, a
/// legitimate account removal would be refused wholesale by the orphan
/// member check in `validate`.
fn prune_group_memberships(
    mut groups: Vec<ayane_proto::RbacGroup>,
    live: &std::collections::HashSet<Uuid>,
) -> Vec<ayane_proto::RbacGroup> {
    for group in &mut groups {
        group.members.retain(|id| live.contains(id));
    }
    groups
}

/// One account as submitted: like [`Account`] plus the plaintext password.
#[derive(Debug, Clone, Deserialize)]
pub struct PutAccount {
    /// Primary address.
    pub address: Address,
    /// Display name.
    pub display_name: String,
    /// Quota in bytes; 0 = unlimited.
    #[serde(default)]
    pub quota_bytes: u64,
    /// The account's role. Optional: absent folds the legacy `admin`
    /// bool the same way the stored state does (`true` → admin, else a
    /// plain user), so existing provisioning bodies keep their meaning.
    #[serde(default)]
    pub role: Option<ayane_proto::AccountRole>,
    /// The legacy admin mirror of `role` (read only when `role` is
    /// absent). Kept accepted so existing provisioning bodies keep
    /// working unchanged.
    #[serde(default)]
    pub admin: bool,
    /// The plaintext password to set (hashed, never stored in the clear);
    /// `None` leaves this mailbox PASSWORDLESS — the shape every human
    /// mailbox has under the federated sign-in (2026-12-02 ruling: a
    /// mailbox is reached through Celestia ID and holds no password of
    /// its own), and the only shape a system address (postmaster,
    /// contact — a delivery target nobody signs in as) may have.
    ///
    /// On an account that already exists with `None` submitted, the
    /// stored hash is KEPT rather than dropped: a state replacement is
    /// not a password reset. To drop a hash on purpose, submit
    /// `clear_password: true`.
    #[serde(default)]
    pub password: Option<String>,
    /// Drop a stored password explicitly (the account becomes
    /// passwordless). Only meaningful with `password: None`; a submitted
    /// password always wins.
    #[serde(default)]
    pub clear_password: bool,
}

/// One shared mailbox as submitted.
#[derive(Debug, Clone, Deserialize)]
pub struct PutShared {
    /// Shared address.
    pub address: Address,
    /// Member addresses (must all be existing accounts).
    pub members: Vec<Address>,
}

/// Acknowledgement of `PUT /api/v1/state`.
#[derive(Debug, Clone, Serialize)]
pub struct PutStateAck {
    /// Number of domains stored.
    pub domains: usize,
    /// Number of accounts stored.
    pub accounts: usize,
    /// Number of aliases stored.
    pub aliases: usize,
    /// Number of shared mailboxes stored.
    pub shared: usize,
}

/// A uniform error body.
#[derive(Debug, Clone, Serialize)]
pub struct ApiError {
    /// Human-readable reason.
    pub error: String,
    #[serde(skip)]
    status: StatusCode,
}

impl ApiError {
    /// The human-readable reason (for the ws error path).
    #[must_use]
    pub fn prose(&self) -> &str {
        &self.error
    }

    /// The 404 for a request under `/api/` that no route matched: what
    /// the router's fallback answers with instead of the SPA.
    #[must_use]
    pub fn not_found(path: &str) -> Self {
        Self {
            error: format!("no such API route: {path}"),
            status: StatusCode::NOT_FOUND,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(self)).into_response()
    }
}

/// Mount the public and protected API routes onto an app router.
pub fn router(state: AppState) -> Router {
    let protected = Router::new()
        .route("/state", get(get_state).put(put_state))
        .route("/apply", post(post_apply));
    Router::new()
        .route("/api/health", get(health))
        // The family login contract's browser face: the discovery document
        // and the provider sign-in routes (same origin, beside health).
        .merge(crate::auth::router())
        // The fallback sorts what no route matched: a path under `/api/`
        // gets the API's own 404, anything else is the SPA's.
        .fallback(crate::webui::serve)
        .nest(
            "/api/v1",
            protected.layer(axum::middleware::from_fn_with_state(
                state.clone(),
                require_admin,
            )),
        )
        .with_state(state)
}

/// The full application: the management REST face plus the ws/mcp
/// JSON-RPC surface.
///
/// The family error landing is the innermost layer of the merged tree, so
/// every route's error response — the REST face's `{"error": …}`, the MCP
/// surface's 401, the `/api/` fallback 404 — passes through it. It rewrites
/// only a browser NAVIGATION (`Sec-Fetch-Dest: document|iframe`, or an
/// `Accept` naming `text/html`) whose body is JSON, plain text or empty:
/// a `fetch` caller keeps its bytes, the `/api/ws` upgrade
/// (`Sec-Fetch-Dest: websocket`) is never a navigation, and the OAuth
/// failures keep their 302 to `/login?oauth_error=…` (3xx is not an error
/// status). Without a built front end the layer is inert.
pub fn full_router(surface: crate::transport::RpcSurface) -> Router {
    let landing = match crate::webui::index_shell() {
        Some(shell) => plana_error_landing::ErrorLanding::new(shell),
        None => plana_error_landing::ErrorLanding::disabled(),
    };
    router(surface.app.clone())
        .merge(
            Router::new()
                .route("/api/ws", get(crate::transport::ws_handler))
                .route("/api/mcp", post(crate::transport::mcp_handler))
                .with_state(surface),
        )
        .layer(landing.layer())
}

/// `/api/health`: the process's liveness, the mail service's state, and —
/// because a panel reads this before anything else — the reason a degraded
/// instance is degraded.
async fn health(State(app): State<AppState>) -> Json<crate::Health> {
    Json(app.health())
}

async fn get_state(State(app): State<AppState>) -> Result<Json<DesiredState>, ApiError> {
    let stored = load_stored(&app)?;
    // Same read-redaction as the ws surface: the MCP and arona tokens
    // never leave the process on a state read.
    let mut redacted = stored.desired.clone();
    if !redacted.mcp.token.is_empty() {
        redacted.mcp.token = crate::rpc::REDACTED_SENTINEL.to_owned();
    }
    if !redacted.audit.ai.api_token.is_empty() {
        redacted.audit.ai.api_token = crate::rpc::REDACTED_SENTINEL.to_owned();
    }
    // A TOTP secret is a bearer second factor, so it is redacted exactly
    // like the tokens above: the panel shows the marker, and the write
    // side keeps the stored secret when it reads that marker back.
    for account in &mut redacted.accounts {
        if let Some(factor) = account.totp.as_mut() {
            factor.secret = crate::rpc::REDACTED_SENTINEL.to_owned();
        }
    }
    Ok(Json(redacted))
}

async fn put_state(
    State(app): State<AppState>,
    Json(body): Json<PutState>,
) -> Result<Json<PutStateAck>, ApiError> {
    put_state_impl(&app, body).await.map(Json)
}

/// Shared by the REST handler and the ws `admin.state.put` method.
///
/// # Errors
///
/// Returns [`ApiError`] for every rejection the REST face would show.
pub async fn put_state_impl(app: &AppState, body: PutState) -> Result<PutStateAck, ApiError> {
    for account in &body.accounts {
        if let Some(password) = account.password.as_deref() {
            if password.len() < 8 {
                return Err(ApiError {
                    error: format!(
                        "password for {} must be at least 8 characters",
                        account.address
                    ),
                    status: StatusCode::UNPROCESSABLE_ENTITY,
                });
            }
        }
    }

    // Absent audit/mcp slices keep their stored values — a state
    // replacement is not an unconfigure.
    let kept = app.store.load().unwrap_or_default();
    let keep = kept.desired.clone();
    let keep_audit_token = keep.audit.ai.api_token.clone();
    let keep_mcp_token = keep.mcp.token.clone();
    let mut audit = body.audit.unwrap_or(keep.audit);
    let mut mcp = body.mcp.unwrap_or(keep.mcp);
    // A read state carries the __redacted__ sentinel where secrets lived;
    // writing it back must keep the stored secret, not store the sentinel.
    if audit.ai.api_token == crate::rpc::REDACTED_SENTINEL {
        audit.ai.api_token = keep_audit_token;
    }
    if mcp.token == crate::rpc::REDACTED_SENTINEL {
        mcp.token = keep_mcp_token;
    }
    // The ids are the *accounts'* identity, not an artefact of this write.
    //
    // `PutAccount` carries no id (a caller of the form derived from a read
    // panel cannot mint one), so this used to mint a fresh one per address —
    // and a shared mailbox, whose members are ids, silently lost its member
    // list on the next save (measured 3 → 0 on a live instance). Worse, the
    // same address got a **different** id on every write, so any table keyed
    // by id (the shared-membership relation, an external identity's account)
    // pointed at nothing after one save.
    //
    // The rule here is *inheritance*, not a skipped check: an account that
    // already exists keeps the id it has, one that does not gets a new one, and
    // the rest of the replacement — hashes, validation, member resolution — is
    // exactly what it was.
    let existing_accounts: HashMap<&str, Uuid> = keep
        .accounts
        .iter()
        .map(|account| (account.address.as_str(), account.id))
        .collect();
    // The TOTP factor is keyed by address the same way, and for the same
    // reason: `PutAccount` carries no factor, so a save that replaced the
    // snapshot without inheriting it would silently unenrol every account
    // (a lockout AND a lost second factor in one panel click). A factor
    // therefore survives a state PUT untouched — enrolling and dropping
    // one are the account's own surfaces (`account.totp.*`), not the
    // admin bulk editor's.
    let existing_totp: HashMap<&str, &ayane_proto::TotpFactor> = keep
        .accounts
        .iter()
        .filter_map(|account| {
            account
                .totp
                .as_ref()
                .map(|factor| (account.address.as_str(), factor))
        })
        .collect();
    // Passkeys inherit the same way: `PutAccount` carries none, and a
    // bulk save that dropped them would silently unenrol every
    // credential (they are enrolled and dropped only through the
    // account's own `account.passkey.*` surface).
    let existing_passkeys: HashMap<&str, &Vec<ayane_proto::PasskeyCredential>> = keep
        .accounts
        .iter()
        .map(|account| (account.address.as_str(), &account.passkeys))
        .collect();
    // The opaque WebAuthn user handle inherits the same way (it is
    // minted at the first enrollment and stable after).
    let existing_handles: HashMap<&str, &Option<String>> = keep
        .accounts
        .iter()
        .map(|account| (account.address.as_str(), &account.passkey_user_handle))
        .collect();
    let existing_shared: HashMap<&str, (Uuid, &Vec<Uuid>)> = keep
        .shared
        .iter()
        .map(|shared| (shared.address.as_str(), (shared.id, &shared.members)))
        .collect();
    let mut ids_by_address: HashMap<String, Uuid> = HashMap::with_capacity(body.accounts.len());
    for account in &body.accounts {
        let id = existing_accounts
            .get(account.address.as_str())
            .copied()
            .unwrap_or_else(Uuid::new_v4);
        ids_by_address.insert(account.address.to_string(), id);
    }
    let ack = PutStateAck {
        domains: body.domains.len(),
        accounts: body.accounts.len(),
        aliases: body.aliases.len(),
        shared: body.shared.len(),
    };
    let mut desired = DesiredState {
        domains: body.domains,
        accounts: Vec::with_capacity(body.accounts.len()),
        aliases: body.aliases,
        shared: Vec::with_capacity(body.shared.len()),
        policy: body.policy,
        audit,
        mcp,
        // The groups carry over, but their MEMBERSHIPS follow the
        // accounts: a whole-state PUT that removes an account prunes it
        // from every roster right here, so the snapshot never lands with
        // an orphan member (which `validate` would refuse wholesale —
        // and with it the legitimate account removal too).
        groups: {
            let live: std::collections::HashSet<Uuid> = ids_by_address.values().copied().collect();
            prune_group_memberships(keep.groups, &live)
        },
    };
    let mut password_hashes = HashMap::with_capacity(body.accounts.len());

    for account in &body.accounts {
        // `None` = this mailbox ends up PASSWORDLESS (the ruled shape for
        // human mailboxes, and the only shape a system address may have):
        // it still becomes an account, it simply carries no hash.
        let hash = match account.password.as_deref() {
            Some(plain) => Some(password::hash_password(plain).map_err(|e| ApiError {
                error: format!("hash password for {}: {e}", account.address),
                status: StatusCode::INTERNAL_SERVER_ERROR,
            })?),
            None => {
                // No password submitted: an EXISTING account keeps its
                // stored hash (a state replacement is not a password
                // reset — the 2026-12-02 incident: a full-state PUT with
                // placeholder strings reset two system mailboxes). An
                // explicit `clear_password` drops it; a NEW account with
                // neither is simply passwordless from birth.
                if account.clear_password {
                    None
                } else {
                    kept.password_hash(&account.address).map(str::to_owned)
                }
            }
        };
        if let Some(hash) = hash {
            password_hashes.insert(account.address.to_string(), hash);
        }
        // Inherited, never taken from the request: see `existing_totp`.
        let totp = existing_totp
            .get(account.address.as_str())
            .map(|factor| (*factor).clone());
        desired.accounts.push(Account {
            id: ids_by_address[account.address.as_str()],
            address: account.address.clone(),
            display_name: account.display_name.clone(),
            quota_bytes: account.quota_bytes,
            role: account.role.unwrap_or(if account.admin {
                ayane_proto::AccountRole::Admin
            } else {
                ayane_proto::AccountRole::User
            }),
            admin: account
                .role
                .is_some_and(|role| role == ayane_proto::AccountRole::Admin)
                || (account.role.is_none() && account.admin),
            totp,
            passkeys: existing_passkeys
                .get(account.address.as_str())
                .map(|list| (*list).clone())
                .unwrap_or_default(),
            passkey_user_handle: existing_handles
                .get(account.address.as_str())
                .and_then(|handle| (*handle).clone()),
        });
    }

    for shared in &body.shared {
        // The same inheritance as the accounts above, for the shared
        // mailbox's own id: what is keyed by it (its mailboxes, an open
        // session's target) must survive a panel save.
        let kept = existing_shared.get(shared.address.as_str()).copied();
        let mut members = Vec::with_capacity(shared.members.len());
        for member in &shared.members {
            // A member the caller left out of `accounts` still exists: the
            // stored account is not deleted by a replacement that does not list
            // it (see `replace_state`, which keeps every external identity by
            // address), so dropping the membership would be this write
            // deciding a different question. Resolve such a member against the
            // stored account, and only a member that is in neither place is
            // the reference the error names.
            let id = match ids_by_address.get(member.as_str()) {
                Some(id) => *id,
                None => match existing_accounts.get(member.as_str()).copied() {
                    Some(id) => id,
                    None => {
                        return Err(ApiError {
                            error: format!(
                                "shared mailbox {} references non-account member {member}",
                                shared.address
                            ),
                            status: StatusCode::UNPROCESSABLE_ENTITY,
                        })
                    }
                },
            };
            members.push(id);
        }
        // An empty member list on a write that names no accounts at all is the
        // panel re-submitting a form it never filled in for members. It is not
        // a "no members" decision; the decision to empty a shared mailbox is
        // made on a write that carries accounts (and so carries the caller's
        // intent for them). `kept` is only consulted when there were members:
        // a mailbox that had none stays empty.
        if members.is_empty() && ids_by_address.is_empty() {
            if let Some((_, stored)) = kept.filter(|(_, stored)| !stored.is_empty()) {
                members = stored.clone();
            }
        }
        desired.shared.push(SharedMailbox {
            id: kept.map_or_else(Uuid::new_v4, |(id, _)| id),
            address: shared.address.clone(),
            members,
        });
    }

    desired.validate().map_err(|e| ApiError {
        error: e.to_string(),
        status: StatusCode::UNPROCESSABLE_ENTITY,
    })?;

    let stored = StoredState {
        desired,
        password_hashes,
        external_identities: Vec::new(),
    };
    replace_state(app.store.as_ref(), stored).map_err(store_error)?;

    Ok(ack)
}

/// Replace the whole snapshot, keeping the external identities of every
/// account that survives the replacement.
///
/// A link is keyed by address, so it follows the address across a save. (The
/// account's id is inherited by [`put_state_impl`] too, but the link's key is
/// the address and this function does not depend on the id surviving.) A link
/// whose account the replacement drops is dropped with it — it must not revive
/// if the address is ever created again. The keep-and-replace runs as one
/// locked step (`StateStore::update`): a link made while the replacement is
/// being built is not lost to it.
///
/// # Errors
///
/// [`ayane_store::StoreError`] when the backend or the codec fails.
pub fn replace_state(
    store: &dyn ayane_store::StateStore,
    next: StoredState,
) -> Result<(), ayane_store::StoreError> {
    store.update(&mut |current| {
        let mut next = next.clone();
        next.external_identities = current
            .external_identities
            .iter()
            .filter(|link| {
                next.desired
                    .accounts
                    .iter()
                    .any(|account| account.address == link.address)
            })
            .cloned()
            .collect();
        *current = next;
        Ok(())
    })
}

async fn post_apply(State(app): State<AppState>) -> Result<Json<ApplyReport>, ApiError> {
    let stored = load_stored(&app)?;
    let report = apply::apply(
        app.store.as_ref(),
        &app.config.state_dir,
        &stored,
        app.driver.clone(),
    )
    .await
    .map_err(|e| ApiError {
        error: e.to_string(),
        status: StatusCode::CONFLICT,
    })?;
    Ok(Json(report))
}

fn load_stored(app: &AppState) -> Result<StoredState, ApiError> {
    app.store.load().map_err(store_error)
}

fn store_error(e: ayane_store::StoreError) -> ApiError {
    ApiError {
        error: e.to_string(),
        status: StatusCode::INTERNAL_SERVER_ERROR,
    }
}

/// `X-Admin-Token` (or `Authorization: Bearer`) gate for the management
/// surface. Compares in constant time so the token is not retrievable
/// through timing.
async fn require_admin(
    State(app): State<AppState>,
    headers: HeaderMap,
    _request: axum::extract::Request,
    next: Next,
) -> Response {
    let expected = match &app.config.admin_token {
        Some(token) => token,
        None => {
            return ApiError {
                error: "management API disabled: AYANE_ADMIN_TOKEN is not set".to_owned(),
                status: StatusCode::SERVICE_UNAVAILABLE,
            }
            .into_response()
        }
    };
    let provided = headers
        .get("x-admin-token")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
        .or_else(|| {
            headers
                .get("authorization")
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.strip_prefix("Bearer "))
                .map(str::to_owned)
        })
        .unwrap_or_default();
    if !constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
        return ApiError {
            error: "invalid admin token".to_owned(),
            status: StatusCode::UNAUTHORIZED,
        }
        .into_response();
    }
    next.run(_request).await
}

/// Length-leaking-but-content-constant comparison (length is not a secret).
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_whole_state_put_prunes_memberships_of_removed_accounts() {
        let kept = uuid::Uuid::new_v4();
        let removed = uuid::Uuid::new_v4();
        let groups = vec![
            ayane_proto::RbacGroup {
                id: uuid::Uuid::new_v4(),
                name: "mixed".to_owned(),
                grant: ayane_proto::GroupGrant::Auditor,
                members: vec![kept, removed],
            },
            ayane_proto::RbacGroup {
                id: uuid::Uuid::new_v4(),
                name: "all-gone".to_owned(),
                grant: ayane_proto::GroupGrant::User,
                members: vec![removed],
            },
        ];
        let live: std::collections::HashSet<Uuid> = [kept].into_iter().collect();
        let out = prune_group_memberships(groups, &live);
        assert_eq!(out[0].members, vec![kept], "the live member stays");
        assert!(
            out[1].members.is_empty(),
            "the removed member leaves every roster"
        );
        let state = ayane_proto::DesiredState {
            domains: vec![ayane_proto::MailDomain {
                name: "example.test".to_owned(),
                catch_all: None,
                enabled: true,
                dkim: None,
            }],
            accounts: vec![ayane_proto::Account {
                id: kept,
                address: ayane_proto::Address::parse("kept@example.test").expect("addr"),
                display_name: "Kept".to_owned(),
                quota_bytes: 0,
                role: ayane_proto::AccountRole::User,
                admin: false,
                totp: None,
                passkeys: Vec::new(),
                passkey_user_handle: None,
            }],
            aliases: Vec::new(),
            shared: Vec::new(),
            policy: Default::default(),
            audit: Default::default(),
            mcp: Default::default(),
            groups: out,
        };
        state.validate().expect("the pruned snapshot validates");
    }
}
