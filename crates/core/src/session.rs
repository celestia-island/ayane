//! Account sessions for the webmail surface.
//!
//! A session is a random bearer token minted after the mailbox password
//! verifies against the store's hash — or after a provider proved the
//! visitor's identity and that identity is linked to a mailbox. A
//! provider-minted session for an own-domain account starts **locked**
//! ([`Session::needs_mailbox_password`]): the provider said nothing about
//! the mailbox, so the password is proven once on the verify card before
//! any mail is read — and before any admin method runs: it is the
//! account's second factor for every privileged surface
//! ([`SessionStore::is_admin`]).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ayane_proto::Address;
use ayane_store::{password, totp, StateStore};

/// How long a login stays valid.
pub const SESSION_TTL: Duration = Duration::from_secs(12 * 3600);

/// Why a login failed.
#[derive(Debug, thiserror::Error)]
pub enum LoginError {
    /// The address does not exist or is disabled.
    #[error("unknown account")]
    UnknownAccount,
    /// The password did not verify.
    #[error("invalid credentials")]
    InvalidCredentials,
    /// The session's mailbox is not locked, so there is nothing to unlock.
    #[error("the mailbox is not locked")]
    NotLocked,
    /// The password verified, but the account carries a second factor
    /// and the caller offered no proof: a distinct outcome on purpose, so
    /// the panel asks for the factor instead of claiming the password was
    /// wrong. (That it does confirm the password is the two-stage
    /// protocol's inherent shape, shared with every mainstream
    /// implementer; the factor stage remains the gate.)
    ///
    /// `factors` is the account's ANNOUNCED factor set in its display
    /// order: `totp` when a TOTP secret is enrolled, `passkey` when at
    /// least one credential is (the chest posture — a passkey the account
    /// holds is a proof it may offer at this step, never an opening lane
    /// on the login page). Empty never leaves this function.
    #[error("a second factor is required")]
    FactorRequired {
        /// The account's announced factors in display order.
        factors: Vec<&'static str>,
    },
    /// The password verified but the CODE did not. A distinct internal
    /// variant so the panel keeps the card on the code box (the password
    /// is already proven; asking for it again would be the wrong next
    /// proof). The RPC surface answers it with the same prose as a
    /// credentials failure — the code path names the situation, the
    /// message must not.
    #[error("invalid totp code")]
    TotpInvalid,
}

/// The account's announced second-factor set in display order. TOTP
/// first (the older factor), passkey after it when the account holds at
/// least one credential. Empty = the account has no second factor.
fn announced_factors(account: Option<&ayane_proto::Account>) -> Vec<&'static str> {
    let mut out = Vec::new();
    if let Some(account) = account {
        if account.totp.is_some() {
            out.push("totp");
        }
        if !account.passkeys.is_empty() {
            out.push("passkey");
        }
    }
    out
}

/// Verify `code` against `factor` and move the factor's replay bound
/// forward under the store's lock; the accepted step comes back.
///
/// The wall clock is read here — the session layer's one spot that needs
/// it — so the store's TOTP math stays time-free and testable. A `None`
/// from the update means the factor moved or vanished between the load
/// above and this write (an enrolment teardown racing a sign-in): the
/// code is refused rather than accepted against a factor that is no
/// longer the one on file.
fn accept_totp(
    store: &dyn StateStore,
    address: &Address,
    factor: &ayane_proto::TotpFactor,
    code: &str,
) -> Result<u64, totp::TotpError> {
    let unix_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let now_step = totp::step_at(unix_secs);
    let accepted = totp::verify(&factor.secret, code, factor.last_step, now_step)?;
    let mut moved: Option<u64> = None;
    store
        .update(&mut |stored| {
            for account in &mut stored.desired.accounts {
                if account.address != *address {
                    continue;
                }
                let Some(live) = account.totp.as_mut() else {
                    continue;
                };
                if accepted > live.last_step {
                    live.last_step = accepted;
                    moved = Some(accepted);
                    return Ok(());
                }
            }
            moved = None;
            Err(ayane_store::StoreError::Rejected(
                "totp factor vanished or its step already moved".to_owned(),
            ))
        })
        .map_err(|_| totp::TotpError::Rejected)?;
    moved.ok_or(totp::TotpError::Rejected)
}

/// One live session.
#[derive(Debug, Clone)]
pub struct Session {
    /// The mailbox the token unlocks.
    pub address: Address,
    /// Display name from the desired state.
    pub display_name: String,
    /// The administrator flag as it stood when the session was minted
    /// (`true` for the admin-token override). A record, not the decision:
    /// authority is read live by [`SessionStore::is_admin`], which follows
    /// the account table and answers `false` while the session is locked.
    pub admin: bool,
    /// The mailbox password for the IMAP leg of this session (`None` for
    /// admin sessions). Lives in memory and in the 0600 sessions file
    /// only — never logged, never sent back to any client.
    pub password: Option<String>,
    /// Set while a provider-minted session still owes the mailbox password
    /// (an own-domain account without a cached credential): `password` is
    /// `None` and every mail method AND every admin method refuses with
    /// `Session.MailboxLocked` until [`SessionStore::unlock_mailbox`]
    /// verifies it once.
    pub needs_mailbox_password: bool,
    /// How this session was minted — see [`SessionOrigin`]. In-memory
    /// only (a restarted process re-authenticates from scratch).
    pub origin: SessionOrigin,
    /// When the session expires.
    pub expires: Instant,
}

impl Session {
    /// Whether mail must refuse this session until the mailbox is unlocked.
    #[must_use]
    pub fn mailbox_locked(&self) -> bool {
        self.needs_mailbox_password
    }
}

/// How a session was minted. Drives the two mail gates: a
/// provider-minted session owes the mailbox password; a passkey-minted
/// session does NOT (its credential could only have been enrolled by a
/// mailbox-proven session, and the assertion re-proves possession) yet
/// must never be mistaken for the admin-token override, which is the
/// one shape the `password: None` marker used to name.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SessionOrigin {
    /// `mint_provider` — a foreign identity; owes the mailbox password.
    Provider,
    /// `login_passkey` — proven by enrollment + assertion.
    Passkey,
    /// `admin_login` — the admin-token override session.
    AdminToken,
    /// `session.login` — the password proved the mailbox. Also the
    /// fallback when a persisted record predates the field.
    #[serde(other)]
    #[default]
    Password,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PersistedSession {
    address: Address,
    display_name: String,
    admin: bool,
    #[serde(default)]
    password: Option<String>,
    /// Absent on files written before provider sign-in: never locked.
    #[serde(default)]
    needs_mailbox_password: bool,
    /// Absent on files written before the passkey login existed.
    #[serde(default)]
    origin: SessionOrigin,
    /// Seconds remaining at save time; re-armed as an absolute instant
    /// on load.
    expires_in: u64,
}

/// In-memory token → session map, mirrored to a 0600 JSON file so a
/// control-plane restart does not log every browser out (the file carries
/// the mailbox password for the IMAP leg — same sensitivity tier as the
/// session itself, never leaves the state dir).
#[derive(Default)]
pub struct SessionStore {
    inner: Mutex<HashMap<String, Session>>,
    persistence: Option<PathBuf>,
}

impl SessionStore {
    /// An in-memory-only store (tests).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A store that mirrors sessions to `path` (created 0600).
    #[must_use]
    pub fn with_persistence(path: PathBuf) -> Self {
        let store = Self {
            persistence: Some(path),
            ..Self::default()
        };
        store.load_persisted();
        store
    }

    fn load_persisted(&self) {
        let Some(path) = &self.persistence else {
            return;
        };
        let Ok(raw) = std::fs::read_to_string(path) else {
            return;
        };
        let Ok(map) = serde_json::from_str::<HashMap<String, PersistedSession>>(&raw) else {
            return;
        };
        let now = Instant::now();
        let mut inner = self.inner.lock().expect("sessions mutex");
        for (token, record) in map {
            let Some(expires) = now.checked_add(Duration::from_secs(record.expires_in)) else {
                continue;
            };
            if expires <= now {
                continue;
            }
            inner.insert(
                token,
                Session {
                    address: record.address,
                    display_name: record.display_name,
                    admin: record.admin,
                    password: record.password,
                    needs_mailbox_password: record.needs_mailbox_password,
                    origin: record.origin,
                    expires,
                },
            );
        }
    }

    fn persist(&self) {
        let Some(path) = &self.persistence else {
            return;
        };
        let inner = self.inner.lock().expect("sessions mutex");
        let now = Instant::now();
        let map: HashMap<String, PersistedSession> = inner
            .iter()
            .filter(|(_, s)| s.expires > now)
            .map(|(token, s)| {
                (
                    token.clone(),
                    PersistedSession {
                        address: s.address.clone(),
                        display_name: s.display_name.clone(),
                        admin: s.admin,
                        password: s.password.clone(),
                        needs_mailbox_password: s.needs_mailbox_password,
                        origin: s.origin,
                        expires_in: s.expires.duration_since(now).as_secs(),
                    },
                )
            })
            .collect();
        if let Ok(json) = serde_json::to_string(&map) {
            let _ = std::fs::write(path, json);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
            }
        }
    }

    /// Verify mailbox credentials and mint a session token.
    ///
    /// `totp_code` is the authenticator's six digits when the account has
    /// enrolled a TOTP factor (an account without one ignores it). The
    /// factor's `last_step` moves up under the store's lock on acceptance,
    /// so one code can never sign in twice.
    ///
    /// # Errors
    ///
    /// [`LoginError::UnknownAccount`] when the address has no account,
    /// [`LoginError::InvalidCredentials`] when the password does not match,
    /// [`LoginError::FactorRequired`] when the password matches but the
    /// account has a factor and no proof was offered; `factors` names the
    /// account's announced set (totp / passkey). A `totp_code` offered for
    /// a passkey-only account is deliberately NOT ignored: the code is no
    /// proof there, and the ceremony stays the only way through.
    pub fn login(
        &self,
        store: &dyn StateStore,
        address_raw: &str,
        password_raw: &str,
        totp_code: Option<&str>,
    ) -> Result<(String, Session), LoginError> {
        // A bare local part ("test") resolves against the hosted domains
        // when exactly one account matches — the common single-domain case
        // users naturally type.
        let address = match Address::parse(address_raw) {
            Ok(address) => address,
            Err(_) => resolve_bare_local(store, address_raw).ok_or(LoginError::UnknownAccount)?,
        };
        let stored = store.load().map_err(|_| LoginError::UnknownAccount)?;
        let hash = stored
            .password_hash(&address)
            .ok_or(LoginError::UnknownAccount)?;
        password::verify_password(password_raw, hash)
            .map_err(|_| LoginError::InvalidCredentials)?;
        let account = stored
            .desired
            .accounts
            .iter()
            .find(|account| account.address == address);
        // The second factor is checked BEFORE anything mintable leaves this
        // function: a session without its factor proven is never born.
        //
        // The announced set is the account's own: TOTP when a secret is
        // enrolled, passkey when at least one credential is. A passkey
        // proves the SAME account through the address-scoped ceremony
        // (`session.passkeyBegin {address}` → `session.passkeyLogin`),
        // so a session minted that way is complete here — the password
        // stage already proved and the ceremony the second proof.
        //
        // MUT:passkey-not-bypassable — a TOTP code is a proof ONLY when the
        // account actually holds a TOTP factor. A passkey-only account that
        // is handed a code must NOT be minted on the password arm (anyone
        // with the password could then stuff a fake code and skip the
        // ceremony); the only way through is the ceremony itself.
        let totp_factor = account.and_then(|account| account.totp.as_ref());
        match (totp_factor, totp_code) {
            // TOTP enrolled and the code offered: verify it.
            (Some(factor), Some(code)) => {
                accept_totp(store, &address, factor, code).map_err(|_| LoginError::TotpInvalid)?;
            }
            // TOTP enrolled, no code: ask for a factor.
            (Some(_), None) => {
                return Err(LoginError::FactorRequired {
                    factors: announced_factors(account),
                });
            }
            // No TOTP but a passkey: the password arm never mints here —
            // the ceremony is the only second proof.
            (None, _) if account.is_some_and(|a| !a.passkeys.is_empty()) => {
                return Err(LoginError::FactorRequired {
                    factors: announced_factors(account),
                });
            }
            // No second factor at all.
            _ => {}
        }
        let display_name = account
            .map(|account| account.display_name.clone())
            .unwrap_or_default();
        // Admin authority is an ACCOUNT property (the admin-token escape
        // hatch aside): an admin account's ordinary login already carries
        // the admin session, so the webmail never asks for a second
        // credential.
        // The ROLE is the source of truth; the mirror is never consulted.
        let admin = account.is_some_and(|account| account.role == ayane_proto::AccountRole::Admin);
        self.mint(
            address,
            display_name,
            admin,
            Some(password_raw.to_owned()),
            false,
            SessionOrigin::Password,
        )
    }

    /// Mint a session after a provider proved the visitor's identity.
    ///
    /// `cached_credential` is what the account opens its mailbox with when
    /// the server holds one (a forwarding-node account, see
    /// [`ayane_store::StoredState::cached_credential`]): such a session is
    /// complete at once — a user never re-enters the password of an
    /// already-registered foreign mailbox. `None` means an own-domain
    /// account: the session starts locked and the SPA asks for the mailbox
    /// password once ([`Self::unlock_mailbox`]).
    ///
    /// # Errors
    ///
    /// [`LoginError::InvalidCredentials`] when the token entropy fails.
    pub fn mint_provider(
        &self,
        address: Address,
        display_name: String,
        admin: bool,
        cached_credential: Option<String>,
        passwordless: bool,
    ) -> Result<(String, Session), LoginError> {
        // The lock exists to ask for the mailbox password ONCE (the
        // provider proved the identity, not the mailbox). A PASSWORDLESS
        // mailbox has no password to ask for (2026-12-02 ruling: human
        // mailboxes are reached only through the federated sign-in), so
        // there is nothing the unlock card could accept — it mints
        // unlocked. MUT:passwordless-locks-forever — locking here would
        // strand every such session on a card that can never clear.
        let locked = cached_credential.is_none() && !passwordless;
        self.mint(
            address,
            display_name,
            admin,
            cached_credential,
            locked,
            SessionOrigin::Provider,
        )
    }

    /// Prove the mailbox password of a locked session and unlock it.
    ///
    /// The password is verified against the hash of the SESSION's own
    /// address — the one mailbox this method can be asked about, since it
    /// is given no address (the server never keeps the plaintext) — then
    /// sets the session's password and clears the lock for the rest of
    /// the session's lifetime. A password that belongs to any other
    /// mailbox fails that verification exactly as a wrong one does.
    ///
    /// # Errors
    ///
    /// [`LoginError::NotLocked`] when the session owes no password,
    /// [`LoginError::InvalidCredentials`] when the token is unknown,
    /// expired, or the password does not match,
    /// [`LoginError::TotpInvalid`] when the TOTP code does not verify,
    /// [`LoginError::FactorRequired`] when the account carries a second
    /// factor the typed path cannot prove (a passkey-only account, or a
    /// TOTP account whose code was not offered).
    pub fn unlock_mailbox(
        &self,
        store: &dyn StateStore,
        token: &str,
        password_raw: &str,
        totp_code: Option<&str>,
    ) -> Result<Session, LoginError> {
        let session = {
            let mut inner = self.inner.lock().expect("sessions mutex");
            inner.retain(|_, session| session.expires > Instant::now());
            inner
                .get(token)
                .cloned()
                .ok_or(LoginError::InvalidCredentials)?
        };
        if !session.needs_mailbox_password {
            return Err(LoginError::NotLocked);
        }
        let stored = store.load().map_err(|_| LoginError::UnknownAccount)?;
        let hash = stored
            .password_hash(&session.address)
            .ok_or(LoginError::UnknownAccount)?;
        password::verify_password(password_raw, hash)
            .map_err(|_| LoginError::InvalidCredentials)?;
        // The provider path proves the identity first and the mailbox
        // second; a TOTP factor rides the second stage, so a locked
        // session whose account carries one still owes the six digits
        // before the lock clears.
        let account = stored
            .desired
            .accounts
            .iter()
            .find(|account| account.address == session.address);
        // MUT:unlock-passkey-only-refuses — the hole three parallel
        // reviewers found: the gate demanded a code for ANY non-empty
        // factor set but verified it only when a TOTP secret existed, so a
        // passkey-only account's lock cleared on `totp_code: "000000"`.
        // A passkey is NOT provable on the unlock card — the ceremony is
        // the account page's — so an account whose only second factor is a
        // passkey cannot be unlocked with a typed code at all: the refusal
        // stands and the lock survives.
        let totp_factor = account.and_then(|account| account.totp.as_ref());
        match totp_factor {
            Some(factor) => {
                let code = totp_code.ok_or(LoginError::FactorRequired {
                    factors: announced_factors(account),
                })?;
                accept_totp(store, &session.address, factor, code)
                    .map_err(|_| LoginError::TotpInvalid)?;
            }
            None if account.is_some_and(|a| !a.passkeys.is_empty()) => {
                return Err(LoginError::FactorRequired {
                    factors: announced_factors(account),
                });
            }
            None => {}
        }
        // MUT:unlock-verify-then-clear — the lock clears only after the
        // hash verified; a wrong password leaves the session locked.
        let mut inner = self.inner.lock().expect("sessions mutex");
        let session = inner.get_mut(token).ok_or(LoginError::InvalidCredentials)?;
        session.password = Some(password_raw.to_owned());
        session.needs_mailbox_password = false;
        let unlocked = session.clone();
        drop(inner);
        self.persist();
        Ok(unlocked)
    }

    /// Mint a session after a passkey assertion proved possession of a
    /// credential enrolled on the account. No password and no TOTP code
    /// cross this path: the assertion IS the factor (credential
    /// possession plus user verification at the authenticator), which is
    /// what makes a passkey a full sign-in rather than a second factor —
    /// an account with both a TOTP and a passkey may sign in either way.
    ///
    /// # Errors
    ///
    /// [`LoginError::UnknownAccount`] when the credential's owner is not a
    /// hosted account, or the token entropy fails.
    pub fn login_passkey(
        &self,
        store: &dyn StateStore,
        address: Address,
    ) -> Result<(String, Session), LoginError> {
        let stored = store.load().map_err(|_| LoginError::UnknownAccount)?;
        let account = stored
            .desired
            .accounts
            .iter()
            .find(|account| account.address == address)
            .ok_or(LoginError::UnknownAccount)?;
        let display_name = account.display_name.clone();
        let admin = account.role == ayane_proto::AccountRole::Admin;
        self.mint(
            address,
            display_name,
            admin,
            Some(String::new()),
            false,
            SessionOrigin::Passkey,
        )
    }

    /// Mint an admin session after the admin token matched.
    ///
    /// # Errors
    ///
    /// [`LoginError::InvalidCredentials`] when the token does not match.
    pub fn admin_login(
        &self,
        expected_admin_token: Option<&str>,
        presented: &str,
    ) -> Result<(String, Session), LoginError> {
        let expected = expected_admin_token.ok_or(LoginError::InvalidCredentials)?;
        if !constant_time_eq(presented.as_bytes(), expected.as_bytes()) {
            return Err(LoginError::InvalidCredentials);
        }
        self.mint(
            Address::parse("admin@localhost").map_err(|_| LoginError::UnknownAccount)?,
            "Administrator".to_owned(),
            true,
            None,
            false,
            SessionOrigin::AdminToken,
        )
    }

    /// Resolve a token to a live session (re-arming nothing).
    ///
    /// # Errors
    ///
    /// [`LoginError::InvalidCredentials`] when the token is unknown or
    /// expired.
    pub fn resolve(&self, token: &str) -> Result<Session, LoginError> {
        let mut inner = self.inner.lock().expect("sessions mutex");
        inner.retain(|_, session| session.expires > Instant::now());
        inner
            .get(token)
            .cloned()
            .ok_or(LoginError::InvalidCredentials)
    }

    /// Whether the session holds admin authority RIGHT NOW.
    ///
    /// Admin is an account property, not a login-time snapshot: flipping an
    /// account's flag must take effect for sessions already open (and
    /// revoking it must bite immediately). Sessions minted by the admin
    /// token override keep their grant (there is no account behind them).
    ///
    /// A locked session holds none of it. The mailbox password is the
    /// account's second factor for every privileged surface, exactly as it
    /// is for the mailbox: until [`Self::unlock_mailbox`] proves it, the
    /// provider's word settles who the visitor is and nothing about what
    /// they may administer. The gate that needs to say WHY answers
    /// `Session.MailboxLocked` itself (`rpc::require_admin`); this
    /// predicate is the one every other reader of the flag shares.
    #[must_use]
    pub fn is_admin(&self, store: &dyn StateStore, session: &Session) -> bool {
        self.authority(store, session) == ayane_proto::Authority::Admin
    }

    /// The authority the session holds RIGHT NOW, computed live from the
    /// account's role and its configured group memberships — a role flip
    /// or a group edit bites sessions that are already open. The ladder is
    /// [`ayane_proto::Authority`]: a management READ channel opens at
    /// [`Authority::Auditor`], a WRITE channel at [`Authority::Admin`]
    /// (the graded gate is `rpc::require_authority`).
    ///
    /// Admin is deliberately NOT group-grantable: groups lift a member up
    /// to read-only at most, so the bootstrap question "who may
    /// administer" stays answerable from the account's own role (and the
    /// admin token override stays the break-glass path).
    ///
    /// A locked session holds none of it (see [`Self::is_admin`], whose
    /// predicate this computes); a session whose account has vanished
    /// from the live table holds none either.
    #[must_use]
    pub fn authority(&self, store: &dyn StateStore, session: &Session) -> ayane_proto::Authority {
        use ayane_proto::Authority;
        // MUT:locked-no-admin — checked first, before the token-override
        // shortcut and before the live table: a locked session is never an
        // admin, whatever either would say.
        if session.needs_mailbox_password {
            return Authority::User;
        }
        // The token-override session, by ORIGIN — the break-glass mint
        // (`admin_login`) is the only one that carries
        // [`SessionOrigin::AdminToken`], and it must answer Admin even
        // when `store.load()` fails (there is no `admin@localhost`
        // account for the live table to find). The mint-time `admin`
        // bool is deliberately NOT consulted for any other origin: a
        // claimed (provider) session on a passwordless mailbox mints
        // unlocked with no password either, and a PRE-#52 persisted
        // record carries NO origin field at all (serde default =
        // Password) — if such a record could reach this shortcut, a
        // mint-time `admin: true` would outrank the live table for one
        // persistence TTL (review round 1's S3). Every other origin
        // answers from the live check, exactly as a passkey session's
        // does.
        if session.origin == SessionOrigin::AdminToken {
            return Authority::Admin;
        }
        store
            .load()
            .ok()
            .and_then(|stored| {
                stored
                    .desired
                    .accounts
                    .iter()
                    .find(|account| account.address == session.address)
                    .map(|account| {
                        // The baseline role, lifted by the best group that
                        // carries the account. Groups grant up to read-only;
                        // the top of the ladder is role-only.
                        let mut level = Authority::from(account.role);
                        for group in &stored.desired.groups {
                            if group.members.contains(&account.id) {
                                level = level.max(Authority::from(group.grant));
                            }
                        }
                        level
                    })
            })
            .unwrap_or(Authority::User)
    }

    /// Drop a session.
    pub fn logout(&self, token: &str) {
        self.inner.lock().expect("sessions mutex").remove(token);
    }

    fn mint(
        &self,
        address: Address,
        display_name: String,
        admin: bool,
        password: Option<String>,
        needs_mailbox_password: bool,
        origin: SessionOrigin,
    ) -> Result<(String, Session), LoginError> {
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).map_err(|_| LoginError::InvalidCredentials)?;
        let token = raw.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let session = Session {
            address,
            display_name,
            admin,
            password,
            needs_mailbox_password,
            origin,
            expires: Instant::now() + SESSION_TTL,
        };
        self.inner
            .lock()
            .expect("sessions mutex")
            .insert(token.clone(), session.clone());
        drop(self.inner.lock().expect("sessions mutex"));
        self.persist();
        Ok((token, session))
    }
}

/// Length-leaking-but-content-constant comparison.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

/// Resolve a bare local part ("test") to the single hosted account with
/// that local part; ambiguous (multiple domains) or unknown → `None`.
#[must_use]
fn resolve_bare_local(store: &dyn StateStore, raw: &str) -> Option<Address> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() || lower.contains('@') {
        return None;
    }
    let stored = store.load().ok()?;
    let mut matches: Vec<Address> = stored
        .desired
        .accounts
        .iter()
        .map(|account| account.address.clone())
        .filter(|address| address.local() == lower)
        .collect();
    matches.sort();
    matches.dedup();
    if matches.len() == 1 {
        matches.pop()
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ayane_proto::{Account, DesiredState, MailDomain};
    use ayane_store::{RedbStateStore, StoredState};
    use std::collections::HashMap;

    /// A passkey sign-in mints the session for the credential's owner —
    /// display name and admin flag ride the account, no password is
    /// involved — and an unknown owner is refused.
    #[test]
    fn passkey_login_mints_for_the_credential_owner() {
        let store = store_with(&["ops@example.test"]);
        let sessions = SessionStore::new();
        let address = Address::parse("ops@example.test").expect("addr");
        let minted = sessions.login_passkey(&store, address.clone());
        let (token, session) = minted.expect("minted");
        assert_eq!(session.address, address);
        assert_eq!(session.display_name, "T");
        assert!(!session.admin);
        // The token is a live session, resolvable through the store.
        assert!(sessions.resolve(&token).is_ok());

        let stranger = Address::parse("ghost@example.test").expect("addr");
        assert!(matches!(
            sessions.login_passkey(&store, stranger),
            Err(LoginError::UnknownAccount)
        ));
    }

    fn store_with(addresses: &[&str]) -> RedbStateStore {
        let dir = std::env::temp_dir().join(format!("ayane-session-{}", uuid::Uuid::new_v4()));
        let store = RedbStateStore::open(dir.join("state.redb")).expect("open");
        let mut hashes = HashMap::new();
        let accounts: Vec<Account> = addresses
            .iter()
            .map(|raw| {
                let address = Address::parse(raw).expect("addr");
                hashes.insert(address.to_string(), "{SHA512-CRYPT}x".to_owned());
                Account {
                    id: uuid::Uuid::new_v4(),
                    address,
                    display_name: "T".to_owned(),
                    quota_bytes: 0,
                    totp: None,
                    passkeys: Vec::new(),
                    role: ayane_proto::AccountRole::User,
                    admin: false,
                    passkey_user_handle: None,
                }
            })
            .collect();
        let stored = StoredState {
            desired: DesiredState {
                domains: vec![MailDomain {
                    name: "example.test".to_owned(),
                    catch_all: None,
                    enabled: true,
                    dkim: None,
                }],
                accounts,
                ..Default::default()
            },
            password_hashes: hashes,
            external_identities: Vec::new(),
        };
        store.save(&stored).expect("save");
        store
    }

    /// A store whose one account has a REAL hash, so a password verifies.
    fn store_with_password(address: &str, password: &str) -> RedbStateStore {
        let dir = std::env::temp_dir().join(format!("ayane-session-{}", uuid::Uuid::new_v4()));
        let store = RedbStateStore::open(dir.join("state.redb")).expect("open");
        let address = Address::parse(address).expect("addr");
        let stored = StoredState {
            desired: DesiredState {
                domains: vec![MailDomain {
                    name: "example.test".to_owned(),
                    catch_all: None,
                    enabled: true,
                    dkim: None,
                }],
                accounts: vec![Account {
                    id: uuid::Uuid::new_v4(),
                    address: address.clone(),
                    display_name: "Test".to_owned(),
                    quota_bytes: 0,
                    totp: None,
                    passkeys: Vec::new(),
                    role: ayane_proto::AccountRole::User,
                    admin: false,
                    passkey_user_handle: None,
                }],
                ..Default::default()
            },
            password_hashes: HashMap::from([(
                address.to_string(),
                password::hash_password(password).expect("hash"),
            )]),
            external_identities: Vec::new(),
        };
        store.save(&stored).expect("save");
        store
    }

    #[test]
    fn bare_local_resolves_to_the_single_match() {
        let store = store_with(&["test@example.test", "ops@example.test"]);
        let sessions = SessionStore::new();
        let resolved = resolve_bare_local(&store, "test");
        assert_eq!(
            resolved.map(|a| a.to_string()),
            Some("test@example.test".to_owned())
        );
        let _ = sessions;
    }

    #[test]
    fn bare_local_across_two_domains_is_ambiguous() {
        use ayane_proto::MailDomain as Domain;
        let dir = std::env::temp_dir().join(format!("ayane-session-{}", uuid::Uuid::new_v4()));
        let store = RedbStateStore::open(dir.join("state.redb")).expect("open");
        let mk = |raw: &str| Account {
            id: uuid::Uuid::new_v4(),
            address: Address::parse(raw).expect("addr"),
            display_name: "T".to_owned(),
            quota_bytes: 0,
            totp: None,
            passkeys: Vec::new(),
            role: ayane_proto::AccountRole::User,
            admin: false,
            passkey_user_handle: None,
        };
        let stored = StoredState {
            desired: DesiredState {
                domains: vec![
                    Domain {
                        name: "a.test".to_owned(),
                        catch_all: None,
                        enabled: true,
                        dkim: None,
                    },
                    Domain {
                        name: "b.test".to_owned(),
                        catch_all: None,
                        enabled: true,
                        dkim: None,
                    },
                ],
                accounts: vec![mk("test@a.test"), mk("test@b.test")],
                ..Default::default()
            },
            password_hashes: HashMap::new(),
            external_identities: Vec::new(),
        };
        store.save(&stored).expect("save");
        assert!(resolve_bare_local(&store, "test").is_none());
    }

    #[test]
    fn full_addresses_never_hit_the_resolution_path() {
        let store = store_with(&["test@example.test"]);
        assert!(resolve_bare_local(&store, "test@example.test").is_none());
        assert!(resolve_bare_local(&store, "").is_none());
    }

    #[test]
    fn a_provider_session_without_a_credential_starts_locked() {
        let _store = store_with_password("test@example.test", "correct-horse-battery");
        let sessions = SessionStore::new();
        let (token, session) = sessions
            .mint_provider(
                Address::parse("test@example.test").expect("addr"),
                "Test".to_owned(),
                false,
                None,
                false,
            )
            .expect("mint");
        // MUT:provider-session-locked — the provider proved the identity,
        // not the mailbox: the password is owed and mail must refuse.
        assert!(session.needs_mailbox_password);
        assert!(session.mailbox_locked());
        assert!(session.password.is_none());
        let _ = token;
    }

    #[test]
    fn a_cached_credential_mints_an_unlocked_session() {
        // The forwarding-node shape: the server holds the credential, so
        // the user is never asked for the password again.
        let sessions = SessionStore::new();
        let (_, session) = sessions
            .mint_provider(
                Address::parse("node@example.test").expect("addr"),
                "Node".to_owned(),
                false,
                Some("cached-credential".to_owned()),
                false,
            )
            .expect("mint");
        assert!(!session.needs_mailbox_password);
        assert_eq!(session.password.as_deref(), Some("cached-credential"));
    }

    #[test]
    fn unlock_refuses_a_wrong_password_and_clears_the_lock_on_the_right_one() {
        let store = store_with_password("test@example.test", "correct-horse-battery");
        let sessions = SessionStore::new();
        let (token, _) = sessions
            .mint_provider(
                Address::parse("test@example.test").expect("addr"),
                "Test".to_owned(),
                false,
                None,
                false,
            )
            .expect("mint");
        // MUT:unlock-wrong-password — a wrong password never unlocks.
        assert!(matches!(
            sessions.unlock_mailbox(&store, &token, "wrong", None),
            Err(LoginError::InvalidCredentials)
        ));
        let still = sessions.resolve(&token).expect("live");
        assert!(still.needs_mailbox_password);
        assert!(still.password.is_none());
        // An unknown token is refused the same way.
        assert!(matches!(
            sessions.unlock_mailbox(&store, "no-such-token", "correct-horse-battery", None),
            Err(LoginError::InvalidCredentials)
        ));
        sessions
            .unlock_mailbox(&store, &token, "correct-horse-battery", None)
            .expect("unlock");
        let unlocked = sessions.resolve(&token).expect("live");
        assert!(!unlocked.needs_mailbox_password);
        assert_eq!(unlocked.password.as_deref(), Some("correct-horse-battery"));
        // Unlocked, there is nothing left to unlock.
        assert!(matches!(
            sessions.unlock_mailbox(&store, &token, "correct-horse-battery", None),
            Err(LoginError::NotLocked)
        ));
    }

    #[test]
    fn the_lock_survives_the_persisted_file() {
        let dir = std::env::temp_dir().join(format!("ayane-session-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("sessions.json");
        let (token, _) = SessionStore::with_persistence(path.clone())
            .mint_provider(
                Address::parse("test@example.test").expect("addr"),
                "Test".to_owned(),
                false,
                None,
                false,
            )
            .expect("mint");
        let reloaded = SessionStore::with_persistence(path.clone());
        let session = reloaded.resolve(&token).expect("restored");
        assert!(session.needs_mailbox_password);
        // A file written before the flag existed reads as unlocked.
        std::fs::write(
            &path,
            serde_json::json!({
                "t": { "address": "test@example.test", "display_name": "T", "admin": false,
                       "password": "p", "expires_in": 600 }
            })
            .to_string(),
        )
        .expect("legacy file");
        let legacy = SessionStore::with_persistence(path);
        assert!(!legacy.resolve("t").expect("legacy").needs_mailbox_password);
    }

    #[test]
    fn a_locked_provider_session_earns_admin_only_through_the_live_table() {
        let store = store_with_password("boss@example.test", "correct-horse-battery");
        let mut stored = store.load().expect("load");
        // The ROLE is the source of truth (the bool is its mirror); a
        // grant seeded through the mirror alone would not lift anyone.
        stored.desired.accounts[0].role = ayane_proto::AccountRole::Admin;
        stored.desired.accounts[0].admin = true;
        store.save(&stored).expect("save");
        let sessions = SessionStore::new();
        let (token, locked) = sessions
            .mint_provider(
                Address::parse("boss@example.test").expect("addr"),
                "Boss".to_owned(),
                true,
                None,
                false,
            )
            .expect("mint");
        // MUT:locked-no-admin — the account is an admin and the mint was
        // told so, and it settles nothing: while the mailbox password is
        // owed the session holds NO admin authority.
        assert!(!sessions.is_admin(&store, &locked));
        sessions
            .unlock_mailbox(&store, &token, "correct-horse-battery", None)
            .expect("unlock");
        let unlocked = sessions.resolve(&token).expect("live");
        assert!(sessions.is_admin(&store, &unlocked));
        // MUT:locked-admin-live — it is not a token-override session: the
        // grant is read from the live table, so withdrawing it bites at once.
        // The ROLE carries the grant (the bool is its mirror).
        stored.desired.accounts[0].role = ayane_proto::AccountRole::User;
        stored.desired.accounts[0].admin = false;
        store.save(&stored).expect("save");
        assert!(!sessions.is_admin(&store, &unlocked));
        // Granting it back is read the same way.
        stored.desired.accounts[0].role = ayane_proto::AccountRole::Admin;
        stored.desired.accounts[0].admin = true;
        store.save(&stored).expect("save");
        assert!(sessions.is_admin(&store, &unlocked));
    }

    /// A store whose one account has a real hash AND an enrolled TOTP
    /// factor with the given secret (last_step 0 — nothing accepted yet).
    fn store_with_totp(address: &str, password: &str, secret: &str) -> RedbStateStore {
        let dir = std::env::temp_dir().join(format!("ayane-session-{}", uuid::Uuid::new_v4()));
        let store = RedbStateStore::open(dir.join("state.redb")).expect("open");
        let address = Address::parse(address).expect("addr");
        let stored = StoredState {
            desired: DesiredState {
                domains: vec![MailDomain {
                    name: "example.test".to_owned(),
                    catch_all: None,
                    enabled: true,
                    dkim: None,
                }],
                accounts: vec![Account {
                    id: uuid::Uuid::new_v4(),
                    address: address.clone(),
                    display_name: "Test".to_owned(),
                    quota_bytes: 0,
                    totp: Some(ayane_proto::TotpFactor {
                        secret: secret.to_owned(),
                        last_step: 0,
                    }),
                    role: ayane_proto::AccountRole::User,
                    admin: false,
                    passkey_user_handle: None,
                    passkeys: Vec::new(),
                }],
                ..Default::default()
            },
            password_hashes: HashMap::from([(
                address.to_string(),
                password::hash_password(password).expect("hash"),
            )]),
            external_identities: Vec::new(),
        };
        store.save(&stored).expect("save");
        store
    }

    /// A store whose account holds the password and ONE passkey row (no
    /// TOTP): the shape a chest-style enrollee has.
    fn store_with_passkey(address: &str, password: &str) -> RedbStateStore {
        let dir = std::env::temp_dir().join(format!("ayane-session-{}", uuid::Uuid::new_v4()));
        let store = RedbStateStore::open(dir.join("state.redb")).expect("open");
        let address = Address::parse(address).expect("addr");
        let stored = StoredState {
            desired: DesiredState {
                domains: vec![MailDomain {
                    name: "example.test".to_owned(),
                    catch_all: None,
                    enabled: true,
                    dkim: None,
                }],
                accounts: vec![Account {
                    id: uuid::Uuid::new_v4(),
                    address: address.clone(),
                    display_name: "Test".to_owned(),
                    quota_bytes: 0,
                    totp: None,
                    role: ayane_proto::AccountRole::User,
                    admin: false,
                    passkey_user_handle: Some("dGVzdC1oYW5kbGU".to_owned()),
                    passkeys: vec![ayane_proto::PasskeyCredential {
                        id: "dGVzdC1jcmVk".to_owned(),
                        public_key_cose: "AQID".to_owned(),
                        sign_counter: 0,
                        name: "Test key".to_owned(),
                        created_at: 0,
                        transports: Vec::new(),
                    }],
                }],
                ..Default::default()
            },
            password_hashes: HashMap::from([(
                address.to_string(),
                password::hash_password(password).expect("hash"),
            )]),
            external_identities: Vec::new(),
        };
        store.save(&stored).expect("save");
        store
    }

    #[test]
    fn a_passkey_is_announced_as_a_second_factor() {
        // MUT:announced-factors — the account's passkey row makes the
        // password login stop for a factor and NAME passkey in the set;
        // the panel may then run the address-scoped ceremony. A login
        // that hardcoded `["totp"]` (the pre-announcement shape) reddens
        // this.
        let store = store_with_passkey("test@example.test", "correct-horse-battery");
        let sessions = SessionStore::new();
        let err = sessions
            .login(&store, "test@example.test", "correct-horse-battery", None)
            .expect_err("no session without the factor");
        assert!(
            matches!(err, LoginError::FactorRequired { ref factors } if factors.as_slice() == ["passkey"]),
            "{err:?}"
        );
    }

    #[test]
    fn totp_and_passkey_are_announced_in_display_order() {
        // Both enrolled: totp first (the older factor), passkey after.
        let secret = totp::generate_secret().expect("entropy");
        let store = store_with_totp("test@example.test", "correct-horse-battery", &secret);
        let mut stored = store.load().expect("load");
        stored.desired.accounts[0].passkeys = vec![ayane_proto::PasskeyCredential {
            id: "dGVzdC1jcmVk".to_owned(),
            public_key_cose: "AQID".to_owned(),
            sign_counter: 0,
            name: "Test key".to_owned(),
            created_at: 0,
            transports: Vec::new(),
        }];
        store.save(&stored).expect("save");
        let sessions = SessionStore::new();
        let err = sessions
            .login(&store, "test@example.test", "correct-horse-battery", None)
            .expect_err("no session without the factor");
        assert!(
            matches!(err, LoginError::FactorRequired { ref factors } if factors.as_slice() == ["totp", "passkey"]),
            "{err:?}"
        );
    }

    #[test]
    fn a_passkey_only_account_cannot_be_bypassed_with_a_totp_code() {
        // MUT:passkey-not-bypassable — a code offered for a TOTP-less
        // account is NOT a proof: the session is not minted on the password
        // arm, the factor is still asked for, and the ceremony remains the
        // only way through.
        let store = store_with_passkey("test@example.test", "correct-horse-battery");
        let sessions = SessionStore::new();
        let err = sessions
            .login(
                &store,
                "test@example.test",
                "correct-horse-battery",
                Some("123456"),
            )
            .expect_err("a fake code must not skip the ceremony");
        assert!(
            matches!(err, LoginError::FactorRequired { ref factors } if factors.as_slice() == ["passkey"]),
            "{err:?}"
        );
    }

    #[test]
    fn a_totp_account_unlock_without_any_code_refuses_and_the_lock_survives() {
        // MUT:unlock-totp-none-branch — R3-B's M10-a2: wrapping the code in
        // `if let Some` (no else) survived every suite, because every test
        // passed Some(code). Deleting the refusal lets a TOTP account clear
        // its lock with NO proof at all — the same class as the S0, one
        // factor over.
        let secret = totp::generate_secret().expect("entropy");
        let store = store_with_totp("test@example.test", "correct-horse-battery", &secret);
        let sessions = SessionStore::new();
        let address = Address::parse("test@example.test").expect("addr");
        let (token, session) = sessions
            .mint_provider(address, "Test".to_owned(), false, None, false)
            .expect("a locked provider session");
        assert!(session.needs_mailbox_password);
        let err = sessions
            .unlock_mailbox(&store, &token, "correct-horse-battery", None)
            .expect_err("no code, no unlock");
        assert!(
            matches!(err, LoginError::FactorRequired { ref factors } if factors.as_slice() == ["totp"]),
            "{err:?}"
        );
        let session = sessions.resolve(&token).expect("the session survives");
        assert!(
            session.needs_mailbox_password,
            "the lock survives the refusal"
        );
    }

    #[test]
    fn a_passkey_session_is_unlocked_by_design_even_for_a_totp_account() {
        // MUT:ceremony-supersedes-totp — deliberate family design, now
        // pinned: `login_passkey` mints UNLOCKED for every account shape
        // (a passkey credential can only be enrolled through a
        // mailbox-proven session, so the ceremony IS a full second proof —
        // chest's posture: "the ceremony is the second-factor proof, never
        // step-up"). Taking the ceremony on the card therefore drops a
        // TOTP demand BY DESIGN, not by accident. The pin holds the
        // invariant so a future change that re-locks passkey sessions
        // surfaces as a named failure.
        let secret = totp::generate_secret().expect("entropy");
        let store = store_with_totp("test@example.test", "correct-horse-battery", &secret);
        let mut stored = store.load().expect("load");
        stored.desired.accounts[0].passkeys = vec![ayane_proto::PasskeyCredential {
            id: "dGVzdC1jcmVk".to_owned(),
            public_key_cose: "AQID".to_owned(),
            sign_counter: 0,
            name: "Test key".to_owned(),
            created_at: 0,
            transports: Vec::new(),
        }];
        store.save(&stored).expect("save");
        let sessions = SessionStore::new();
        let address = Address::parse("test@example.test").expect("addr");
        let (_token, session) = sessions
            .login_passkey(&store, address)
            .expect("the ceremony mints");
        assert!(!session.needs_mailbox_password, "unlocked by design");
        assert!(matches!(session.origin, SessionOrigin::Passkey));
    }

    #[test]
    fn a_wrong_code_never_clears_a_totp_accounts_lock() {
        // MUT:unlock-totp-arm — R3-B's M3: turning the arm's `?` into
        // `let _ =` survived every suite, because no test ever called
        // unlock_mailbox with a TOTP-enrolled account. The lock is what
        // this asserts: a wrong code refuses AND the session still owes
        // the mailbox password.
        let secret = totp::generate_secret().expect("entropy");
        let store = store_with_totp("test@example.test", "correct-horse-battery", &secret);
        let sessions = SessionStore::new();
        let address = Address::parse("test@example.test").expect("addr");
        let (token, session) = sessions
            .mint_provider(address, "Test".to_owned(), false, None, false)
            .expect("a locked provider session");
        assert!(session.needs_mailbox_password, "the fixture starts locked");
        let err = sessions
            .unlock_mailbox(&store, &token, "correct-horse-battery", Some("000000"))
            .expect_err("a wrong code must not clear the lock");
        assert!(matches!(err, LoginError::TotpInvalid), "{err:?}");
        // The right code does clear it — the arm is a gate, not a wall.
        let code = code_one_step_ahead(&secret);
        let unlocked = sessions
            .unlock_mailbox(&store, &token, "correct-horse-battery", Some(&code))
            .expect("the right code unlocks");
        assert!(!unlocked.needs_mailbox_password);
    }

    #[test]
    fn a_passkey_only_locked_session_cannot_be_unlocked_with_a_code() {
        // MUT:unlock-passkey-only-refuses — the hole three parallel
        // reviewers found: the unlock gate demanded a code for any
        // non-empty factor set but verified it only when a TOTP secret
        // existed, so a passkey-only account's lock cleared on "000000".
        // A passkey is not provable on the unlock card at all: the lock
        // stays and the factor is asked for by name — the ceremony is the
        // account page's.
        let store = store_with_passkey("test@example.test", "correct-horse-battery");
        let sessions = SessionStore::new();
        let address = Address::parse("test@example.test").expect("addr");
        let (token, session) = sessions
            .mint_provider(address, "Test".to_owned(), false, None, false)
            .expect("a locked provider session");
        assert!(session.needs_mailbox_password, "the fixture starts locked");
        let err = sessions
            .unlock_mailbox(&store, &token, "correct-horse-battery", Some("000000"))
            .expect_err("a garbage code must not clear the lock");
        assert!(
            matches!(err, LoginError::FactorRequired { ref factors } if factors.as_slice() == ["passkey"]),
            "{err:?}"
        );
        // The lock is still on: the session still owes the mailbox password.
        let session = sessions.resolve(&token).expect("the session still exists");
        assert!(
            session.needs_mailbox_password,
            "the lock must survive the refusal"
        );
    }

    /// The code for the step one AHEAD of now: its acceptance window
    /// (`now ± 1`) covers the wall clock wherever inside this second the
    /// verification lands, so the test cannot flake on a step boundary
    /// the way a code for exactly `now` could.
    fn code_one_step_ahead(secret: &str) -> String {
        let unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        totp::code_at(secret, totp::step_at(unix) + 1).expect("code")
    }

    #[test]
    fn totp_login_requires_the_code_and_burns_it_once() {
        let secret = totp::generate_secret().expect("entropy");
        let store = store_with_totp("test@example.test", "correct-horse-battery", &secret);
        let sessions = SessionStore::new();
        // The password alone does not mint a session: the factor is asked
        // for BY NAME, so the panel knows to show the six-digit box.
        assert!(matches!(
            sessions.login(&store, "test@example.test", "correct-horse-battery", None),
            Err(LoginError::FactorRequired { ref factors }) if factors.as_slice() == ["totp"]
        ));
        // A wrong code refuses with its own named variant — the password
        // is proven, so the panel keeps the card on the code box.
        assert!(matches!(
            sessions.login(
                &store,
                "test@example.test",
                "correct-horse-battery",
                Some("000000")
            ),
            Err(LoginError::TotpInvalid)
        ));
        // The right code signs in…
        let code = code_one_step_ahead(&secret);
        let (token, session) = sessions
            .login(
                &store,
                "test@example.test",
                "correct-horse-battery",
                Some(&code),
            )
            .expect("login with code");
        assert_eq!(session.address.as_str(), "test@example.test");
        let _ = token;
        // …and moves the stored replay bound up, so the SAME code cannot
        // sign in a second time even inside its own freshness window.
        let stored = store.load().expect("load");
        let factor = stored.desired.accounts[0].totp.as_ref().expect("factor");
        assert!(factor.last_step > 0, "the accepted step was persisted");
        assert!(matches!(
            sessions.login(
                &store,
                "test@example.test",
                "correct-horse-battery",
                Some(&code)
            ),
            Err(LoginError::TotpInvalid)
        ));
    }

    #[test]
    fn totp_wrong_password_still_refuses_and_unenrolled_ignores_codes() {
        let secret = totp::generate_secret().expect("entropy");
        let store = store_with_totp("test@example.test", "correct-horse-battery", &secret);
        let sessions = SessionStore::new();
        // The password is checked first: a wrong password with a right
        // code is still a refusal (the code alone proves nothing).
        let code = code_one_step_ahead(&secret);
        assert!(matches!(
            sessions.login(&store, "test@example.test", "wrong-password", Some(&code)),
            Err(LoginError::InvalidCredentials)
        ));
        // An account WITHOUT a factor ignores a code entirely — a client
        // that always sends `totp_code` keeps working.
        let plain = store_with_password("other@example.test", "correct-horse-battery");
        let _ = sessions
            .login(
                &plain,
                "other@example.test",
                "correct-horse-battery",
                Some("123456"),
            )
            .expect("unenrolled account ignores the code");
    }
}
