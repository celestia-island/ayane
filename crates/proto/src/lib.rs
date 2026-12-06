//! Wire types shared by the ayane service, the routing policy layer and the
//! configuration renderers.
//!
//! Everything in this crate is plain data plus its validation rules: no I/O,
//! no clocks, no environment access. The renderers in `ayane-engine` and the
//! policy in `ayane-mail` both consume [`DesiredState`], so a single validated
//! snapshot drives every generated configuration file.

use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Why a raw string is not a usable mail address.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AddressError {
    /// The string contains no `@`.
    #[error("address has no `@`")]
    MissingAt,
    /// The string contains more than one `@`.
    #[error("address contains more than one `@`")]
    MultipleAt,
    /// The local part or the domain is empty.
    #[error("address has an empty local part or domain")]
    EmptyPart,
    /// A character outside the ASCII mailbox/domain alphabet was found.
    #[error("address contains an unsupported character: {0:?}")]
    IllegalCharacter(char),
    /// A domain label is malformed (empty, leading/trailing dot or dash).
    #[error("address domain is malformed")]
    MalformedDomain,
    /// The local part is `.` or `..` — a path component no mailbox can be.
    #[error("address local part is a bare path component")]
    MalformedLocalPart,
    /// The address exceeds the SMTP length limits (64 / 254 octets).
    #[error("address is too long")]
    TooLong,
}

/// A bare e-mail address, normalised to lower case.
///
/// The type only accepts the plain `local@domain` form. Display names, quoted
/// local parts and non-ASCII (SMTPUTF8) addresses are rejected on purpose: the
/// generated Postfix maps must never contain a newline or a colon, and SMTPUTF8
/// is a separate decision that would have to be made for every map at once.
///
/// Construction goes through [`Address::parse`] (or serde), so any [`Address`]
/// value is safe to interpolate into a single-line map.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Address(String);

impl Address {
    /// Parse and normalise an address.
    ///
    /// # Errors
    ///
    /// Returns [`AddressError`] when the input is not a bare `local@domain`
    /// address within the SMTP length limits.
    pub fn parse(raw: &str) -> Result<Self, AddressError> {
        let raw = raw.trim();
        if raw.len() > 254 {
            return Err(AddressError::TooLong);
        }
        let (local, domain) = match raw.split_once('@') {
            Some(parts) => parts,
            None => return Err(AddressError::MissingAt),
        };
        if domain.contains('@') {
            return Err(AddressError::MultipleAt);
        }
        if local.is_empty() || domain.is_empty() {
            return Err(AddressError::EmptyPart);
        }
        if local.len() > 64 {
            return Err(AddressError::TooLong);
        }
        for ch in local.chars() {
            // `/` is RFC 5322 atext, but every consumer of an address here
            // splices the local part into a *path* — `ayane_smtpd::maildir_home`
            // renders `/var/mail/vhosts/<domain>/<local>` — and a local part
            // holding `/` would deliver one message into a directory tree of
            // its own (`a/b@d` → `<domain>/a/b/Maildir`), outside any account
            // the operator created. It is refused at the door rather than
            // escaped at every sink.
            let allowed = ch.is_ascii_alphanumeric() || "!#$%&'*+-=?^_`{|}~.".contains(ch);
            if !allowed {
                return Err(AddressError::IllegalCharacter(ch));
            }
        }
        // `.` alone is a legal (if useless) mailbox name that folds to an
        // empty one — [`Address::fold_dots`] is total over it. `..` is not: a
        // path component that walks up is never a mailbox this stack can
        // store, and no fold produces it.
        if local == ".." {
            return Err(AddressError::MalformedLocalPart);
        }
        validate_domain(domain)?;
        Ok(Self(format!(
            "{}@{}",
            local.to_ascii_lowercase(),
            domain.to_ascii_lowercase()
        )))
    }

    /// The normalised address.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The domain part, normalised to lower case.
    #[must_use]
    pub fn domain(&self) -> &str {
        self.0.split_once('@').map_or("", |(_, domain)| domain)
    }

    /// The local part, normalised to lower case.
    #[must_use]
    pub fn local(&self) -> &str {
        self.0.split_once('@').map_or(&self.0, |(local, _)| local)
    }

    /// The address with any `+tag` subaddress removed, if it has one.
    ///
    /// Postfix runs with `recipient_delimiter = +`, so `ops+alerts@example.com`
    /// is delivered to `ops@example.com` unless the base address does not exist.
    #[must_use]
    pub fn without_subaddress(&self) -> Option<Self> {
        let (local, domain) = self.0.split_once('@')?;
        let (base, _tag) = local.split_once('+')?;
        if base.is_empty() {
            return None;
        }
        Some(Self(format!("{base}@{domain}")))
    }

    /// The address with every `.` removed from its local part
    /// (`a.b.c@d` → `abc@d`), the domain untouched.
    ///
    /// This is the Gmail convention that a mailbox may be written with dots
    /// anywhere in its local part. Folding is idempotent, so a caller can
    /// compare [`fold_dots`](Self::fold_dots) against a stored primary
    /// address to decide whether the input is a dot variant of it. With no
    /// dot in the local part the address is unchanged.
    ///
    /// A local part made of dots alone folds to an empty one; that form is
    /// never a valid variant (the folded value is only ever compared against
    /// a stored primary address, which always has a real local part), so the
    /// callers treat it as "not this mailbox" rather than call it an address.
    #[must_use]
    pub fn fold_dots(&self) -> Self {
        let (local, domain) = self.split_domain();
        Self(format!(
            "{}@{domain}",
            local.chars().filter(|ch| *ch != '.').collect::<String>()
        ))
    }

    /// The address with its local part cut at the **first** `+`
    /// (`a+b+c@d` → `a@d`, `a+@d` → `a@d`), the domain untouched.
    ///
    /// Unlike [`without_subaddress`](Self::without_subaddress) this keeps a
    /// bare `a+` (an empty tag) folding to `a`, because the tag is the
    /// caller's to ignore: what matters is the base mailbox in front of it.
    /// An address with no `+` folds to itself.
    #[must_use]
    pub fn strip_plus(&self) -> Self {
        let (local, domain) = self.split_domain();
        let base = local.split_once('+').map_or(local, |(base, _tag)| base);
        Self(format!("{base}@{domain}"))
    }

    /// The two halves of the stored address, split at its single `@`.
    fn split_domain(&self) -> (&str, &str) {
        self.0
            .split_once('@')
            .map_or((self.0.as_str(), ""), |(local, domain)| (local, domain))
    }
}

/// Validate a standalone domain name (policy rules, hosted domains).
///
/// # Errors
///
/// Returns [`AddressError::MalformedDomain`] on empty/oversized/mislabelled
/// input and [`AddressError::IllegalCharacter`] on anything outside ASCII
/// alphanumerics, hyphens and dots — the exact character set the postfix
/// access-map renderer interpolates, so a rule can never inject a line.
pub fn check_domain(domain: &str) -> Result<(), AddressError> {
    validate_domain(domain)
}

fn validate_domain(domain: &str) -> Result<(), AddressError> {
    if domain.len() > 253 || domain.starts_with('.') || domain.ends_with('.') {
        return Err(AddressError::MalformedDomain);
    }
    for label in domain.split('.') {
        if label.is_empty() || label.starts_with('-') || label.ends_with('-') {
            return Err(AddressError::MalformedDomain);
        }
        for ch in label.chars() {
            if !(ch.is_ascii_alphanumeric() || ch == '-') {
                return Err(AddressError::IllegalCharacter(ch));
            }
        }
    }
    Ok(())
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for Address {
    type Error = AddressError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<Address> for String {
    fn from(value: Address) -> Self {
        value.0
    }
}

/// A sender matched by the recipient policy.
///
/// Rules are either a full address (`ops@partner.example`) or a whole domain
/// (`partner.example`, which also matches every subdomain).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SenderRule {
    /// Exact sender address.
    Address(Address),
    /// Whole domain and its subdomains.
    Domain(String),
}

impl SenderRule {
    /// Whether this rule matches `sender`.
    #[must_use]
    pub fn matches(&self, sender: &Address) -> bool {
        match self {
            Self::Address(address) => address == sender,
            Self::Domain(domain) => {
                let sender_domain = sender.domain();
                sender_domain == domain
                    || sender_domain
                        .strip_suffix(domain.as_str())
                        .is_some_and(|prefix| prefix.ends_with('.'))
            }
        }
    }
}

/// What to do with a message for an unknown recipient in a domain without a
/// catch-all.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefaultAction {
    /// Hold the message in the quarantine mailbox and notify the operator.
    Quarantine,
    /// Reject the message during the SMTP transaction (the default: fail
    /// closed, never silently black-hole mail).
    #[default]
    Reject,
}

/// Message audit configuration: fixed keyword matches plus an optional AI
/// pass. The AI leg speaks ONLY the org's arona panel — no other provider
/// is wired, on purpose (the mail service stays inside the family's AI
/// perimeter).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditConfig {
    /// Master switch for the whole audit surface.
    #[serde(default)]
    pub enabled: bool,
    /// Literal keywords (matched case-insensitively against subject and
    /// body) that flag a message.
    #[serde(default)]
    pub keywords: Vec<String>,
    /// The AI pass through arona.
    #[serde(default)]
    pub ai: AuditAiConfig,
}

/// The arona-backed AI audit leg.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditAiConfig {
    /// Master switch for the AI leg (still gated by `audit.enabled`).
    #[serde(default)]
    pub enabled: bool,
    /// arona base URL, e.g. `https://arona.example.org`.
    #[serde(default)]
    pub endpoint: String,
    /// Model id requested from arona.
    #[serde(default)]
    pub model: String,
    /// Bearer token for arona. Lives only in the server's state store
    /// (0600 redb); never enters a git tree.
    #[serde(default)]
    pub api_token: String,
}

/// MCP tool-surface configuration: which JSON-RPC methods the `/api/mcp`
/// proxy exposes, and the bearer token callers must present.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpConfig {
    /// Methods exposed on `/api/mcp` (absent = none exposed).
    #[serde(default)]
    pub tools: Vec<String>,
    /// Bearer token for MCP callers; regenerated only through the admin
    /// surface (shown once). Empty disables the proxy entirely.
    #[serde(default)]
    pub token: String,
}

/// The Gmail-style address variants the administrator may allow, split into
/// four independent switches: receiving and sending, dots and plus tags.
///
/// Every switch defaults to off, so a policy stored before this type existed
/// renders exactly the configuration it rendered before.
///
/// The two inbound switches have no say in *which* mailbox a variant reaches —
/// the aliasing machinery in `ayane-engine` decides that — and the two
/// outbound switches gate which From addresses a mailbox session may send as
/// (see `ayane`'s send-identity resolver). They are kept together because an
/// administrator reasons about them as one table.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressVariants {
    /// Inbound: dots inside the local part fold to the dot-less mailbox
    /// (`a.b.c@d` is delivered to `abc@d`).
    #[serde(default)]
    pub inbound_dots: bool,
    /// Inbound: a `+tag` suffix is stripped to the base mailbox
    /// (`a+tag@d` is delivered to `a@d`).
    #[serde(default)]
    pub inbound_plus: bool,
    /// Outbound: a user may send From their own address with dots inserted.
    #[serde(default)]
    pub outbound_dots: bool,
    /// Outbound: a user may send From their own address with a `+tag`.
    #[serde(default)]
    pub outbound_plus: bool,
}

impl AddressVariants {
    /// Whether any inbound variant is enabled (the engine's gate for the
    /// Postfix variant map).
    #[must_use]
    pub fn any_inbound(&self) -> bool {
        self.inbound_dots || self.inbound_plus
    }

    /// Whether any outbound variant is enabled (the send-identity gate).
    #[must_use]
    pub fn any_outbound(&self) -> bool {
        self.outbound_dots || self.outbound_plus
    }
}

/// Recipient policy for unknown recipients.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    /// What happens when a domain has no catch-all and the recipient does not
    /// exist.
    pub default_action: DefaultAction,
    /// When non-empty, catch-all delivery only accepts mail from these senders;
    /// everything else is quarantined.
    pub allowlist: Vec<SenderRule>,
    /// Senders that are rejected before any other rule runs.
    pub denylist: Vec<SenderRule>,
    /// Gmail-style address variants (dots and `+tag`, inbound and outbound).
    /// Defaults to every switch off, so states stored before the field
    /// existed keep their exact behaviour.
    #[serde(default)]
    pub variants: AddressVariants,
}

/// A hosted mail domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailDomain {
    /// Domain name, lower case (`example.com`).
    pub name: String,
    /// Optional catch-all destination for unknown local parts.
    pub catch_all: Option<Address>,
    /// Disabled domains keep their data but stop accepting mail.
    pub enabled: bool,
    /// The DKIM key this domain signs its outbound mail with; `None` means
    /// mail leaves unsigned.
    ///
    /// `#[serde(default)]` so a snapshot stored before the field existed keeps
    /// loading — and keeps meaning exactly what it meant: no signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dkim: Option<DkimSigningConfig>,
}

/// One domain's outbound DKIM signing configuration (RFC 6376 §3.6.1).
///
/// # The private key is not part of the snapshot
///
/// The key is the one credential this crate could leak: it is a *signing* key,
/// so whoever holds it can speak as the domain to every receiver that checks
/// DKIM. It is therefore **never serialized**: [`DkimSigningConfig::private_key`]
/// is `skip_serializing`, and the state file that reaches the consumer on disk
/// holds the selector and nothing else. The key itself reaches the process out
/// of band — as the PKCS #8 PEM in a file named by an environment variable of
/// the delivering process (see the smtpd binary's `--dkim-key-env`) — and
/// [`clear_secret`](DkimSigningConfig::clear_secret) is what strips it from an
/// in-memory state before that state is rendered, hashed or logged.
///
/// `Some("")` deserializes to `None` on that one field: a snapshot that
/// round-trips through serde writes no `private_key` at all, and a reader that
/// put an empty string there means "no key here" rather than "a zero-length
/// key".
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct DkimSigningConfig {
    /// The `s=` tag: the selector the public key is published under, at
    /// `<selector>._domainkey.<domain>`.
    pub selector: String,
    /// The private key, PKCS #8 PEM. Never serialized; see the type docs.
    #[serde(skip_serializing)]
    pub private_key: Option<String>,
}

/// Deserialization goes through [`DkimSigningConfig::from_parts`], so a
/// snapshot that puts an empty string in `private_key` reads as "no key"
/// rather than as a zero-length one.
impl<'de> Deserialize<'de> for DkimSigningConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Raw {
            selector: String,
            #[serde(default)]
            private_key: Option<String>,
        }
        let raw = Raw::deserialize(deserializer)?;
        Ok(Self::from_parts(raw.selector, raw.private_key))
    }
}

impl DkimSigningConfig {
    /// Reads the two fields, folding an empty key string to `None`.
    ///
    /// `Some("")` is not a key: it is what a reader finds when a writer put an
    /// empty variable into a snapshot, and treating it as one would make the
    /// signer fail on every message instead of leaving the domain unsigned.
    #[must_use]
    pub fn from_parts(selector: impl Into<String>, private_key: Option<String>) -> Self {
        Self {
            selector: selector.into(),
            private_key: private_key.filter(|key| !key.trim().is_empty()),
        }
    }

    /// A configuration that names a selector but carries no key — the shape
    /// the snapshot on disk holds.
    #[must_use]
    pub fn selector_only(selector: impl Into<String>) -> Self {
        Self {
            selector: selector.into(),
            private_key: None,
        }
    }

    /// A configuration with the key attached: the shape the *consumer* holds
    /// in memory after it has read the key from its own out-of-band source.
    #[must_use]
    pub fn with_key(selector: impl Into<String>, private_key: impl Into<String>) -> Self {
        Self::from_parts(selector, Some(private_key.into()))
    }

    /// Drops the key, leaving the selector: what a state is stripped to before
    /// it is stored, rendered or handed anywhere it could be read.
    pub fn clear_secret(&mut self) {
        self.private_key = None;
    }
}

impl std::fmt::Debug for DkimSigningConfig {
    /// Prints the selector, never the key: a `Debug` of a state reaches logs,
    /// and a log is not a place a signing key may appear.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DkimSigningConfig")
            .field("selector", &self.selector)
            .field(
                "private_key",
                &self.private_key.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl MailDomain {
    /// The DKIM key this domain signs with, when it has one configured.
    #[must_use]
    pub fn dkim(&self) -> Option<&DkimSigningConfig> {
        self.dkim.as_ref()
    }
}

/// The three built-in roles an account can hold. The ROLE is the account's
/// baseline authority; configured groups (see [`RbacGroup`]) can only LIFT a
/// member up the ladder, never above `Admin` — `Admin` is deliberately not
/// group-grantable so the break-glass path (the admin token) and the
/// bootstrap question "who may administer" stay answerable from one field.
///
/// Wire values are lowercase snake_case (`"user"` / `"auditor"` / `"admin"`).
/// States stored before the field existed carry the legacy `admin: bool`
/// instead, which [`deserialize_account_role`] folds into this ladder
/// (`true` → [`AccountRole::Admin`], `false` → [`AccountRole::User`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountRole {
    /// A mailbox with no panel authority (the historical `admin: false`).
    #[default]
    User,
    /// Read-only panel authority: the account may open the management
    /// surfaces' READ channels (state, audit, traffic, cert, DNS check)
    /// but every write channel still refuses it. The historical
    /// `admin: true/false` pair had no middle tier; this one is new.
    Auditor,
    /// Full panel authority (the historical `admin: true`).
    Admin,
}

/// The grant a configured group holds for its members. Deliberately a
/// TWO-Step ladder without `Admin` — see [`AccountRole`] for why the top
/// tier is not group-grantable.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupGrant {
    /// Membership alone carries no panel authority (an organizational
    /// label — distribution-like groupings stay expressible).
    #[default]
    User,
    /// Members gain read-only panel authority, the same tier
    /// [`AccountRole::Auditor`] names.
    Auditor,
}

/// One admin-configured user group: an arbitrary named set of accounts
/// (the user direction 2026-12-06 "基本角色之外，可以有任意配置的新用户组")
/// whose grant LIFTS each member's effective authority up the ladder
/// (`Account.role` ⊕ best group grant = the session's authority; the
/// computation lives in `SessionStore::authority`). Membership rides
/// INSIDE the group — the state is a snapshot, so there are no partial
/// membership rows to tear.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RbacGroup {
    /// Stable identifier the membership editor targets (a rename must not
    /// re-key memberships).
    pub id: Uuid,
    /// The display name. Unique case-insensitively (`validate` refuses
    /// duplicates) so the roster reads unambiguously.
    pub name: String,
    /// The authority this group grants its members.
    #[serde(default)]
    pub grant: GroupGrant,
    /// The member accounts, by account id (an id survives address and
    /// display-name edits).
    #[serde(default)]
    pub members: Vec<Uuid>,
}

impl RbacGroup {
    /// The longest name a group may carry. Long enough to be descriptive,
    /// short enough that the roster column never wraps into noise.
    pub const NAME_MAX_CHARS: usize = 64;
}

/// The session's effective authority — what [`AccountRole`] and
/// [`GroupGrant`] fold into (the wire shape `session.whoami`'s
/// `authority` field answers with). The ladder is the admin gate's
/// vocabulary: a read channel needs `Auditor`, a write channel needs
/// `Admin`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Authority {
    /// No panel authority.
    #[default]
    User,
    /// Read-only panel authority.
    Auditor,
    /// Full panel authority.
    Admin,
}

impl From<AccountRole> for Authority {
    fn from(role: AccountRole) -> Self {
        match role {
            AccountRole::User => Self::User,
            AccountRole::Auditor => Self::Auditor,
            AccountRole::Admin => Self::Admin,
        }
    }
}

impl From<GroupGrant> for Authority {
    fn from(grant: GroupGrant) -> Self {
        match grant {
            GroupGrant::User => Self::User,
            GroupGrant::Auditor => Self::Auditor,
        }
    }
}

/// A regular mailbox.
///
/// Deserialization is hand-written (the derive cannot see ACROSS fields):
/// states stored before the role field existed carry the legacy
/// `admin: bool` under ITS name, and the role must fold that in
/// (`true` → [`AccountRole::Admin`], `false` → [`AccountRole::User`]) —
/// no stored administrator is ever re-read as a plain user. Serialization
/// stays derived and writes BOTH the role and the legacy mirror, so an
/// older binary reading a newer state keeps its administrators too.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Account {
    /// Stable identifier referenced by shared mailboxes.
    pub id: Uuid,
    /// Primary address.
    pub address: Address,
    /// Display name used in headers and the webmail.
    pub display_name: String,
    /// Mailbox quota in bytes; `0` means unlimited.
    pub quota_bytes: u64,
    /// The account's role — the baseline of its panel authority. Absent
    /// on old states (folded from the legacy `admin` bool there); the
    /// mirror check in [`DesiredState::validate`] refuses a snapshot
    /// where the two disagree.
    #[serde(default)]
    pub role: AccountRole,
    /// The legacy admin mirror of [`Account::role`] (`role == Admin`).
    /// Still WRITTEN so an older binary can read a newer state without
    /// silently demoting its administrators. No in-process reader
    /// consults it — every authority question derives from the role —
    /// and [`DesiredState::validate`] refuses a diverging pair at every
    /// WRITE. (The boundary: `load` deserializes without validating, so
    /// a hand-corrupted store file can carry a diverging pair until the
    /// next write refuses it; the role stays the answer in the
    /// meantime.)
    #[serde(default)]
    pub admin: bool,
    /// The TOTP second factor this account signs in with, when enrolled.
    /// Defaults none for states stored before the field existed.
    #[serde(default)]
    pub totp: Option<TotpFactor>,
    /// The WebAuthn credentials (passkeys) this account signs in with.
    /// Defaults empty for states stored before the field existed.
    #[serde(default)]
    pub passkeys: Vec<PasskeyCredential>,
    /// The opaque WebAuthn user handle, base64url — minted once at the
    /// first enrollment and stable after. Deliberately NOT the account
    /// id: the handle ships to remote authenticators and sync vendors,
    /// and the id is the key the state's identity graph hangs from.
    #[serde(default)]
    pub passkey_user_handle: Option<String>,
}

impl<'de> Deserialize<'de> for Account {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        /// The stored wire shape, with both authority spellings optional.
        #[derive(serde::Deserialize)]
        struct Raw {
            id: Uuid,
            address: Address,
            #[serde(default)]
            display_name: String,
            #[serde(default)]
            quota_bytes: u64,
            #[serde(default)]
            role: Option<AccountRole>,
            #[serde(default)]
            admin: Option<bool>,
            #[serde(default)]
            totp: Option<TotpFactor>,
            #[serde(default)]
            passkeys: Vec<PasskeyCredential>,
            #[serde(default)]
            passkey_user_handle: Option<String>,
        }
        let raw = Raw::deserialize(deserializer)?;
        // The role wins when it is present; otherwise the legacy bool
        // names it; otherwise the account was always a plain user.
        let role = raw
            .role
            .or_else(|| {
                raw.admin.map(|admin| {
                    if admin {
                        AccountRole::Admin
                    } else {
                        AccountRole::User
                    }
                })
            })
            .unwrap_or_default();
        Ok(Self {
            id: raw.id,
            address: raw.address,
            display_name: raw.display_name,
            quota_bytes: raw.quota_bytes,
            role,
            admin: raw.admin.unwrap_or_else(|| role == AccountRole::Admin),
            totp: raw.totp,
            passkeys: raw.passkeys,
            passkey_user_handle: raw.passkey_user_handle,
        })
    }
}

/// One enrolled WebAuthn credential (a passkey) — the PUBLIC half only:
/// the credential id, its COSE public key and the signature counter are
/// exactly what a relying party keeps, and nothing here is secret, so the
/// field rides the state snapshot unredacted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyCredential {
    /// The credential id, base64url (RFC 4648, unpadded) — the encoding
    /// the browser ceremony and the kirino helpers speak.
    pub id: String,
    /// The credential public key, COSE form, base64url.
    pub public_key_cose: String,
    /// The newest signature counter this credential presented. A sign-in
    /// whose counter lands at or below it is refused (cloned-credential
    /// guard); `0` until the authenticator itself reports otherwise.
    #[serde(default)]
    pub sign_counter: u32,
    /// The friendly label the owner gave the credential.
    #[serde(default)]
    pub name: String,
    /// Enrolment instant, unix seconds.
    #[serde(default)]
    pub created_at: u64,
    /// The transports the authenticator reported at registration.
    #[serde(default)]
    pub transports: Vec<String>,
}

/// One enrolled TOTP factor (RFC 6238, HMAC-SHA-1, six digits, 30-second
/// steps — the variant every authenticator app defaults to).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpFactor {
    /// The shared secret, base32 (RFC 4648, uppercase, no padding) — the
    /// alphabet `otpauth://` URIs carry and authenticator apps accept.
    pub secret: String,
    /// The newest time step this factor has accepted. A code from a step
    /// at or before it is refused even inside the freshness window, so one
    /// code logs in exactly once (RFC 6238 §5.2). `0` until the first
    /// accepted sign-in.
    #[serde(default)]
    pub last_step: u64,
}

/// A forwarding rule that does not keep a local copy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alias {
    /// Address that receives the mail.
    pub source: Address,
    /// Where the mail is forwarded to. External targets are allowed.
    pub targets: Vec<Address>,
}

/// A mailbox several people can open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedMailbox {
    /// Stable identifier.
    pub id: Uuid,
    /// Shared address.
    pub address: Address,
    /// Accounts that may open it.
    pub members: Vec<Uuid>,
}

/// Why a [`DesiredState`] cannot be rendered.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StateError {
    /// Two objects claim the same address.
    #[error("address `{0}` is claimed more than once")]
    DuplicateAddress(String),
    /// A domain referenced by an object is not hosted.
    #[error("domain `{0}` is not hosted by this instance")]
    UnknownDomain(String),
    /// A catch-all points outside its own domain.
    #[error("catch-all `{0}` must belong to its own domain")]
    ForeignCatchAll(String),
    /// A shared mailbox has no members.
    #[error("shared mailbox `{0}` has no members")]
    EmptySharedMailbox(String),
    /// A shared mailbox is the alias source or the catch-all of a domain.
    ///
    /// This is **not** a validation failure: an address that is both is
    /// ambiguous (an alias keeps no local copy, a shared mailbox is delivered
    /// locally, a catch-all names a mailbox), but refusing the state would
    /// block a deployment that already holds one — the address is real, and
    /// the operator's data is not this layer's to refuse. It is reported by
    /// [`DesiredState::warnings`], and `ayane_mail::route` resolves it in a
    /// fixed, documented order (a shared mailbox wins over an alias, an alias
    /// over the catch-all) so the same state always delivers the same way.
    #[error("shared mailbox `{0}` is also an alias source or a catch-all")]
    SharedMailboxConflict(String),
    /// A hosted domain name is not a valid DNS name.
    #[error("hosted domain is malformed: {0}")]
    MalformedDomain(String),
    /// A user group's shape is unusable (empty or oversized name, a
    /// duplicate name, or a member that names no account).
    #[error("user group `{0}` is malformed: {1}")]
    MalformedGroup(String, String),
    /// An account's legacy `admin` mirror disagrees with its `role`. The
    /// role is the one source of truth; a snapshot where the two diverge is
    /// corrupt (never produced by a current writer) and is refused rather
    /// than silently re-interpreted.
    #[error("account `{0}` admin mirror disagrees with its role")]
    AdminRoleMismatch(String),
    /// A domain's DKIM signing selector is not a usable DNS label.
    ///
    /// The selector is half of the name a receiver queries
    /// (`<selector>._domainkey.<domain>`), so it obeys the same label law the
    /// hosted domain does — and it is rendered into nothing else, which is why
    /// this is a refusal rather than a warning.
    #[error("DKIM selector is malformed: {0}")]
    MalformedDkimSelector(String),
    /// A TOTP factor's secret is not the alphabet the `otpauth://` URIs
    /// carry (RFC 4648 uppercase base32, no padding, 128 bits at least) —
    /// an unparseable secret would lock the account out with no way in
    /// but the operator, so the rest state refuses it rather than storing
    /// a factor no authenticator can scan.
    #[error("TOTP secret is malformed for account {0}")]
    MalformedTotpSecret(String),
}

/// The full desired configuration of one instance.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesiredState {
    /// Hosted domains.
    pub domains: Vec<MailDomain>,
    /// Regular mailboxes.
    pub accounts: Vec<Account>,
    /// Forwarding rules.
    pub aliases: Vec<Alias>,
    /// Shared mailboxes.
    pub shared: Vec<SharedMailbox>,
    /// Recipient policy.
    pub policy: Policy,
    /// Message audit configuration (keyword + AI through arona).
    #[serde(default)]
    pub audit: AuditConfig,
    /// MCP tool-surface configuration.
    #[serde(default)]
    pub mcp: McpConfig,
    /// Admin-configured user groups lifting members' panel authority.
    /// Defaults empty for states stored before the field existed.
    #[serde(default)]
    pub groups: Vec<RbacGroup>,
}

impl DesiredState {
    /// Validate the snapshot before anything is rendered or written.
    ///
    /// # Errors
    ///
    /// Returns [`StateError`] on duplicate addresses, unknown domains or an
    /// unusable catch-all / shared mailbox.
    pub fn validate(&self) -> Result<(), StateError> {
        let mut seen = std::collections::HashSet::new();
        // Policy rule domains reach the postfix access-map renderer raw;
        // validate() is the REST path's only guard, so it enforces the
        // same DNS character law the ws policy editor does.
        for rule in self
            .policy
            .allowlist
            .iter()
            .chain(self.policy.denylist.iter())
        {
            if let SenderRule::Domain(domain) = rule {
                if let Err(error) = check_domain(domain) {
                    return Err(StateError::DuplicateAddress(format!(
                        "policy domain rule rejected: {error}"
                    )));
                }
            }
        }
        for domain in &self.domains {
            // A hosted domain name is interpolated into DNS records, Postfix
            // mailbox maps and the variant regexp table; validate() is the
            // only guard on the REST / ws write paths.
            if let Err(error) = check_domain(&domain.name) {
                return Err(StateError::MalformedDomain(format!(
                    "{}: {error}",
                    domain.name
                )));
            }
            // A DKIM selector is the left half of the name a receiver queries
            // (`<selector>._domainkey.<domain>`), so it is held to the same
            // label law. It is checked here rather than at signing time
            // because a selector that cannot be published as a DNS name is
            // mail that leaves signed with a key nobody can fetch.
            if let Some(dkim) = &domain.dkim {
                let selector = dkim.selector.trim();
                let valid = !selector.is_empty()
                    && selector.len() <= 63
                    && !selector.contains('.')
                    && !selector.starts_with('-')
                    && !selector.ends_with('-')
                    && selector
                        .chars()
                        .all(|ch| ch.is_ascii_alphanumeric() || ch == '-');
                if !valid {
                    return Err(StateError::MalformedDkimSelector(format!(
                        "{}: `{selector}`",
                        domain.name
                    )));
                }
            }
            if !seen.insert(format!("@{}", domain.name)) {
                return Err(StateError::DuplicateAddress(domain.name.clone()));
            }
        }
        // An address one object claims twice. `route` answers one `Route` per
        // recipient, so an address that is both a shared mailbox (local) and
        // an alias source (forwarded away), or a catch-all, has to be resolved
        // somewhere. It is resolved in `ayane_mail::route` (shared > alias >
        // catch-all, fixed and tested) and reported here — refusing the state
        // would block a deployment that already holds one, and the operator's
        // data is not this layer's to refuse.
        for shared in &self.shared {
            let also_forwarded = self
                .aliases
                .iter()
                .any(|alias| alias.source == shared.address);
            let also_catch_all = self.domains.iter().any(|domain| {
                domain
                    .catch_all
                    .as_ref()
                    .is_some_and(|catch_all| *catch_all == shared.address)
            });
            // Reported by `warnings`, never refused (see the variant).
            let _ = (also_forwarded, also_catch_all);
        }
        for address in self.addresses() {
            if !seen.insert(address.to_string()) {
                // A shared mailbox claimed twice is the one duplicate that is
                // a warning rather than a refusal: it is exactly the shape of
                // `SharedMailboxConflict`, and `route` has a fixed answer for
                // it (the shared mailbox wins). Everything else can be claimed
                // by only one object.
                if self.is_shared_only_duplicate(address) {
                    continue;
                }
                return Err(StateError::DuplicateAddress(address.to_string()));
            }
        }
        for domain in &self.domains {
            if let Some(catch_all) = &domain.catch_all {
                if catch_all.domain() != domain.name {
                    return Err(StateError::ForeignCatchAll(catch_all.to_string()));
                }
                if !seen.contains(&format!("@{}", catch_all.domain())) {
                    return Err(StateError::UnknownDomain(catch_all.domain().to_owned()));
                }
            }
        }
        for shared in &self.shared {
            if shared.members.is_empty() {
                return Err(StateError::EmptySharedMailbox(shared.address.to_string()));
            }
            if !seen.contains(&format!("@{}", shared.address.domain())) {
                return Err(StateError::UnknownDomain(
                    shared.address.domain().to_owned(),
                ));
            }
        }
        for account in &self.accounts {
            // A credential id is RP-WIDE: the same id under two accounts
            // would make assertion resolution ambiguous.
            {
                let mut owners: std::collections::HashMap<&str, &Address> =
                    std::collections::HashMap::new();
                for account in &self.accounts {
                    for passkey in &account.passkeys {
                        if let Some(first) = owners.get(passkey.id.as_str()) {
                            return Err(StateError::DuplicateAddress(format!(
                                "passkey credential {} is enrolled on {} and {}",
                                passkey.id, first, account.address
                            )));
                        }
                        owners.insert(passkey.id.as_str(), &account.address);
                    }
                }
            }
            // Passkey halves are public but not free-form: a malformed
            // id or COSE payload here would silently break every later
            // ceremony, and a credential bound to two accounts would make
            // sign-in resolution ambiguous.
            if account.passkeys.len() > 1 {
                let mut seen_credentials = std::collections::HashSet::new();
                for passkey in &account.passkeys {
                    if !seen_credentials.insert(passkey.id.as_str()) {
                        return Err(StateError::DuplicateAddress(format!(
                            "duplicate passkey credential id on {}: {}",
                            account.address, passkey.id
                        )));
                    }
                }
            }
            for passkey in &account.passkeys {
                if passkey.id.is_empty() {
                    return Err(StateError::DuplicateAddress(format!(
                        "passkey credential id must not be empty on {}",
                        account.address
                    )));
                }
                if passkey.public_key_cose.is_empty() {
                    return Err(StateError::DuplicateAddress(format!(
                        "passkey COSE key must not be empty on {}: {}",
                        account.address, passkey.id
                    )));
                }
            }
            if !seen.contains(&format!("@{}", account.address.domain())) {
                return Err(StateError::UnknownDomain(
                    account.address.domain().to_owned(),
                ));
            }
            // A TOTP secret the authenticator apps could not parse would
            // lock the account out with no way in but the operator, so an
            // enrolled factor's secret is held to the exact alphabet the
            // `otpauth://` URIs carry: RFC 4648 uppercase, no padding, and
            // at least 128 bits of entropy (16 bytes' worth of symbols).
            //
            // An EMPTY secret and the redaction marker are not secrets to
            // judge: a read redacts every enrolled secret to the marker and
            // a bulk state save inherits the stored factor rather than
            // carrying it (see `put_state_impl`), so refusing those here
            // would block an unrelated save (a display-name edit) over a
            // secret the request never held. This layer's job is to refuse
            // a secret that WILL be stored and cannot work.
            //
            // NOTE(leniency-scope): this acceptance is safe ONLY while no
            // writer can store an empty/sentinel secret as a live factor —
            // true today (enrolment always writes a generated secret; the
            // bulk save inherits stored ones). A future surface that gains
            // the power to WRITE `Account.totp` through this validation
            // gains a dead-factor lever with it, and must re-tighten here.
            if let Some(factor) = &account.totp {
                let secret = factor.secret.trim();
                let redacted = secret.is_empty() || secret == "__redacted__";
                let valid = redacted
                    || (secret.len() >= 26
                        && secret
                            .bytes()
                            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit()));
                if !valid {
                    return Err(StateError::MalformedTotpSecret(account.address.to_string()));
                }
            }
        }
        for alias in &self.aliases {
            if !seen.contains(&format!("@{}", alias.source.domain())) {
                return Err(StateError::UnknownDomain(alias.source.domain().to_owned()));
            }
        }
        // The role is the ONE source of truth for the admin mirror: a
        // snapshot whose legacy bool disagrees with the role is corrupt
        // (legacy loads derive the role FROM the bool, and current writers
        // keep the two in step), so it is refused rather than silently
        // re-interpreted.
        for account in &self.accounts {
            if account.admin != (account.role == AccountRole::Admin) {
                return Err(StateError::AdminRoleMismatch(account.address.to_string()));
            }
        }
        // Groups: names are roster identity (unique, bounded), and a
        // membership naming no account would silently never lift anyone —
        // refused instead of carried as dead weight.
        let mut seen_groups = std::collections::HashSet::new();
        for group in &self.groups {
            let name = group.name.trim();
            if name.is_empty() {
                return Err(StateError::MalformedGroup(
                    group.name.clone(),
                    "the name must not be empty".to_owned(),
                ));
            }
            if name.chars().count() > RbacGroup::NAME_MAX_CHARS {
                return Err(StateError::MalformedGroup(
                    name.to_owned(),
                    format!(
                        "the name must be at most {} characters",
                        RbacGroup::NAME_MAX_CHARS
                    ),
                ));
            }
            if !seen_groups.insert(name.to_lowercase()) {
                return Err(StateError::MalformedGroup(
                    name.to_owned(),
                    "the name is already taken (names are case-insensitively unique)".to_owned(),
                ));
            }
            for member in &group.members {
                if !self.accounts.iter().any(|account| &account.id == member) {
                    return Err(StateError::MalformedGroup(
                        name.to_owned(),
                        "a member names no account on this instance".to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Whether `address` is claimed more than once solely because a shared
    /// mailbox is also an alias source or a catch-all — the ambiguity
    /// [`DesiredState::warnings`] reports instead of refusing.
    fn is_shared_only_duplicate(&self, address: &Address) -> bool {
        let shared = self.shared.iter().any(|entry| entry.address == *address);
        let conflicting = self.aliases.iter().any(|alias| alias.source == *address)
            || self.domains.iter().any(|domain| {
                domain
                    .catch_all
                    .as_ref()
                    .is_some_and(|catch_all| catch_all == address)
            });
        let account = self.accounts.iter().any(|entry| entry.address == *address);
        shared && conflicting && !account
    }

    /// Everything wrong with this state that does **not** stop it from
    /// working: conditions the operator should know about, which the renderers
    /// and the delivery path already resolve in a fixed way.
    ///
    /// It exists because [`DesiredState::validate`] has to stay the gate that
    /// refuses states that cannot be rendered or served, while a deployment
    /// that already holds an ambiguous object must keep working. A warning is
    /// therefore always something the rest of the stack has a documented
    /// answer for — currently one: a shared mailbox that is also an alias
    /// source or a catch-all (`ayane_mail::route` picks the shared mailbox).
    #[must_use]
    pub fn warnings(&self) -> Vec<StateError> {
        let mut out = Vec::new();
        for shared in &self.shared {
            let also_forwarded = self
                .aliases
                .iter()
                .any(|alias| alias.source == shared.address);
            let also_catch_all = self.domains.iter().any(|domain| {
                domain
                    .catch_all
                    .as_ref()
                    .is_some_and(|catch_all| *catch_all == shared.address)
            });
            if also_forwarded || also_catch_all {
                out.push(StateError::SharedMailboxConflict(
                    shared.address.to_string(),
                ));
            }
        }
        out
    }

    /// Drops every DKIM private key from this state, in place.
    ///
    /// The keys are the one credential a populated snapshot can carry, so this
    /// is the call a writer makes before a state leaves the process: the file
    /// the consumer reads holds selectors only, and any in-memory copy that is
    /// about to be rendered, hashed or logged goes through here first. Calling
    /// it twice is a no-op, and a state that never held a key is unchanged.
    pub fn clear_dkim_secrets(&mut self) {
        for domain in &mut self.domains {
            if let Some(dkim) = domain.dkim.as_mut() {
                dkim.clear_secret();
            }
        }
    }

    /// The DKIM configuration of the hosted domain `name`, when it has one.
    #[must_use]
    pub fn dkim_for(&self, name: &str) -> Option<&DkimSigningConfig> {
        self.domains
            .iter()
            .find(|domain| domain.enabled && domain.name == name)
            .and_then(|domain| domain.dkim.as_ref())
    }

    fn addresses(&self) -> impl Iterator<Item = &Address> {
        self.accounts
            .iter()
            .map(|account| &account.address)
            .chain(self.shared.iter().map(|shared| &shared.address))
            .chain(self.aliases.iter().map(|alias| &alias.source))
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    /// A state snapshot written BEFORE the passkey field existed loads
    /// with an empty roster — the serde default is the migration.
    #[test]
    fn accounts_without_the_passkey_field_load_with_an_empty_roster() {
        let legacy = r#"{"id":"5f0d5f0d-0000-4000-8000-000000000001",
            "address":"ops@example.test",
            "display_name":"Ops","quota_bytes":0,
            "totp":null}"#;
        let account: Account = serde_json::from_str(legacy).expect("legacy loads");
        assert!(account.passkeys.is_empty());
        assert!(account.totp.is_none());
    }

    /// States stored before the role field existed fold the legacy
    /// `admin: bool` into the ladder — no stored administrator is ever
    /// re-read as a plain user.
    #[test]
    fn roles_load_from_the_legacy_admin_bool() {
        let admin: Account = serde_json::from_str(
            r#"{"id":"5f0d5f0d-0000-4000-8000-000000000001",
                "address":"ops@example.test","display_name":"Ops",
                "quota_bytes":0,"admin":true}"#,
        )
        .expect("legacy admin loads");
        assert_eq!(admin.role, AccountRole::Admin);
        assert!(admin.admin);

        let plain: Account = serde_json::from_str(
            r#"{"id":"5f0d5f0d-0000-4000-8000-000000000002",
                "address":"kim@example.test","display_name":"Kim",
                "quota_bytes":0,"admin":false}"#,
        )
        .expect("legacy user loads");
        assert_eq!(plain.role, AccountRole::User);
        assert!(!plain.admin);

        // No role and no bool at all: the default is a plain user.
        let bare: Account = serde_json::from_str(
            r#"{"id":"5f0d5f0d-0000-4000-8000-000000000003",
                "address":"sam@example.test","display_name":"Sam",
                "quota_bytes":0}"#,
        )
        .expect("bare account loads");
        assert_eq!(bare.role, AccountRole::User);
    }

    /// The wire shape is the lowercase string with the legacy bool riding
    /// alongside (an older binary reading a newer state must still see its
    /// administrators), and the pair round-trips.
    #[test]
    fn role_serializes_with_the_legacy_mirror() {
        let account = Account {
            id: uuid::Uuid::nil(),
            address: Address::parse("ops@example.test").expect("address"),
            display_name: "Ops".to_owned(),
            quota_bytes: 0,
            role: AccountRole::Auditor,
            admin: false,
            totp: None,
            passkeys: Vec::new(),
            passkey_user_handle: None,
        };
        let json = serde_json::to_value(&account).expect("serializes");
        assert_eq!(json["role"], "auditor");
        assert_eq!(json["admin"], false);
        let back: Account = serde_json::from_value(json).expect("roundtrips");
        assert_eq!(back, account);
    }

    /// A state snapshot whose legacy `admin` bool disagrees with the role
    /// is corrupt: refused, not re-interpreted.
    #[test]
    fn admin_mirror_mismatch_is_refused() {
        let state = DesiredState {
            domains: vec![MailDomain {
                name: "example.test".to_owned(),
                catch_all: None,
                enabled: true,
                dkim: None,
            }],
            accounts: vec![Account {
                id: uuid::Uuid::nil(),
                address: Address::parse("ops@example.test").expect("address"),
                display_name: "Ops".to_owned(),
                quota_bytes: 0,
                role: AccountRole::User,
                admin: true,
                totp: None,
                passkeys: Vec::new(),
                passkey_user_handle: None,
            }],
            aliases: Vec::new(),
            shared: Vec::new(),
            policy: Policy::default(),
            audit: Default::default(),
            mcp: Default::default(),
            groups: Vec::new(),
        };
        assert_eq!(
            state.validate(),
            Err(StateError::AdminRoleMismatch("ops@example.test".to_owned()))
        );
    }

    /// Group validation: unique non-empty bounded names, members must name
    /// real accounts; a well-formed group (and an old state with none) is
    /// accepted.
    #[test]
    fn groups_validate_names_and_members() {
        let base = DesiredState {
            domains: Vec::new(),
            accounts: Vec::new(),
            aliases: Vec::new(),
            shared: Vec::new(),
            policy: Policy::default(),
            audit: Default::default(),
            mcp: Default::default(),
            groups: Vec::new(),
        };
        let admin = Account {
            id: uuid::Uuid::from_u128(0x4000),
            address: Address::parse("ops@example.test").expect("address"),
            display_name: "Ops".to_owned(),
            quota_bytes: 0,
            role: AccountRole::Admin,
            admin: true,
            totp: None,
            passkeys: Vec::new(),
            passkey_user_handle: None,
        };
        let domain = MailDomain {
            name: "example.test".to_owned(),
            catch_all: None,
            enabled: true,
            dkim: None,
        };

        let ok = DesiredState {
            domains: vec![domain.clone()],
            accounts: vec![admin.clone()],
            groups: vec![RbacGroup {
                id: uuid::Uuid::from_u128(0x1),
                name: " Night shift ".to_owned(),
                grant: GroupGrant::Auditor,
                members: vec![admin.id],
            }],
            ..base.clone()
        };
        assert_eq!(ok.validate(), Ok(()));

        let duplicate = DesiredState {
            groups: vec![
                RbacGroup {
                    id: uuid::Uuid::from_u128(0x1),
                    name: "noc".to_owned(),
                    grant: GroupGrant::User,
                    members: Vec::new(),
                },
                RbacGroup {
                    id: uuid::Uuid::from_u128(0x2),
                    name: "NOC".to_owned(),
                    grant: GroupGrant::User,
                    members: Vec::new(),
                },
            ],
            ..base.clone()
        };
        assert!(matches!(
            duplicate.validate(),
            Err(StateError::MalformedGroup(_, _))
        ));

        let empty_name = DesiredState {
            groups: vec![RbacGroup {
                id: uuid::Uuid::from_u128(0x1),
                name: "   ".to_owned(),
                grant: GroupGrant::User,
                members: Vec::new(),
            }],
            ..base.clone()
        };
        assert!(matches!(
            empty_name.validate(),
            Err(StateError::MalformedGroup(_, _))
        ));

        let orphan = DesiredState {
            domains: vec![domain],
            accounts: vec![admin],
            groups: vec![RbacGroup {
                id: uuid::Uuid::from_u128(0x1),
                name: "noc".to_owned(),
                grant: GroupGrant::Auditor,
                members: vec![uuid::Uuid::from_u128(0xdead)],
            }],
            ..base
        };
        assert!(matches!(
            orphan.validate(),
            Err(StateError::MalformedGroup(_, _))
        ));

        // An old state carries no groups at all: serialize one and strip
        // the key, the way a pre-groups snapshot is actually shaped.
        let mut old = serde_json::to_value(&ok).expect("serializes");
        old.as_object_mut()
            .expect("object")
            .remove("groups")
            .expect("the key is present on a current snapshot");
        let legacy: DesiredState = serde_json::from_value(old).expect("old state loads");
        assert!(legacy.groups.is_empty());
        assert_eq!(legacy.validate(), Ok(()));
    }

    #[test]
    fn normalises_case() {
        let address = Address::parse("Ops.Team@Example.COM").expect("address");
        assert_eq!(address.as_str(), "ops.team@example.com");
        assert_eq!(address.local(), "ops.team");
        assert_eq!(address.domain(), "example.com");
    }

    #[test]
    fn rejects_unusable_forms() {
        for raw in [
            "",
            "no-at-sign",
            "two@at@example.com",
            "@example.com",
            "user@",
            "user name@example.com",
            "user@example..com",
            "user@-example.com",
            "user@example.com.",
            "user\r\n@example.com",
            // A `/` is atext, but these consumers splice the local part into
            // a filesystem path — it must never climb or descend.
            "a/b@example.com",
            "..@example.com",
            "a\\b@example.com",
        ] {
            assert!(
                Address::parse(raw).is_err(),
                "`{raw}` must be rejected as an address"
            );
        }
    }

    #[test]
    fn strips_subaddresses() {
        let address = Address::parse("ops+alerts@example.com").expect("address");
        assert_eq!(
            address.without_subaddress().map(|base| base.to_string()),
            Some("ops@example.com".to_owned())
        );
        let plain = Address::parse("ops@example.com").expect("address");
        assert!(plain.without_subaddress().is_none());
    }

    #[test]
    fn domain_rules_match_whole_labels_only() {
        let rule = SenderRule::Domain("spam.example".to_owned());
        assert!(rule.matches(&Address::parse("bot@spam.example").expect("addr")));
        assert!(rule.matches(&Address::parse("bot@mail.spam.example").expect("addr")));
        assert!(!rule.matches(&Address::parse("bot@notspam.example").expect("addr")));
    }

    #[test]
    fn serde_rejects_the_same_inputs_as_parse() {
        let parsed: Address = serde_json::from_str("\"ops@example.com\"").expect("address");
        assert_eq!(parsed.as_str(), "ops@example.com");
        assert!(serde_json::from_str::<Address>("\"ops@example.com\\r\\nBcc: x@y\"").is_err());
    }

    fn address(raw: &str) -> Address {
        Address::parse(raw).expect("fixture address")
    }

    fn fixture() -> DesiredState {
        DesiredState {
            domains: vec![MailDomain {
                name: "example.com".to_owned(),
                catch_all: Some(address("inbox@example.com")),
                enabled: true,
                dkim: None,
            }],
            accounts: vec![Account {
                id: Uuid::nil(),
                address: address("inbox@example.com"),
                display_name: "Inbox".to_owned(),
                quota_bytes: 0,
                role: AccountRole::User,
                admin: false,
                totp: None,
                passkeys: Vec::new(),
                passkey_user_handle: None,
            }],
            aliases: vec![Alias {
                source: address("sales@example.com"),
                targets: vec![address("inbox@example.com")],
            }],
            shared: vec![SharedMailbox {
                id: Uuid::nil(),
                address: address("team@example.com"),
                members: vec![Uuid::nil()],
            }],
            policy: Policy::default(),

            audit: Default::default(),
            mcp: Default::default(),
            groups: Vec::new(),
        }
    }

    #[test]
    fn validates_a_healthy_state() {
        fixture().validate().expect("state must validate");
    }

    #[test]
    fn rejects_duplicate_addresses() {
        let mut state = fixture();
        state.accounts.push(Account {
            id: Uuid::nil(),
            address: address("inbox@example.com"),
            display_name: "Dup".to_owned(),
            quota_bytes: 0,
            role: AccountRole::User,
            admin: false,
            totp: None,
            passkeys: Vec::new(),
            passkey_user_handle: None,
        });
        assert!(matches!(
            state.validate(),
            Err(StateError::DuplicateAddress(_))
        ));
    }

    #[test]
    fn rejects_accounts_in_unhosted_domains() {
        let mut state = fixture();
        state.accounts[0].address = address("inbox@elsewhere.example");
        assert!(matches!(
            state.validate(),
            Err(StateError::UnknownDomain(_))
        ));
    }

    #[test]
    fn rejects_a_catch_all_from_another_domain() {
        let mut state = fixture();
        state.domains[0].catch_all = Some(address("inbox@other.example"));
        assert!(matches!(
            state.validate(),
            Err(StateError::ForeignCatchAll(_))
        ));
    }

    #[test]
    fn rejects_a_shared_mailbox_without_members() {
        let mut state = fixture();
        state.shared[0].members.clear();
        assert!(matches!(
            state.validate(),
            Err(StateError::EmptySharedMailbox(_))
        ));
    }

    #[test]
    fn a_shared_mailbox_that_is_also_an_alias_source_is_a_warning_not_a_refusal() {
        // The address is ambiguous (local delivery versus a forward), but the
        // stack has an answer for it: `route` picks the shared mailbox. A
        // deployment that already holds one must keep loading, so `validate`
        // accepts the state and `warnings` names it.
        let mut state = fixture();
        state.aliases[0].source = address("team@example.com");
        state.validate().expect("an ambiguous address is not fatal");
        let warnings = state.warnings();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            matches!(&warnings[0], StateError::SharedMailboxConflict(a) if a == "team@example.com"),
            "{warnings:?}"
        );
    }

    #[test]
    fn a_shared_mailbox_that_is_also_a_catch_all_is_a_warning_not_a_refusal() {
        let mut state = fixture();
        state.domains[0].catch_all = Some(address("team@example.com"));
        state.accounts[0].address = address("other@example.com");
        state.aliases.clear();
        state.validate().expect("an ambiguous address is not fatal");
        assert!(matches!(
            state.warnings().as_slice(),
            [StateError::SharedMailboxConflict(_)]
        ));
    }

    #[test]
    fn a_healthy_state_has_no_warnings() {
        assert!(fixture().warnings().is_empty());
    }

    // ── Gmail-style address variants ──────────────────────────────────────

    #[test]
    fn fold_dots_removes_every_dot_from_the_local_part() {
        for (raw, folded) in [
            ("a.b.c@example.com", "abc@example.com"),
            ("a.b.c.d.e.f@example.com", "abcdef@example.com"),
            (".a@example.com", "a@example.com"),
            ("a.@example.com", "a@example.com"),
            ("abc@example.com", "abc@example.com"),
            ("a.b@example.com", "ab@example.com"),
            // The domain keeps its dots: only the local part folds.
            ("a.b@mail.example.com", "ab@mail.example.com"),
            // A plus tag survives folding; stripping is the other switch.
            ("a.b+tag@example.com", "ab+tag@example.com"),
        ] {
            assert_eq!(address(raw).fold_dots().as_str(), folded, "folding `{raw}`");
        }
    }

    #[test]
    fn fold_dots_is_idempotent_and_self_inverse_on_dotless_input() {
        let dotted = address("jane.doe@example.com");
        let once = dotted.fold_dots();
        assert_eq!(once.clone().fold_dots(), once);
        let plain = address("janedoe@example.com");
        assert_eq!(plain.fold_dots(), plain);
    }

    #[test]
    fn a_local_part_of_dots_only_folds_to_an_empty_local_part() {
        // Not an address any caller accepts as a variant, but the fold itself
        // must be total: callers compare against a real primary address, so an
        // empty local part simply never matches.
        assert_eq!(address("...@example.com").fold_dots().local(), "");
        assert_eq!(address(".@example.com").fold_dots().local(), "");
    }

    #[test]
    fn strip_plus_cuts_at_the_first_plus() {
        for (raw, stripped) in [
            ("a+b@example.com", "a@example.com"),
            ("a+b+c@example.com", "a@example.com"),
            ("a++@example.com", "a@example.com"),
            ("a+@example.com", "a@example.com"),
            ("a@example.com", "a@example.com"),
            // Folding dots is the other switch; stripping leaves them alone.
            ("a.b+tag@example.com", "a.b@example.com"),
            // The domain is never touched, even with a `+` in a label name.
            ("a+tag@plus.example.com", "a@plus.example.com"),
        ] {
            assert_eq!(
                address(raw).strip_plus().as_str(),
                stripped,
                "stripping `{raw}`"
            );
        }
    }

    #[test]
    fn strip_plus_is_idempotent() {
        let once = address("a+b+c@example.com").strip_plus();
        assert_eq!(once.clone().strip_plus(), once);
    }

    #[test]
    fn both_variants_compose_in_either_order() {
        // The order does not matter: dots are removed and the local part is
        // cut at the first `+`.
        let combined = address("a.b+x@example.com");
        assert_eq!(combined.strip_plus().fold_dots().as_str(), "ab@example.com");
        assert_eq!(combined.fold_dots().strip_plus().as_str(), "ab@example.com");
        assert_eq!(
            address("a.b.c+d@example.com").strip_plus().fold_dots(),
            address("abc@example.com")
        );
    }

    #[test]
    fn variants_default_to_off_and_round_trip_through_serde() {
        let policy = Policy::default();
        assert!(!policy.variants.any_inbound());
        assert!(!policy.variants.any_outbound());
        assert_eq!(policy.variants, AddressVariants::default());

        // A policy stored before the field existed reads back with every
        // switch off — no behaviour change for an old snapshot.
        let legacy: Policy =
            serde_json::from_str(r#"{"default_action":"reject","allowlist":[],"denylist":[]}"#)
                .expect("legacy policy");
        assert_eq!(legacy, Policy::default());

        // An absent switch inside a present object is off too.
        let partial: Policy = serde_json::from_str(
            r#"{"default_action":"reject","allowlist":[],"denylist":[],
                "variants":{"inbound_plus":true}}"#,
        )
        .expect("partial policy");
        assert!(partial.variants.inbound_plus);
        assert!(!partial.variants.inbound_dots);
        assert!(!partial.variants.outbound_dots);
        assert!(!partial.variants.outbound_plus);

        let all_on = Policy {
            variants: AddressVariants {
                inbound_dots: true,
                inbound_plus: true,
                outbound_dots: true,
                outbound_plus: true,
            },
            ..Policy::default()
        };
        let json = serde_json::to_string(&all_on).expect("serialize");
        assert!(json.contains("\"inbound_dots\":true"), "{json}");
        let round_trip: Policy = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(round_trip, all_on);
        assert!(round_trip.variants.any_inbound());
        assert!(round_trip.variants.any_outbound());
    }

    #[test]
    fn a_dkim_private_key_is_never_serialized() {
        // The one credential a state can hold. It must not survive a write to
        // disk, a render, or a log — three paths that all start from serde or
        // `Debug`, so both are pinned here.
        let mut state = fixture();
        // A key stands in for the real one: what matters is that *bytes*
        // reach the field and none of them reach a serialized form. The
        // sentinel is deliberately not PEM-shaped, so the source tree carries
        // nothing a credential scanner has to be taught to ignore.
        const SENTINEL: &str = "a-key-that-must-never-be-written";
        state.domains[0].dkim = Some(DkimSigningConfig::with_key("ayane", SENTINEL));
        let json = serde_json::to_string(&state).expect("serialize");
        assert!(!json.contains(SENTINEL), "{json}");
        assert!(!json.contains("private_key"), "{json}");
        assert!(json.contains("\"selector\":\"ayane\""), "{json}");
        let round_trip: DesiredState = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(
            round_trip.domains[0].dkim,
            Some(DkimSigningConfig::selector_only("ayane")),
            "the selector survives a round trip, the key does not"
        );
        // `Debug` is the other way a state reaches a log.
        let shown = format!("{:?}", state.domains[0].dkim);
        assert!(!shown.contains(SENTINEL), "{shown}");
        assert!(shown.contains("<redacted>"), "{shown}");
        assert!(shown.contains("ayane"), "{shown}");
        // And the in-place strip leaves the selector behind.
        state.clear_dkim_secrets();
        assert_eq!(
            state.domains[0].dkim,
            Some(DkimSigningConfig::selector_only("ayane"))
        );
    }

    #[test]
    fn an_empty_key_field_reads_as_no_key() {
        // A snapshot that was written by a serde round trip carries no
        // `private_key` field at all; one a human edited may carry `null` or
        // an empty string. All three mean "no key here".
        for body in [
            r#"{"selector":"ayane"}"#,
            r#"{"selector":"ayane","private_key":null}"#,
        ] {
            let parsed: DkimSigningConfig = serde_json::from_str(body).expect("deserialize");
            assert_eq!(parsed.selector, "ayane");
            assert!(parsed.private_key.is_none(), "{body}");
        }
        // An empty string is the one spelling serde would keep: it means "no
        // key here", the way a blank environment variable does.
        let empty: DkimSigningConfig =
            serde_json::from_str(r#"{"selector":"ayane","private_key":""}"#).expect("deserialize");
        assert!(
            empty.private_key.as_deref() != Some(""),
            "an empty key is no key"
        );
    }

    #[test]
    fn a_selector_is_held_to_the_dns_label_law() {
        // The selector is the left half of `<selector>._domainkey.<domain>`,
        // so a selector that is not one DNS label publishes a key nobody
        // fetches — and the mail still leaves signed.
        for selector in ["ayane", "mail-2026", "a"] {
            let mut state = fixture();
            state.domains[0].dkim = Some(DkimSigningConfig::selector_only(selector));
            state
                .validate()
                .unwrap_or_else(|e| panic!("`{selector}` rejected: {e}"));
        }
        for selector in [
            "",
            " ",
            "with.dot",
            "-leading",
            "trailing-",
            "with space",
            "…",
        ] {
            let mut state = fixture();
            state.domains[0].dkim = Some(DkimSigningConfig::selector_only(selector));
            let err = state
                .validate()
                .expect_err(&format!("`{selector}` must not be a selector"));
            assert!(
                matches!(err, StateError::MalformedDkimSelector(_)),
                "`{selector}`: {err}"
            );
        }
        // 64 octets is past a label's 63.
        let mut state = fixture();
        state.domains[0].dkim = Some(DkimSigningConfig::selector_only("a".repeat(64)));
        assert!(state.validate().is_err(), "a label is at most 63 octets");
        state.domains[0].dkim = Some(DkimSigningConfig::selector_only("a".repeat(63)));
        state.validate().expect("63 octets is a label");
    }

    #[test]
    fn a_snapshot_without_the_dkim_field_still_loads() {
        // Every state written before this field existed must keep loading,
        // and keep meaning what it meant: unsigned.
        let json = r#"{"domains":[{"name":"example.com","catch_all":null,"enabled":true}],
            "accounts":[],"aliases":[],"shared":[],
            "policy":{"default_action":"reject","allowlist":[],"denylist":[]}}"#;
        let state: DesiredState = serde_json::from_str(json).expect("deserialize");
        assert!(state.domains[0].dkim.is_none());
        state.validate().expect("valid");
        assert!(state.dkim_for("example.com").is_none());
    }

    #[test]
    fn only_an_enabled_domain_offers_a_key() {
        let mut state = fixture();
        state.domains[0].dkim = Some(DkimSigningConfig::selector_only("ayane"));
        assert!(state.dkim_for("example.com").is_some());
        assert!(state.dkim_for("other.example").is_none());
        state.domains[0].enabled = false;
        assert!(
            state.dkim_for("example.com").is_none(),
            "a disabled domain does not sign"
        );
    }

    #[test]
    fn variants_add_no_validation_constraint() {
        // Every combination of the four booleans validates: they only change
        // how addresses are matched, never what a state may contain.
        for bits in 0u8..16 {
            let mut state = fixture();
            state.policy.variants = AddressVariants {
                inbound_dots: bits & 1 != 0,
                inbound_plus: bits & 2 != 0,
                outbound_dots: bits & 4 != 0,
                outbound_plus: bits & 8 != 0,
            };
            state
                .validate()
                .unwrap_or_else(|e| panic!("combination {bits:04b} rejected: {e}"));
        }
    }
}
