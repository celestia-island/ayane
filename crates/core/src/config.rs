//! Process configuration.
//!
//! Every knob is an environment variable so the container image stays
//! configuration-free: the deployment layer (compose / systemd) passes values,
//! the control plane stores everything else in its embedded store.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use ayane_smtpd::ListenerRole;

/// The WS JSON-RPC dialect spelling, re-exported so the transport and the
/// tests name one type: this crate never invents its own wire-mode enum.
pub use plana::jsonrpc::WireMode;

/// Default bind address for local development.
///
/// The port is a *candidate*: the deployment ledger assigns the real one when
/// the service is deployed, and `AYANE_LISTEN` overrides it there.
pub const DEFAULT_LISTEN: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 3023);

/// Default on-disk state location (store database, rendered config, maildirs
/// are all rooted here in a single-host dev deployment).
pub const DEFAULT_STATE_DIR: &str = "state";

/// Default compose file of the **retired** Postfix/Dovecot rig.
///
/// Nothing in this process reads it any more (the mail service is
/// [`ayane_smtpd`](crate::engine)), but `AYANE_COMPOSE_FILE` still names it so
/// an existing deployment's environment file keeps parsing, and so the dev rig
/// (`just engine-up`) has one knob rather than two.
pub const DEFAULT_COMPOSE_FILE: &str = "deploy/docker-compose.yml";

/// The spool, as a sibling of the mail root — never inside it.
///
/// The two are separate roots because a maildir's `tmp/`, `new/`, `cur/` and
/// `corrupt/` are the spool's own directory names: a spool *inside* the mail
/// root is the failure block ⑤ taught, and
/// [`Deliverer::check_roots`](ayane_smtpd::Deliverer::check_roots) refuses it.
pub const DEFAULT_SPOOL_DIR: &str = "spool";

/// Where delivered mail lands, as a sibling of the spool.
pub const DEFAULT_MAIL_ROOT: &str = "mail";

/// One SMTP listener the mail service binds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailListener {
    /// `inbound` (port 25 posture), `submission` (587 with STARTTLS),
    /// `submissions-tls` (465, implicit TLS) or `imap` (143 with STARTTLS, or
    /// 993 with `imap-tls=`).
    ///
    /// A mail role is served by [`ayane_smtpd::serve`]; `imap` is served by
    /// [`ayane_smtpd::serve_imap`]. The two are one configuration surface
    /// because they are one service — the same credential check, the same TLS
    /// files, the same mail root — and an operator who writes the IMAP port in
    /// a second variable would be the one who lets them disagree.
    pub role: ListenerRole,
    /// The address to bind.
    pub listen: SocketAddr,
    /// The role's name, kept as written for error text.
    pub role_name: String,
    /// The certificate chain (PEM) this listener presents.
    pub tls_cert: Option<PathBuf>,
    /// The private key for [`MailListener::tls_cert`].
    pub tls_key: Option<PathBuf>,
    /// A mail role's implicit-TLS switch, unused by `imap`.
    ///
    /// An `imap@…` entry decides *when* TLS starts with `imap-tls=1` (993:
    /// the handshake precedes the greeting) or `imap-tls=0` / absent (143:
    /// `STARTTLS`, and no password before it). A mail role's implicit TLS is
    /// part of the role (`submissions-tls`), not an option, so this is `None`
    /// for it.
    pub imap_tls: Option<bool>,
}

/// The mail service's configuration: the part of the process that speaks SMTP.
///
/// Off unless [`MailConfig::enabled`] was asked for
/// (`AYANE_MAIL_ENABLED=1`). The default value is inert: no listener, no spool,
/// no roots — a process started without it behaves exactly as the control plane
/// did before the mail engine existed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailConfig {
    /// Whether the mail service runs in this process at all.
    pub enabled: bool,
    /// The name in the greeting, `Received:` and the DMARC `authserv-id`.
    pub hostname: String,
    /// The listeners to bind, in order.
    pub listeners: Vec<MailListener>,
    /// Where messages await delivery (default `state/spool`).
    pub spool_root: PathBuf,
    /// Where delivered mail lands (default `state/mail`).
    pub mail_root: PathBuf,
    /// The state snapshot the delivery consumer and the outbound signers read
    /// (default `state/desired-state.json`, written by every apply).
    ///
    /// It must be the file the apply writes — under `AYANE_STATE_DIR`, named
    /// [`crate::apply::SNAPSHOT_PATH`]. A value anywhere else is refused at
    /// start (degraded, cause `state_path`): a consumer reading a file nothing
    /// writes routes by a table that never changes, and every apply would
    /// silently reach the listener and not the delivery.
    pub state_path: PathBuf,
    /// The `SIZE` ceiling for a message.
    pub max_message_size: u64,
    /// The header-section bound.
    pub max_header_bytes: u64,
    /// Concurrent connections per client address.
    pub per_ip_limit: usize,
    /// The retry horizon (RFC 5321 §4.5.4.1 says five days).
    pub retry_max_age_seconds: u64,
    /// The attempt cap (`0` = the policy's own cap).
    pub retry_max_attempts: u32,
    /// The per-mailbox quota, `0` for none.
    pub quota_bytes: u64,
    /// How long the delivery loop sleeps between passes when nothing is due.
    pub delivery_interval_seconds: u64,
    /// Whether remote recipients leave the machine over SMTP.
    pub outbound: bool,
    /// The port the outbound transport connects to (25, the MX default).
    pub smtp_port: u16,
    /// The environment variable template each domain's DKIM key is read from
    /// (`{domain}`, dots spelled `_`).
    pub dkim_key_env: Option<String>,
    /// The rspamd scan endpoint (`AYANE_MAIL_RSPAMD_URL`, e.g.
    /// `http://127.0.0.1:11333/scan`); unset or empty disables the content
    /// scan entirely — no client, no connection, no behaviour change.
    pub rspamd_url: Option<String>,
    /// The scan's total timeout in milliseconds
    /// (`AYANE_MAIL_RSPAMD_TIMEOUT_MS`, default 5000: the sender is waiting
    /// at the `DATA`-end, and the scanner's own task timeout is 8s).
    pub rspamd_timeout_ms: u64,
    /// The rspamd `Password:` header (`AYANE_MAIL_RSPAMD_PASSWORD`) for a
    /// controller worker; a normal worker needs none.
    pub rspamd_password: Option<String>,
    /// Whether a mail service that cannot start stops the *process*.
    ///
    /// Off by default: the control plane keeps serving and
    /// `/api/health` carries the reason ([`crate::engine::MailDegraded`]). A
    /// deployment that wants its supervisor to see a failed start as a failed
    /// process sets `AYANE_MAIL_REQUIRE_START=1`.
    pub require_start: bool,
}

impl Default for MailConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            hostname: "localhost".to_owned(),
            listeners: Vec::new(),
            // `state/spool` and `state/mail`: siblings, never nested, which is
            // what `check_roots` insists on. The paths are resolved against
            // `AYANE_STATE_DIR` by `from_env`, so this default is the
            // *relative* form.
            spool_root: PathBuf::from(DEFAULT_STATE_DIR).join(DEFAULT_SPOOL_DIR),
            mail_root: PathBuf::from(DEFAULT_STATE_DIR).join(DEFAULT_MAIL_ROOT),
            state_path: PathBuf::from(DEFAULT_STATE_DIR).join("desired-state.json"),
            max_message_size: 25 * 1024 * 1024,
            max_header_bytes: ayane_smtpd::server::DEFAULT_MAX_HEADER_BYTES,
            per_ip_limit: 8,
            retry_max_age_seconds: 5 * 24 * 3600,
            retry_max_attempts: 0,
            quota_bytes: 0,
            delivery_interval_seconds: 30,
            outbound: false,
            smtp_port: ayane_smtpd::outbound::SMTP_PORT,
            dkim_key_env: None,
            rspamd_url: None,
            rspamd_timeout_ms: 5_000,
            rspamd_password: None,
            require_start: false,
        }
    }
}

/// Why the environment could not be turned into a [`Config`].
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// `AYANE_LISTEN` is present but not a socket address.
    #[error("AYANE_LISTEN `{value}` is not a socket address")]
    Listen {
        /// The raw value.
        value: String,
        /// The parser error.
        #[source]
        source: std::net::AddrParseError,
    },
    /// `AYANE_MAIL_LISTENERS` names a listener that is not
    /// `role@addr[,cert=PATH][,key=PATH]`, or an `imap` listener whose
    /// `imap-tls=` is not a boolean.
    #[error(
        "AYANE_MAIL_LISTENERS: `{value}` is not `role@addr[,cert=PATH][,key=PATH]` \
         (roles: inbound, submission, submissions-tls, imap; listeners are \
         separated by `;`)"
    )]
    MailListen {
        /// The raw value.
        value: String,
    },
    /// A `AYANE_MAIL_*` numeric knob is not a number.
    #[error("AYANE_MAIL_{name} `{value}` is not a number")]
    MailNumber {
        /// The knob's name, without the prefix.
        name: &'static str,
        /// The raw value.
        value: String,
    },
    /// The RPC wire dialect (config file `ayane.rpc_wire_mode` / env
    /// `PLANA_RPC_WIRE_MODE`) is present but is not `legacy`/`dual`/`strict`.
    /// Refused at start: a typo that silently fell back to the default would
    /// run a dialect the operator never asked for, and a `strict` cutover
    /// judged on a server that quietly stayed `dual` would pass old peers
    /// the cutover was meant to refuse.
    #[error("PLANA_RPC_WIRE_MODE `{value}` is not `legacy`/`dual`/`strict`")]
    WireMode {
        /// The raw value.
        value: String,
    },
    /// `AYANE_MAIL_ENABLED` is not a boolean.
    #[error("AYANE_MAIL_ENABLED `{value}` is not `1`/`0`/`true`/`false`")]
    MailEnabled {
        /// The raw value.
        value: String,
    },
    /// `AYANE_MAIL_RSPAMD_URL` is set but is not a plain
    /// `http://host[:port][/path]` endpoint. Refused at start, like a
    /// malformed listener line: a misparsed filter endpoint that silently
    /// disabled itself would be a filter scanning nothing, with no log line
    /// to say so.
    #[error("AYANE_MAIL_RSPAMD_URL `{value}` is not a plain `http://host[:port][/path]` URL")]
    MailRspamd {
        /// The raw value.
        value: String,
    },
}

/// Environment-driven configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Address the HTTP API binds to.
    pub listen: SocketAddr,
    /// `tracing` filter directive.
    pub log_filter: String,
    /// Root directory for the store and rendered engine configuration.
    pub state_dir: PathBuf,
    /// Bearer-style admin token protecting the management API
    /// (`X-Admin-Token`); management endpoints answer 503 while unset.
    pub admin_token: Option<String>,
    /// The WebAuthn relying-party id — config key `ayane.webauthn_rp_id`
    /// (env fallback `AYANE_WEBAUTHN_RP_ID`), typically the panel's host. Unset means the deployment offers no passkey
    /// ceremonies: every passkey RPC answers `Passkey.NotConfigured` and
    /// the login page offers no passkey entry — the chest posture, where
    /// an unconfigured host is simply not asked for a credential.
    pub webauthn_rp_id: Option<String>,
    /// The browser origins — config key `ayane.webauthn_origins` (env
    /// fallback `AYANE_WEBAUTHN_ORIGINS`, comma-separated, scheme + host
    /// [+ port]) ceremonies must have been run from. Empty
    /// with an RP id set defaults to the RP id's canonical https origin.
    pub webauthn_origins: Vec<String>,
    /// The authenticator-facing name — config key `ayane.webauthn_rp_name`
    /// (env fallback `AYANE_WEBAUTHN_RP_NAME`); defaults
    /// to the crate's own name when unset.
    pub webauthn_rp_name: Option<String>,
    /// Compose file of the engine containers (for reloads).
    pub compose_file: PathBuf,
    /// TLS certificate chain (PEM) the cert check reads: the leaf's
    /// validity drives the 域名与证书 page. Absent disables the check.
    pub cert_file: Option<PathBuf>,
    /// The mail service (listeners, spool, delivery, outbound); disabled by
    /// default.
    pub mail: MailConfig,
    /// The WS JSON-RPC wire dialect — config key `ayane.rpc_wire_mode`
    /// (env fallback `PLANA_RPC_WIRE_MODE`, the family-canonical name
    /// plana-rpc-server spells). `legacy` answers only the old envelope,
    /// `dual` (the default) reads both shapes and answers in the caller's,
    /// `strict` refuses the old shape outright — the end of the migration,
    /// entered only when the fleet's `legacy_frames` say no old peer is
    /// left.
    pub rpc_wire_mode: WireMode,
}

impl Config {
    /// Read the configuration from the process environment.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] when a variable is set but cannot be parsed.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(&|key| match crate::deployment::value(key) {
            Some(found) => Some(found),
            // Declared keys: the env fall-through translates the file key to
            // its legacy env name (the backwards-compatibility leg, used by
            // tests that pin the parse rules). Undeclared keys: the env IS
            // their source (boot roots and credentials).
            None => crate::deployment::env_fallback(key),
        })
    }

    /// The same knobs over an injected lookup — the seam that keeps the
    /// hard-cut rules testable without installing the process-global store.
    /// `RUST_LOG` stays a direct environment read (the tracing subscriber's
    /// own convention). Note: this lookup answers ONLY declared keys; boot
    /// roots and the dynamic per-provider DKIM numeric knobs need the
    /// composite adapter `from_env` builds.
    pub fn from_lookup(lookup: &dyn Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let listen = match lookup("ayane.listen") {
            Some(raw) => raw
                .parse()
                .map_err(|source| ConfigError::Listen { value: raw, source })?,
            None => DEFAULT_LISTEN,
        };
        let log_filter =
            lookup("ayane.log").unwrap_or_else(|| "ayane=info,tower_http=warn".to_owned());
        let state_dir = PathBuf::from(
            lookup("ayane.state_dir").unwrap_or_else(|| DEFAULT_STATE_DIR.to_owned()),
        );
        let admin_token = lookup("ayane.admin_token");
        // Passkey ceremonies: undeclared keys, so the composite adapter's
        // env fall-through derives `AYANE_WEBAUTHN_*` from the file key.
        let webauthn_rp_id = lookup("ayane.webauthn_rp_id")
            .map(|raw| raw.trim().to_owned())
            .filter(|raw| !raw.is_empty());
        let webauthn_rp_name = lookup("ayane.webauthn_rp_name")
            .map(|raw| raw.trim().to_owned())
            .filter(|raw| !raw.is_empty());
        let webauthn_origins = lookup("ayane.webauthn_origins")
            .map(|raw| {
                raw.split(',')
                    .map(|origin| origin.trim().to_owned())
                    .filter(|origin| !origin.is_empty())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let compose_file = PathBuf::from(
            lookup("ayane.compose_file").unwrap_or_else(|| DEFAULT_COMPOSE_FILE.to_owned()),
        );
        let cert_file = lookup("ayane.cert_file").map(PathBuf::from);
        let mail = mail_from_env(&state_dir, lookup)?;
        // The dialect is boot configuration: fail fast on a name that is
        // none of the three, exactly like a malformed listener line —
        // parsing it per frame instead would leave every decision to the
        // moment a peer connects.
        let rpc_wire_mode = match lookup("ayane.rpc_wire_mode") {
            Some(raw) => {
                let trimmed = raw.trim();
                plana_rpc_server::parse_wire_mode(trimmed).map_err(|_| ConfigError::WireMode {
                    value: trimmed.to_owned(),
                })?
            }
            None => WireMode::Dual,
        };
        Ok(Self {
            listen,
            log_filter,
            state_dir,
            admin_token,
            webauthn_rp_id,
            webauthn_rp_name,
            webauthn_origins,
            compose_file,
            cert_file,
            mail,
            rpc_wire_mode,
        })
    }

    /// Path of the embedded store database.
    #[must_use]
    pub fn store_path(&self) -> PathBuf {
        self.state_dir.join("store").join("ayane.redb")
    }
}

/// The mail section, read from the `AYANE_MAIL_*` variables.
///
/// Every path defaults to a sibling under `state_dir`, so a deployment that
/// turns the mail service on and says nothing else gets a coherent
/// single-host layout — spool and mail root apart, snapshot where the apply
/// loop writes it.
fn mail_from_env(
    state_dir: &Path,
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<MailConfig, ConfigError> {
    let mut mail = MailConfig::default();
    if let Some(raw) = lookup("ayane.mail_enabled") {
        mail.enabled = match raw.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => true,
            "0" | "false" | "no" | "off" | "" => false,
            _ => return Err(ConfigError::MailEnabled { value: raw }),
        };
    }
    mail.hostname = lookup("ayane.mail_hostname").unwrap_or(mail.hostname);
    mail.spool_root = path_or(
        lookup("ayane.mail_spool_root"),
        state_dir,
        DEFAULT_SPOOL_DIR,
    );
    mail.mail_root = path_or(lookup("ayane.mail_root"), state_dir, DEFAULT_MAIL_ROOT);
    mail.state_path = path_or(lookup("ayane.mail_state"), state_dir, "desired-state.json");
    if let Some(raw) = lookup("ayane.mail_listeners") {
        // `;` separates listeners; `,` separates a listener's own options
        // (`cert=…,key=…`). The two are different punctuation because they are
        // different things: with one of them, `inbound@:25,cert=…,key=…` parses
        // as three listeners and a TLS listener cannot be written down at all —
        // which is what this grammar's first version did.
        for entry in raw.split(';').filter(|entry| !entry.trim().is_empty()) {
            mail.listeners.push(parse_listener(entry)?);
        }
    }
    mail.max_message_size = number("MAX_MESSAGE_SIZE", mail.max_message_size)?;
    mail.max_header_bytes = number("MAX_HEADER_BYTES", mail.max_header_bytes)?;
    mail.per_ip_limit = number::<usize>("PER_IP_LIMIT", mail.per_ip_limit)?;
    mail.retry_max_age_seconds = number("RETRY_MAX_AGE_SECONDS", mail.retry_max_age_seconds)?;
    mail.retry_max_attempts = number("RETRY_MAX_ATTEMPTS", mail.retry_max_attempts)?;
    mail.quota_bytes = number("QUOTA_BYTES", mail.quota_bytes)?;
    mail.delivery_interval_seconds =
        number("DELIVERY_INTERVAL_SECONDS", mail.delivery_interval_seconds)?;
    mail.smtp_port = number("SMTP_PORT", mail.smtp_port)?;
    if let Some(raw) = lookup("ayane.mail_outbound") {
        mail.outbound = matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        );
    }
    mail.dkim_key_env = lookup("ayane.mail_dkim_key_env");
    mail.rspamd_timeout_ms = number("RSPAMD_TIMEOUT_MS", mail.rspamd_timeout_ms)?;
    mail.rspamd_url = lookup("ayane.mail_rspamd_url")
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    mail.rspamd_password = lookup("ayane.mail_rspamd_password").filter(|value| !value.is_empty());
    if let Some(url) = &mail.rspamd_url {
        // The syntax is refused here (start-up failure, not degraded:
        // this is a configuration error, the same class as `MailListen`),
        // while an unreachable scanner at *runtime* is the scan's own
        // fail-open + counter. The client itself is built per listener
        // by the engine.
        ayane_smtpd::rspamd::parse_endpoint(url)
            .map_err(|_| ConfigError::MailRspamd { value: url.clone() })?;
    }
    if let Some(raw) = lookup("ayane.mail_require_start") {
        mail.require_start = matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        );
    }
    Ok(mail)
}

/// A path from the environment, or `state_dir/leaf`.
fn path_or(value: Option<String>, state_dir: &Path, leaf: &str) -> PathBuf {
    match value {
        Some(value) if !value.trim().is_empty() => PathBuf::from(value),
        _ => state_dir.join(leaf),
    }
}

/// A numeric knob, or its default when unset.
fn number<T: std::str::FromStr>(name: &'static str, default: T) -> Result<T, ConfigError> {
    // The per-provider DKIM numeric knob is a DB-driven DYNAMIC name
    // (`AYANE_MAIL_<PROVIDER>`): the key table can never enumerate
    // operator-invented names, so this knob keeps the environment as its
    // source (documented in `crate::deployment`).
    match std::env::var(format!("AYANE_MAIL_{name}")) {
        Ok(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse()
            .map_err(|_| ConfigError::MailNumber { name, value: raw }),
        _ => Ok(default),
    }
}

/// One `role@addr[,cert=PATH][,key=PATH]` entry.
///
/// The separator between entries is `;` (see `AYANE_MAIL_LISTENERS` above): the
/// `,` inside an entry belongs to the entry, which is what lets a TLS listener
/// name both files without the parser reading them as listeners of their own.
fn parse_listener(entry: &str) -> Result<MailListener, ConfigError> {
    let entry = entry.trim();
    let mut parts = entry.split('@');
    let role_name = parts.next().unwrap_or_default().trim().to_owned();
    let rest = parts.next().unwrap_or_default().trim().to_owned();
    if rest.is_empty() || parts.next().is_some() {
        return Err(ConfigError::MailListen {
            value: entry.to_owned(),
        });
    }
    let role = match role_name.as_str() {
        "inbound" => ListenerRole::Inbound,
        "submission" => ListenerRole::Submission,
        "submissions-tls" | "submissions" => ListenerRole::SubmissionsTls,
        "imap" => ListenerRole::Imap,
        _ => {
            return Err(ConfigError::MailListen {
                value: entry.to_owned(),
            })
        }
    };
    // `addr[,cert=PATH][,key=PATH]` — the listener's own options, which is what
    // the `,` is for. A listener is separated from the next one by `;`.
    let mut fields = rest.split(',');
    let address = fields.next().unwrap_or_default().trim();
    let listen = address.parse().map_err(|_| ConfigError::MailListen {
        value: entry.to_owned(),
    })?;
    let mut tls_cert = None;
    let mut tls_key = None;
    let mut imap_tls = None;
    for field in fields {
        let field = field.trim();
        if let Some(value) = field.strip_prefix("cert=") {
            tls_cert = Some(PathBuf::from(value));
        } else if let Some(value) = field.strip_prefix("key=") {
            tls_key = Some(PathBuf::from(value));
        } else if let Some(value) = field.strip_prefix("imap-tls=") {
            // Only an IMAP listener has the choice, and saying so on any other
            // one is a typo worth reporting rather than ignoring.
            imap_tls = match value.trim() {
                "1" | "true" | "yes" | "on" => Some(true),
                "0" | "false" | "no" | "off" => Some(false),
                _ => {
                    return Err(ConfigError::MailListen {
                        value: entry.to_owned(),
                    })
                }
            };
        } else if !field.is_empty() {
            return Err(ConfigError::MailListen {
                value: entry.to_owned(),
            });
        }
    }
    if imap_tls.is_some() && role != ListenerRole::Imap {
        return Err(ConfigError::MailListen {
            value: entry.to_owned(),
        });
    }
    Ok(MailListener {
        role,
        listen,
        role_name,
        tls_cert,
        tls_key,
        imap_tls,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The scan endpoint's parse is a startup decision, not a runtime one:
    /// malformed is refused with [`ConfigError::MailRspamd`], blank and
    /// unset are the feature being off. The variables set here are this
    /// test's alone; the one other `AYANE_MAIL_*` variable any core test
    /// touches is the DKIM template, which this test never asserts on.
    #[test]
    fn a_malformed_scan_url_refuses_to_start_rather_than_scanning_nothing() {
        // This test pins the env-parsing rules of the mail section, so its
        // lookup reads the process environment — the pre-migration source
        // these rules were written for. MUT:mail-env-parse-rules.
        // The lookup translates the new key namespace back to the retired
        // env names (`ayane.mail_rspamd_url` → `AYANE_MAIL_RSPAMD_URL`) —
        // this is the pre-migration behaviour the parse rules were written
        // for, and MUT:mail-env-parse-rules reds if the translation is lost.
        let env_lookup = |key: &str| -> Option<String> {
            let env_name = if let Some(suffix) = key.strip_prefix("ayane.") {
                format!("AYANE_{}", suffix.to_uppercase())
            } else {
                key.to_string()
            };
            std::env::var(env_name).ok()
        };

        std::env::set_var("AYANE_MAIL_RSPAMD_URL", "https://127.0.0.1:11333");
        let err = mail_from_env(Path::new("state"), &env_lookup).expect_err("https is refused");
        assert!(matches!(err, ConfigError::MailRspamd { .. }), "{err:?}");
        assert!(err.to_string().contains("AYANE_MAIL_RSPAMD_URL"), "{err}");

        std::env::set_var("AYANE_MAIL_RSPAMD_URL", "http://127.0.0.1:11333/scan");
        let mail = mail_from_env(Path::new("state"), &env_lookup).expect("a plain http URL parses");
        assert_eq!(
            mail.rspamd_url.as_deref(),
            Some("http://127.0.0.1:11333/scan")
        );
        assert_eq!(mail.rspamd_timeout_ms, 5_000, "the default total timeout");

        std::env::set_var("AYANE_MAIL_RSPAMD_URL", "   ");
        let mail =
            mail_from_env(Path::new("state"), &env_lookup).expect("blank is a value, not an error");
        assert_eq!(mail.rspamd_url, None, "blank means the scan is off");

        std::env::set_var("AYANE_MAIL_RSPAMD_TIMEOUT_MS", "soon");
        let err =
            mail_from_env(Path::new("state"), &env_lookup).expect_err("a bad number is refused");
        assert!(matches!(err, ConfigError::MailNumber { .. }), "{err:?}");

        std::env::remove_var("AYANE_MAIL_RSPAMD_URL");
        std::env::remove_var("AYANE_MAIL_RSPAMD_TIMEOUT_MS");
        let mail = mail_from_env(Path::new("state"), &|_| None).expect("unset is the off state");
        assert_eq!(mail.rspamd_url, None);
        assert_eq!(mail.rspamd_password, None);
    }

    /// The wire dialect pins, over the injected lookup (the seam
    /// `from_env` feeds file-then-env through): unset is `dual`, each of
    /// the three names parses, anything else refuses the boot. MUT when
    /// noted on the individual assertions.
    #[test]
    fn the_wire_mode_lookup_is_fail_fast_with_dual_default() {
        let config = |value: Option<&str>| {
            Config::from_lookup(&|key| {
                if key == "ayane.rpc_wire_mode" {
                    value.map(str::to_owned)
                } else {
                    None
                }
            })
            .expect("config")
        };
        assert_eq!(config(None).rpc_wire_mode, WireMode::Dual);
        assert_eq!(config(Some("dual")).rpc_wire_mode, WireMode::Dual);
        assert_eq!(config(Some("legacy")).rpc_wire_mode, WireMode::Legacy);
        assert_eq!(config(Some("strict")).rpc_wire_mode, WireMode::Strict);
        assert_eq!(
            config(Some("  strict  ")).rpc_wire_mode,
            WireMode::Strict,
            "surrounding whitespace is not part of the name"
        );
        // MUT:wire-mode-failfast — mapping an unknown name to the default
        // instead of refusing reds this: a typo would boot a dialect the
        // operator never asked for, and the strict cutover would be judged
        // on a server that quietly stayed dual.
        let err =
            Config::from_lookup(&|key| (key == "ayane.rpc_wire_mode").then(|| "duel".to_owned()))
                .expect_err("an unknown wire-mode name refuses the boot");
        assert!(matches!(err, ConfigError::WireMode { .. }), "{err:?}");
        assert!(err.to_string().contains("duel"), "{err}");
    }
}
