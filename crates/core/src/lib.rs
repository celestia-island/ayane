//! ayane — the control plane of the Celestia mail service.

//!
//! The crate owns the HTTP surface and the process lifecycle. Routing rules
//! live in `ayane-mail`, the generated daemon configuration lives in
//! `ayane-engine`, the shared data model in `ayane-proto` and persistence in
//! `ayane-store`.
//!
//! ayane speaks SMTP itself: the listener, the spool, the delivery consumer
//! and the outbound transport are [`ayane_smtpd`], and this crate runs them
//! ([`engine`]) when the mail section of the configuration enables them. What
//! is left of the old shape is the rendered Postfix/Dovecot map files — the
//! deployed read path still consumes those — and the management API.

pub use ayane_proto;
pub mod api;
pub mod apply;
pub mod auth;
pub mod config;
pub mod deployment;
pub mod dns;
pub mod driver;
pub mod engine;
pub mod net;
pub mod passkey;
pub mod rpc;
pub mod session;
pub mod state;
pub mod transport;
pub mod webui;

use serde::Serialize;
use state::AppState;

/// Health payload returned by `GET /api/health`.
#[derive(Debug, Clone, Serialize)]
pub struct Health {
    /// Stable service identifier.
    pub service: &'static str,
    /// Liveness marker: `ok` when the process is serving its API and its mail
    /// service (if it runs one), `degraded` when the API is up but the mail
    /// service is not.
    ///
    /// The distinction is the one a supervisor and a panel need: a `degraded`
    /// process is answering — health checks should not restart it in a loop —
    /// while the reason below says what an operator has to fix.
    pub status: &'static str,
    /// Crate version, so a rollout can be verified from the outside.
    pub version: &'static str,
    /// The engine's version line `<semver> <branch>:<hash7>` — the git
    /// identity the build pipeline stamped in, the same line `--version`
    /// prints. This is the fact the webmail status bar renders as its
    /// engine row and a rollout check reads back after a cutover: a panel
    /// whose engine row says one commit while the host runs another is
    /// exactly the 2026-11-29 rollout audit's finding.
    pub engine_version: String,
    /// Which daemons this instance is wired to.
    pub engine: Engine,
    /// The mail service's state, when this process was configured to run one.
    ///
    /// `None` for a process whose mail section is disabled (there is nothing to
    /// report), `Some` with `degraded: None` when it is serving, and `Some` with
    /// a reason when it is not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mail: Option<MailHealth>,
    /// The network placement the panel's status bar shows: the transport
    /// the webmail RPC rides and the region the deployment declares. The
    /// region is a fact of the deployment (an ISO 3166 code from
    /// `AYANE_NETWORK_REGION`), not something the process can invent — an
    /// undeclared region reports `XX`, the family's unknown marker, and
    /// the deployment checklist's job is to declare it.
    pub network: NetworkHealth,
    /// The RPC wire dialect and its dual-read migration counters — the
    /// slice the `strict` cutover is judged on. MUT:wire-health-fields:
    /// deleting the member (or the `health()` wiring that fills it) reds
    /// the health pin — a cutover decided without the counters would be
    /// a guess wearing a checklist's clothes.
    pub wire: WireHealth,
}

/// What `/api/health` says about the RPC wire dialect: the mode this boot
/// answers in, and the two counters the legacy-to-kind migration is
/// judged by (the evernight gateway reports the same shape).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WireHealth {
    /// The dialect (`legacy` / `dual` / `strict`) — the same spelling
    /// `rpc.negotiate` answers with.
    pub mode: String,
    /// Frames read in the legacy shape (no `kind`). The gate the
    /// `strict` cutover waits on: it goes to zero only when no old peer
    /// is left.
    pub legacy_frames: u64,
    /// Legacy frames that carried contradictory JSON-RPC members.
    pub ambiguous_frames: u64,
}

/// The network placement facts `/api/health` reports — the shape the
/// webmail status bar consumes (`transport` is the RPC transport the
/// panel itself rides; `region` the deployment's declared ISO 3166 code).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NetworkHealth {
    /// The transport the webmail RPC surface rides (`ws` today).
    pub transport: String,
    /// The deployment's declared region code, `XX` when undeclared.
    pub region: String,
    /// The network's autonomous system number, when known. Nothing
    /// populates it today; the field exists so the family's health
    /// consumers read one shape.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
}

/// What `/api/health` says about the mail service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MailHealth {
    /// Whether the listeners are serving.
    pub serving: bool,
    /// Why not, when [`MailHealth::serving`] is false.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub degraded: Option<crate::engine::MailDegraded>,
    /// How many listeners are configured.
    pub listeners: usize,
}

impl Default for Health {
    fn default() -> Self {
        Self {
            service: "ayane",
            status: "ok",
            version: env!("CARGO_PKG_VERSION"),
            engine_version: format!(
                "{} {}",
                env!("CARGO_PKG_VERSION"),
                env!("AYANE_BUILD_STAMP")
            ),
            engine: Engine::default(),
            mail: None,
            network: NetworkHealth {
                transport: "ws".to_owned(),
                region: network_region(),
                asn: None,
            },
            wire: WireHealth {
                mode: "dual".to_owned(),
                legacy_frames: 0,
                ambiguous_frames: 0,
            },
        }
    }
}

/// The deployment's declared region: `AYANE_NETWORK_REGION` from the
/// instance's env, trimmed, with the family's unknown marker `XX` for an
/// undeclared (or blank) value. Read per call — a deployment that adds
/// the variable picks it up on the next restart, no rebuild.
#[must_use]
fn network_region() -> String {
    crate::deployment::value("ayane.network_region")
        .or_else(|| std::env::var("AYANE_NETWORK_REGION").ok())
        .map(|region| region.trim().to_owned())
        .filter(|region| !region.is_empty())
        .unwrap_or_else(|| "XX".to_owned())
}

impl Health {
    /// The health payload for a process whose mail section is in `mail`.
    ///
    /// `mail` is `None` when the section is disabled; otherwise it is the one
    /// the process started, and `status` becomes `degraded` when it is not
    /// serving.
    #[must_use]
    pub fn with_mail(mail: Option<MailHealth>) -> Self {
        let serving = mail.as_ref().is_none_or(|mail| mail.serving);
        Self {
            status: if serving { "ok" } else { "degraded" },
            mail,
            ..Self::default()
        }
    }
}

/// The external daemons an instance drives.
#[derive(Debug, Clone, Serialize)]
pub struct Engine {
    /// Mail transfer agent.
    pub mta: &'static str,
    /// IMAP server.
    pub imap: &'static str,
    /// Content filter (spam, DKIM, antivirus hook).
    pub filter: &'static str,
}

impl Default for Engine {
    fn default() -> Self {
        Self {
            // The self-written mail plane: SMTP in and out, IMAP (UIDPLUS /
            // CONDSTORE / QRESYNC) and the maildir read path all live in
            // `ayane-smtpd` (the same process under `AYANE_MAIL_ENABLED=1`);
            // content filtering is the rspamd sidecar. The retired
            // Postfix/Dovecot rig names these fields answered with (the
            // 2026-11-29 rollout audit caught the health payload still
            // reporting them) name daemons this repository no longer runs.
            mta: "ayane-smtpd",
            imap: "ayane-smtpd",
            filter: "rspamd",
        }
    }
}

/// Build the HTTP application.
///
/// Kept separate from the binary entry point so tests can drive it with
/// `tower` without binding a socket.
pub fn app(state: AppState) -> axum::Router {
    api::router(state)
}
