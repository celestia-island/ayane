//! Shared application state handed to every handler.

use std::collections::HashMap;
use std::sync::Arc;

use crate::auth::AuthState;
use crate::config::Config;
use crate::driver::EngineDriver;
use crate::MailHealth;
use ayane_store::StateStore;

/// Everything a handler needs: the store, the engine driver, the config
/// and the federated sign-in state.
#[derive(Clone)]
pub struct AppState {
    /// Persistent desired-state store.
    pub store: Arc<dyn StateStore>,
    /// How rendered configuration is pushed into the engine.
    pub driver: Arc<dyn EngineDriver>,
    /// Process configuration.
    pub config: Arc<Config>,
    /// The provider catalog, the in-flight sign-ins and the transport.
    pub auth: Arc<AuthState>,
    /// The mail service's health, when this process runs one.
    ///
    /// Set by the entry point after [`crate::engine::start`] returns; `None`
    /// for a process whose mail section is disabled, which is what makes the
    /// disabled shape byte-for-byte the old `/api/health` payload.
    pub mail_health: Option<Arc<MailHealth>>,
    /// The TOTP secrets awaiting their first accepted code, keyed by the
    /// enrolling account's address. In memory on purpose: a restart drops
    /// a half-finished enrolment and the user starts it again — nothing
    /// half-earned survives, and nothing is stored beside real factors.
    pub pending_totp: Arc<std::sync::Mutex<HashMap<String, String>>>,
    /// The WS wire face: the dialect this boot answers in and the
    /// legacy/ambiguous frame counters `/api/health` reports. The WS
    /// dispatch bumps it per frame, health reads it per scrape.
    pub wire: Arc<crate::transport::WireFace>,
}

impl AppState {
    /// The payload `/api/health` answers with.
    #[must_use]
    pub fn health(&self) -> crate::Health {
        let mut health = crate::Health::with_mail(self.mail_health.as_deref().cloned());
        health.wire = self.wire.health();
        health
    }
}
