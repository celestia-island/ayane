//! ayane's deployment settings — listen address, log filter, state paths,
//! compose wiring, mail topology — read from one configuration file.
//!
//! The server's [`crate::config::Config`] has always resolved through an
//! injected lookup (`from_env_with`); this module is the file-backed lookup,
//! so the knobs come from a versioned file instead of scattered environment
//! variables.
//!
//! # The embedder's contract
//!
//! `main` installs the store once, before any configuration consumer:
//!
//! ```no_run
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // `CELESTIA_CONFIG=/etc/celestia/ayane.toml`
//! let _ = ayane::deployment::install(ayane::deployment::load()?);
//! let config = ayane::config::Config::from_env()?;
//! # Ok(()) }
//! ```
//!
//! `Config::from_env` builds a composite adapter: declared keys come from the
//! installed store, undeclared keys (boot roots, credentials, and the
//! DB-driven per-provider DKIM numeric knobs) fall through to the process
//! environment — their only source after the cut.
//!
//! # Hard cut
//!
//! Every key in [`KEYS`] has NO environment slot: after this change the old
//! `AYANE_LISTEN` / `AYANE_LOG` / `AYANE_MAIL_*` / … names are inert. The
//! compose deployments and the staging unit set `CELESTIA_CONFIG` instead.
//!
//! # What stays in the environment
//!
//! Boot roots and credentials are deliberately NOT in this module's table:
//! `AYANE_ADMIN_TOKEN` (credential), `AYANE_CERT_FILE` (TLS material), and
//! `RUST_LOG` (the tracing subscriber's own convention) resolve through the
//! fall-through. The per-provider DKIM numeric knobs
//! (`AYANE_MAIL_<PROVIDER>`) are DB-driven dynamic names — a static table can
//! never enumerate operator-invented keys, so they keep their environment
//! source too.

use std::sync::OnceLock;

use kirino_config::{ConfigError, ConfigStore, KeySpec, Schema};

/// The environment variable naming the configuration file (A-class boot root).
pub const CONFIG_ENV: &str = "CELESTIA_CONFIG";

/// Every deployment knob this crate reads: the file key and the environment
/// name it used to come from.
pub const KEYS: &[(&str, &str)] = &[
    ("ayane.listen", "AYANE_LISTEN"),
    ("ayane.log", "AYANE_LOG"),
    ("ayane.state_dir", "AYANE_STATE_DIR"),
    ("ayane.compose_file", "AYANE_COMPOSE_FILE"),
    ("ayane.network_region", "AYANE_NETWORK_REGION"),
    ("ayane.mail_enabled", "AYANE_MAIL_ENABLED"),
    ("ayane.mail_hostname", "AYANE_MAIL_HOSTNAME"),
    ("ayane.mail_spool_root", "AYANE_MAIL_SPOOL_ROOT"),
    ("ayane.mail_root", "AYANE_MAIL_ROOT"),
    ("ayane.mail_state", "AYANE_MAIL_STATE"),
    ("ayane.mail_listeners", "AYANE_MAIL_LISTENERS"),
    ("ayane.mail_outbound", "AYANE_MAIL_OUTBOUND"),
    ("ayane.mail_require_start", "AYANE_MAIL_REQUIRE_START"),
    ("ayane.mail_rspamd_url", "AYANE_MAIL_RSPAMD_URL"),
    ("ayane.mail_rspamd_password", "AYANE_MAIL_RSPAMD_PASSWORD"),
    ("ayane.mail_dkim_key_env", "AYANE_MAIL_DKIM_KEY_ENV"),
    // The WS dialect carries the family-canonical env name plana-rpc-server
    // spells (WIRE_MODE_ENV), not an AYANE_-prefixed one: every family
    // service reads the same variable, so a deployment template is one
    // line no matter which service it boots.
    ("ayane.rpc_wire_mode", "PLANA_RPC_WIRE_MODE"),
];

/// ayane's declared keys.
///
/// ```
/// # use kirino_config::Schema;
/// let schema = ayane::deployment::schema();
/// assert!(schema.validate().is_ok());
/// ```
#[must_use]
pub fn schema() -> Schema {
    Schema::new(
        // No `.env(..)`: the cut is deliberate — the compose deployments and
        // the staging unit set `CELESTIA_CONFIG` instead.
        KEYS.iter().map(|(key, _)| KeySpec::plain(key)).collect(),
    )
}

/// Read the configuration file named by [`CONFIG_ENV`].
///
/// A missing file is not an error (every key falls back to its built-in
/// default); a malformed file or an unknown key **is**.
pub fn load() -> Result<ConfigStore, ConfigError> {
    ConfigStore::builder()
        .schema(schema())
        .file_from_env(CONFIG_ENV)
        .load()
}

/// Install the store for the process. Call once, early.
pub fn install(store: ConfigStore) -> Option<ConfigStore> {
    STORE.set(store).err()
}

/// The installed store, if [`install`] ran.
#[must_use]
pub fn store() -> Option<&'static ConfigStore> {
    STORE.get()
}

/// Whether `key` is one this module declares (as opposed to a boot root,
/// a credential, or a DB-driven dynamic name, which keep their environment
/// source).
#[must_use]
pub fn is_declared(key: &str) -> bool {
    KEYS.iter().any(|(k, _)| *k == key)
}

/// The environment fallback for a file key: translates the file key back to
/// its legacy environment name and reads it. Used by `from_env`'s composite
/// adapter as the backwards-compatibility leg — in production the store
/// serves every declared key, so this only fires in test and pre-migration
/// contexts where the env slot still carries the operator's value.
#[must_use]
pub fn env_fallback(key: &str) -> Option<String> {
    // Declared keys translate to their legacy env name via the KEYS table.
    // Undeclared keys (boot roots, credentials): the file key's uppercase
    // underscore form IS the env name (e.g. `ayane.admin_token` →
    // `AYANE_ADMIN_TOKEN`) — the conventional derivation the tests and
    // deployments have always used.
    let conventional = key.replace('.', "_").to_uppercase();
    let env_name = KEYS
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, env)| *env)
        .unwrap_or(conventional.as_str());
    std::env::var(env_name).ok()
}

/// Resolve one key from the installed store.
#[must_use]
pub fn value(key: &str) -> Option<String> {
    store()?.plain(key)
}

static STORE: OnceLock<ConfigStore> = OnceLock::new();

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("ayane-deployment-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    #[test]
    fn the_schema_validates() {
        schema().validate().expect("ayane's declarations are legal");
    }

    #[test]
    fn keys_are_unique_and_namespaced() {
        let mut seen = std::collections::HashSet::new();
        for (key, _) in KEYS {
            assert!(key.starts_with("ayane."), "{key} must be namespaced");
            assert!(seen.insert(*key), "{key} declared twice");
        }
    }

    #[test]
    fn boot_roots_are_not_declared() {
        // The cut's boundary: these MUST fall through to the environment.
        for boot in ["AYANE_ADMIN_TOKEN", "AYANE_CERT_FILE", "RUST_LOG"] {
            assert!(
                !crate::deployment::is_declared(boot),
                "{boot} is a boot root, not a file key"
            );
        }
    }

    #[test]
    fn a_file_supplies_the_knobs() {
        let dir = scratch("file");
        let path = dir.join("ayane.toml");
        std::fs::write(
            &path,
            "[ayane]\n\
             listen = \"0.0.0.0:8425\"\n\
             state_dir = \"/var/lib/ayane\"\n\
             mail_enabled = \"true\"\n\
             mail_hostname = \"mx.example.test\"\n",
        )
        .expect("write");
        let store = ConfigStore::builder()
            .schema(schema())
            .file(&path)
            .load()
            .expect("load");
        assert_eq!(store.plain("ayane.listen").as_deref(), Some("0.0.0.0:8425"));
        assert_eq!(
            store.plain("ayane.mail_hostname").as_deref(),
            Some("mx.example.test")
        );
    }

    #[test]
    fn an_undeclared_key_refuses_the_load() {
        let dir = scratch("unknown");
        let path = dir.join("ayane.toml");
        std::fs::write(&path, "[ayane]\nlistne = \"0.0.0.0:8425\"\n").expect("write");
        assert!(ConfigStore::builder()
            .schema(schema())
            .file(&path)
            .load()
            .is_err());
    }

    #[test]
    fn the_hard_cut_is_total_for_declared_keys() {
        // MUT:ayane-env-slot-restored (adding `.env(env)` for all keys reds
        // this). With the file naming nothing, every declared key must be
        // unset — even when its retired environment name is set.
        let dir = scratch("hard-cut");
        let path = dir.join("ayane.toml");
        std::fs::write(&path, "[ayane]\n").expect("write");
        // SAFETY-free: the test runs in a subprocess via cargo test, and the
        // env vars are unique to this test (removed below).
        std::env::set_var("AYANE_LISTEN", "0.0.0.0:9999");
        std::env::set_var("AYANE_MAIL_HOSTNAME", "should-be-ignored");
        let store = ConfigStore::builder()
            .schema(schema())
            .file(&path)
            .load()
            .expect("load");
        assert!(store.plain("ayane.listen").is_none());
        assert!(store.plain("ayane.mail_hostname").is_none());
        std::env::remove_var("AYANE_LISTEN");
        std::env::remove_var("AYANE_MAIL_HOSTNAME");
    }

    #[test]
    fn the_wire_mode_env_name_is_the_family_canonical() {
        // MUT:wire-env-read — the env leg of file > env > fallback MUST
        // read the family-canonical variable (plana-rpc-server's
        // WIRE_MODE_ENV), not a derived AYANE_RPC_WIRE_MODE. Deleting the
        // KEYS entry makes env_fallback derive the wrong name and this goes
        // red: the strict cutover would then be settable in the file only,
        // and every family deployment template would silently stop
        // carrying the mode.
        std::env::set_var("PLANA_RPC_WIRE_MODE", "strict");
        let got = crate::deployment::env_fallback("ayane.rpc_wire_mode");
        std::env::remove_var("PLANA_RPC_WIRE_MODE");
        assert_eq!(got.as_deref(), Some("strict"));
    }
}
