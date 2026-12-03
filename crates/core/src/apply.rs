//! Render → diff → write → reload.
//!
//! The apply loop is the only writer of engine configuration. It renders the
//! whole desired state into memory, byte-compares each file against what is on
//! disk, rewrites only what changed (with strict permissions on secrets), then
//! asks the driver to reload the daemons. Rendering twice from one state is
//! byte-identical, so an unchanged state rewrites nothing.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use ayane_engine::{
    dovecot_passwd, postfix_sender_denylist, postfix_sender_login_maps,
    postfix_variant_alias_regexp, postfix_virtual_aliases, postfix_virtual_domains,
    postfix_virtual_mailboxes, rspamd_local_domains,
};
use ayane_proto::DesiredState;
use ayane_store::StoredState;

use crate::driver::EngineDriver;

/// Why an apply failed before any reload was attempted.
#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    /// The stored state does not validate.
    #[error("state does not validate: {0}")]
    Invalid(String),
    /// The filesystem refused a write.
    #[error("io: {0}")]
    Io(String),
    /// The engine could not be reloaded at all (an engine that is not running).
    #[error("reload: {0}")]
    Reload(String),
}

/// One rendered file: relative path under the state dir, contents, unix mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedFile {
    /// Path relative to the state dir, e.g. `config/postfix/virtual_domains`.
    pub rel_path: String,
    /// Full file contents (deterministic for a given state).
    pub contents: String,
    /// Unix permission bits to enforce on write.
    pub mode: u32,
}

/// What happened to one file during apply.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct FileOutcome {
    /// Path relative to the state dir.
    pub path: String,
    /// Whether the on-disk content changed.
    pub changed: bool,
}

/// The full apply report.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ApplyReport {
    /// Per-file outcomes (every rendered file, changed or not).
    pub files: Vec<FileOutcome>,
    /// Per-service reload outcomes; empty when the engine was absent.
    pub reloaded: Vec<crate::driver::ServiceReload>,
    /// Non-fatal notes (e.g. engine not running yet).
    pub warnings: Vec<String>,
}

/// The state snapshot every consumer of the routing table reads: the delivery
/// consumer, the outbound signers, and (in the split deployment) the listener
/// started by `ayane-smtpd --serve`.
///
/// It is rendered from the same `StoredState` as the map files and written with
/// the same diff-then-write rule, so it is never a second source of truth — it
/// is the one the processes that are *not* this one read.
pub const SNAPSHOT_PATH: &str = "desired-state.json";

/// Render every engine file from one stored state.
///
/// # Errors
///
/// Returns [`ApplyError::Invalid`] when the stored state does not validate.
/// An account WITHOUT a password hash is not an error (2026-12-02 ruling):
/// it simply renders no passwd line — see the loop below.
pub fn render_all(
    store: &dyn ayane_store::StateStore,
    stored: &StoredState,
) -> Result<Vec<RenderedFile>, ApplyError> {
    let state: &DesiredState = &stored.desired;
    state
        .validate()
        .map_err(|e| ApplyError::Invalid(e.to_string()))?;

    // Human accounts carry their stored hash. Shared mailboxes log in with
    // a server-minted machine credential (members reach them through the
    // webmail, which knows the credential); the hash is derived at render
    // time, so rotating the store secret re-renders deterministically.
    // An account with NO password hash is a legitimate shape since the
    // 2026-12-02 ruling: mailboxes are reached through the federated
    // sign-in (Celestia ID) and never hold a password of their own, and
    // the system addresses (postmaster, contact) are delivery targets
    // that nobody signs in as. Such an account gets NO passwd line — the
    // mail face answers "no such user" for it, which is the honest answer
    // — instead of aborting the whole apply.
    let mut passwd_entries: Vec<(&ayane_proto::Address, &str)> = Vec::new();
    for account in &state.accounts {
        if let Some(hash) = stored.password_hash(&account.address) {
            passwd_entries.push((&account.address, hash));
        }
    }
    let mut shared_hashes: Vec<(ayane_proto::Address, String)> = Vec::new();
    for shared in &state.shared {
        if let Ok(plain) = store.shared_imap_password(shared.address.as_str()) {
            if let Ok(hash) = ayane_store::password::hash_password(&plain) {
                shared_hashes.push((shared.address.clone(), hash));
            }
        }
    }
    let shared_refs: Vec<(&ayane_proto::Address, &str)> = shared_hashes
        .iter()
        .map(|(address, hash)| (address, hash.as_str()))
        .collect();
    passwd_entries.extend(shared_refs);

    Ok(vec![
        RenderedFile {
            rel_path: "config/postfix/virtual_domains".to_owned(),
            contents: postfix_virtual_domains(state),
            mode: 0o644,
        },
        RenderedFile {
            rel_path: "config/postfix/virtual_mailboxes".to_owned(),
            contents: postfix_virtual_mailboxes(state),
            mode: 0o644,
        },
        RenderedFile {
            rel_path: "config/postfix/virtual_aliases".to_owned(),
            contents: postfix_virtual_aliases(state),
            mode: 0o644,
        },
        RenderedFile {
            // Consulted after the literal alias map (that is the order
            // `virtual_alias_maps` gives them), and empty — a no-op map —
            // unless an inbound variant switch is on. It is the only table
            // that folds an address: with `inbound_plus` off no `+` row is
            // rendered, so nothing in the stack folds a tag.
            rel_path: "config/postfix/variant_aliases".to_owned(),
            contents: postfix_variant_alias_regexp(state),
            mode: 0o644,
        },
        RenderedFile {
            rel_path: "config/postfix/sender_denylist".to_owned(),
            contents: postfix_sender_denylist(state),
            mode: 0o644,
        },
        RenderedFile {
            // Which envelope sender each authenticated user may use —
            // consulted by reject_sender_login_mismatch on the
            // submission ports. An account that is absent here cannot
            // send at all through 587 (the map is the authority).
            rel_path: "config/postfix/sender_login".to_owned(),
            contents: postfix_sender_login_maps(state),
            mode: 0o644,
        },
        RenderedFile {
            rel_path: "config/dovecot/passwd".to_owned(),
            contents: dovecot_passwd(passwd_entries),
            mode: 0o600,
        },
        RenderedFile {
            rel_path: "config/rspamd/options.inc".to_owned(),
            contents: rspamd_local_domains(state),
            mode: 0o644,
        },
    ])
}

/// Write changed files under `state_dir` and reload the engine.
///
/// # Errors
///
/// Returns [`ApplyError`] when rendering, validation or the filesystem fails.
/// Reload problems are reported in the report (and as warnings), not as errors:
/// a cold engine that has not been started yet must not fail the first apply.
pub async fn apply(
    store: &dyn ayane_store::StateStore,
    state_dir: &std::path::Path,
    stored: &StoredState,
    driver: std::sync::Arc<dyn EngineDriver>,
) -> Result<ApplyReport, ApplyError> {
    let rendered = render_all(store, stored)?;
    let mut files = Vec::with_capacity(rendered.len());
    let mut changed_any = false;

    for file in &rendered {
        let target: PathBuf = state_dir.join(&file.rel_path);
        let existing = tokio::fs::read(&target).await.ok();
        let same = existing
            .as_ref()
            .is_some_and(|bytes| bytes == file.contents.as_bytes());
        if !same {
            if let Some(parent) = target.parent() {
                tokio::fs::create_dir_all(parent)
                    .await
                    .map_err(|e| ApplyError::Io(format!("{}: {e}", parent.display())))?;
            }
            tokio::fs::write(&target, &file.contents)
                .await
                .map_err(|e| ApplyError::Io(format!("{}: {e}", target.display())))?;
            let perms = std::fs::Permissions::from_mode(file.mode);
            tokio::fs::set_permissions(&target, perms)
                .await
                .map_err(|e| ApplyError::Io(format!("{}: {e}", target.display())))?;
            changed_any = true;
        }
        files.push(FileOutcome {
            path: file.rel_path.clone(),
            changed: !same,
        });
    }

    // The routing snapshot the mail service reads: the delivery consumer and
    // the outbound signers are separate processes (or separate readers of one
    // directory) in the split deployment, and this file is how they know what
    // the store says — the same role `state/desired-state.json` plays for
    // `ayane-smtpd --deliver`. It is written by the same diff-then-write rule as
    // the rendered maps, so an apply that changed nothing rewrites nothing here
    // either, and a consumer that polls it sees the change without being told.
    //
    // The snapshot carries NO TOTP secrets: the mail-plane consumers read
    // routing and signer facts, and none of them authenticate a user by a
    // factor — the IMAP/submission verifier reads the STORE live
    // (`StoreVerifier`), not this file. A factor's secret is a bearer
    // second factor; serializing it here would hand every enrolled code's
    // seed to a world-readable file on every admin apply click. Stripped
    // per account, and the file's mode tightened to 0o600 — this snapshot
    // is operational state, not public documentation.
    let mut snapshot_desired = stored.desired.clone();
    for account in &mut snapshot_desired.accounts {
        account.totp = None;
    }
    let snapshot = RenderedFile {
        rel_path: SNAPSHOT_PATH.to_owned(),
        contents: serde_json::to_string_pretty(&snapshot_desired)
            .map_err(|e| ApplyError::Io(format!("state snapshot: {e}")))?,
        mode: 0o600,
    };
    let target = state_dir.join(&snapshot.rel_path);
    let existing = tokio::fs::read(&target).await.ok();
    let same = existing
        .as_ref()
        .is_some_and(|bytes| bytes == snapshot.contents.as_bytes());
    if !same {
        if let Some(parent) = target.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| ApplyError::Io(format!("{}: {e}", parent.display())))?;
        }
        tokio::fs::write(&target, &snapshot.contents)
            .await
            .map_err(|e| ApplyError::Io(format!("{}: {e}", target.display())))?;
        let perms = std::fs::Permissions::from_mode(snapshot.mode);
        tokio::fs::set_permissions(&target, perms)
            .await
            .map_err(|e| ApplyError::Io(format!("{}: {e}", target.display())))?;
        changed_any = true;
    }
    files.push(FileOutcome {
        path: snapshot.rel_path,
        changed: !same,
    });

    let _ = changed_any;
    let mut warnings = Vec::new();
    let reloaded = match tokio::task::spawn_blocking(move || driver.reload()).await {
        Ok(Ok(list)) => list,
        Ok(Err(e)) => {
            warnings.push(e);
            Vec::new()
        }
        Err(e) => {
            warnings.push(format!("reload task: {e}"));
            Vec::new()
        }
    };

    Ok(ApplyReport {
        files,
        reloaded,
        warnings,
    })
}
