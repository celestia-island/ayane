//! The configuration audit behind the panel's config badge.
//!
//! Pure: every fact arrives as an argument, so the checks are unit-tested
//! without a resolver, a store, or a filesystem beyond the temp files a test
//! writes itself. The caller — the `admin.health.config` RPC — gathers the
//! facts (the live store, the applied snapshot, the listener TLS material,
//! the certificate file, the DKIM key resolution) and this module turns them
//! into the problem list the sidebar badge counts and the domains page's
//! health module renders.
//!
//! What is deliberately NOT here: live DNS checks (the wizard's `dns.check`
//! owns those — a badge polling resolvers flickers with every network
//! hiccup) and the engine's runtime state (the footer's status light already
//! says whether the mail service is serving; this audit says what the
//! *configuration* gets wrong, including the mistakes the engine would only
//! confess to at its next start).
//!
//! # The two-step contract with the engine
//!
//! Signing is what this audit is mostly about, and the DKIM leg walks the
//! exact two steps the engine's startup walks: resolve the key the way
//! [`ayane_smtpd::outbound::key_material`] resolves it (inline or `_FILE`),
//! then build the signer the way [`ayane_smtpd::outbound::Signer::rsa`]
//! builds it. The listener TLS leg hands each listener's pair to
//! [`ayane_smtpd::tls::load_tls`], the loader the engine itself starts with.
//! A diagnostic that re-implements those steps answers for a slightly
//! different deployment than the one running; reusing them cannot drift.

use std::collections::BTreeMap;

use ayane_proto::DesiredState;
use ayane_store::StoredState;
use serde::Serialize;

use crate::config::MailListener;

/// One problem the audit found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigIssue {
    /// Stable machine id (`dkim.key-missing`, `cert.expired`, …). The panel
    /// keys its localized label on this; an id the panel does not know
    /// renders as itself, so a new check never shows up blank.
    pub id: &'static str,
    /// `error` — the deployment is broken or about to be — or `warn`:
    /// working today, will bite.
    pub severity: &'static str,
    /// The hosted domain the issue is about, when it is per-domain.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// What was found, in one line. English, like every machine-written
    /// detail this panel renders (the DNS wizard's `detail` column is the
    /// precedent); the localized framing lives in the panel.
    pub summary: String,
}

/// The mail-side facts the audit grades, gathered by the caller from the
/// process configuration.
pub struct MailFacts<'a> {
    /// Whether the mail service runs at all. With the section off, signing,
    /// the snapshot and listener material are inert configuration — the
    /// engine that would consume them is not running — and none of it is a
    /// problem; only the state's own legality and the certificate file are
    /// still graded.
    pub enabled: bool,
    /// Whether remote recipients leave over SMTP. A receiving-only
    /// deployment signs nothing by choice, so a missing selector is not its
    /// problem.
    pub outbound: bool,
    /// The DKIM key variable template (`AYANE_MAIL_DKIM_KEY_ENV`), when the
    /// deployment configured one.
    pub dkim_template: Option<&'a str>,
    /// The listeners as configured: each TLS-capable entry's file pair is
    /// loaded through the engine's own loader.
    pub listeners: &'a [MailListener],
}

/// Grade one deployment's configuration.
///
/// The reply is ordered errors first — the badge counts rows either way,
/// and the health module's top row should be the one that is actually
/// broken.
pub fn audit(
    stored: &StoredState,
    snapshot: Option<&DesiredState>,
    mail: MailFacts<'_>,
    cert: Option<Result<crate::net::CertStatus, String>>,
    key_of: &mut dyn FnMut(&str) -> Option<String>,
) -> Vec<ConfigIssue> {
    let mut errors: Vec<ConfigIssue> = Vec::new();
    let mut warns: Vec<ConfigIssue> = Vec::new();

    // The state must be legal. Every other check stands on it: a snapshot
    // that validate() refuses is the one problem that can make the rest of
    // the report lie.
    if let Err(err) = stored.desired.validate() {
        errors.push(ConfigIssue {
            id: "state.invalid",
            severity: "error",
            domain: None,
            summary: format!("the stored state does not validate: {err}"),
        });
    }

    // The listeners are borrowed out before `mail` moves into the signing
    // leg — one owner, two consumers, and the borrow checker gets a say
    // before the reviewer does.
    let listeners = mail.listeners;
    if mail.enabled {
        audit_signing(stored, mail, key_of, &mut errors, &mut warns);
        audit_snapshot(stored, snapshot, &mut warns);
        audit_listeners(listeners, &mut errors);
    }

    match cert {
        Some(Ok(status)) if status.days_left < 0 => errors.push(ConfigIssue {
            id: "cert.expired",
            severity: "error",
            domain: None,
            summary: format!(
                "the TLS certificate expired {} day(s) ago",
                -status.days_left
            ),
        }),
        Some(Ok(status)) if status.days_left <= 14 => warns.push(ConfigIssue {
            id: "cert.expiring",
            severity: "warn",
            domain: None,
            summary: format!("the TLS certificate expires in {} day(s)", status.days_left),
        }),
        Some(Ok(_)) => {}
        Some(Err(err)) => errors.push(ConfigIssue {
            id: "cert.unreadable",
            severity: "error",
            domain: None,
            summary: format!("the certificate file cannot be read: {err}"),
        }),
        None => {}
    }

    errors.append(&mut warns);
    errors
}

/// The signing leg: every enabled domain either says why it does not sign
/// (no selector, receiving-only) or its key must resolve and parse — the
/// exact two steps the engine's startup performs, so the badge reports what
/// the engine will actually do at its next start.
fn audit_signing(
    stored: &StoredState,
    mail: MailFacts<'_>,
    key_of: &mut dyn FnMut(&str) -> Option<String>,
    errors: &mut Vec<ConfigIssue>,
    warns: &mut Vec<ConfigIssue>,
) {
    for domain in &stored.desired.domains {
        if !domain.enabled {
            continue;
        }
        let Some(dkim) = domain.dkim.as_ref() else {
            if mail.outbound {
                warns.push(ConfigIssue {
                    id: "dkim.selector-missing",
                    severity: "warn",
                    domain: Some(domain.name.clone()),
                    summary: format!(
                        "{} accepts mail but signs nothing: no DKIM selector is configured",
                        domain.name
                    ),
                });
            }
            continue;
        };
        let Some(template) = mail.dkim_template else {
            errors.push(ConfigIssue {
                id: "dkim.key-missing",
                severity: "error",
                domain: Some(domain.name.clone()),
                summary: format!(
                    "{} declares selector {} but no key template is configured \
                     (AYANE_MAIL_DKIM_KEY_ENV): the engine can never load a key for it",
                    domain.name, dkim.selector
                ),
            });
            continue;
        };
        let variable = ayane_smtpd::outbound::dkim_env_name(template, &domain.name);
        let Some(pem) = key_of(&variable) else {
            errors.push(ConfigIssue {
                id: "dkim.key-missing",
                severity: "error",
                domain: Some(domain.name.clone()),
                summary: format!(
                    "{}: selector {} has no key — neither {variable} nor {variable}_FILE \
                     is set in the environment",
                    domain.name, dkim.selector
                ),
            });
            continue;
        };
        if let Err(err) = ayane_smtpd::outbound::Signer::rsa(&domain.name, &dkim.selector, &pem) {
            errors.push(ConfigIssue {
                id: "dkim.key-invalid",
                severity: "error",
                domain: Some(domain.name.clone()),
                summary: format!(
                    "{}: the key under {variable} is not a usable PEM: {err}",
                    domain.name
                ),
            });
        }
    }
}

/// The applied-snapshot leg: the store is what the panel edits, the snapshot
/// file is what the delivery consumer routes by and what the signers load
/// at start. A store the last apply has not seen is working-today config
/// whose next restart will quietly disagree with the panel.
fn audit_snapshot(
    stored: &StoredState,
    snapshot: Option<&DesiredState>,
    warns: &mut Vec<ConfigIssue>,
) {
    let Some(applied) = snapshot else {
        warns.push(ConfigIssue {
            id: "apply.no-snapshot",
            severity: "warn",
            domain: None,
            summary: "no applied routing snapshot yet — run admin.apply so the \
                      engine routes (and signs) by this state"
                .to_owned(),
        });
        return;
    };
    let applied: BTreeMap<String, Option<String>> = applied
        .domains
        .iter()
        .map(|domain| {
            (
                domain.name.to_ascii_lowercase(),
                domain.dkim().map(|dkim| dkim.selector.clone()),
            )
        })
        .collect();
    let drifted: Vec<String> = stored
        .desired
        .domains
        .iter()
        .filter(|domain| {
            let want = domain.dkim.as_ref().map(|dkim| dkim.selector.clone());
            applied
                .get(&domain.name.to_ascii_lowercase())
                .map(|got| got.as_ref())
                != Some(want.as_ref())
        })
        .map(|domain| domain.name.clone())
        .collect();
    if !drifted.is_empty() {
        warns.push(ConfigIssue {
            id: "apply.dkim-stale",
            severity: "warn",
            domain: None,
            summary: format!(
                "the applied snapshot's DKIM selectors do not match the store for {} — \
                 apply, then restart (signers load at start)",
                drifted.join(", ")
            ),
        });
    }
}

/// The listener TLS leg: each TLS-capable listener's file pair must load
/// through the engine's own loader, because "loads today" is the only
/// answer the next start will accept. A listener that names only one of
/// the two files is refused by the parser's shape rules at start — the
/// audit says so before the restart does.
fn audit_listeners(listeners: &[MailListener], errors: &mut Vec<ConfigIssue>) {
    for listener in listeners {
        let (cert, key) = (&listener.tls_cert, &listener.tls_key);
        match (cert, key) {
            (None, None) => {}
            _ if cert.is_none() || key.is_none() => errors.push(ConfigIssue {
                id: "tls.unloadable",
                severity: "error",
                domain: None,
                summary: format!(
                    "listener {}: cert= and key= must be named together",
                    listener.listen
                ),
            }),
            _ => {
                // `unwrap`-free by construction: the arm above excluded the
                // one-sided shapes.
                if let Err(err) = ayane_smtpd::tls::load_tls(
                    cert.as_ref().expect("cert named"),
                    key.as_ref().expect("key named"),
                ) {
                    errors.push(ConfigIssue {
                        id: "tls.unloadable",
                        severity: "error",
                        domain: None,
                        summary: format!("listener {}: {err}", listener.listen),
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The throwaway RSA-2048 pair `crates/smtpd/tests/outbound.rs` signs
    /// with (registered in `_ledger/tool-exemptions.md`); it authenticates
    /// nothing. The `include_str!` path is the same one `engine.rs`'s tests
    /// use — the fixture is shared, not copied.
    const FIXTURE_KEY: &str = include_str!("../../smtpd/tests/fixtures/dkim-private.pem");
    /// The throwaway self-signed pair `smtpd::tls`'s own tests load.
    const TEST_CERT: &str = include_str!("../../smtpd/tests/fixtures/test-cert.pem");
    const TEST_KEY: &str = include_str!("../../smtpd/tests/fixtures/test-key.pem");

    fn domain(name: &str, selector: Option<&str>) -> ayane_proto::MailDomain {
        ayane_proto::MailDomain {
            name: name.to_owned(),
            catch_all: None,
            enabled: true,
            dkim: selector.map(ayane_proto::DkimSigningConfig::selector_only),
        }
    }

    fn state(domains: Vec<ayane_proto::MailDomain>) -> StoredState {
        StoredState {
            desired: ayane_proto::DesiredState {
                domains,
                ..Default::default()
            },
            password_hashes: Default::default(),
            external_identities: Vec::new(),
        }
    }

    fn facts<'a>(
        enabled: bool,
        outbound: bool,
        template: Option<&'a str>,
        listeners: &'a [MailListener],
    ) -> MailFacts<'a> {
        MailFacts {
            enabled,
            outbound,
            dkim_template: template,
            listeners,
        }
    }

    /// The key resolution the healthy fixtures use: the template's one
    /// substituted name carries the fixture key, nothing else resolves.
    fn fixture_keys(variable: &str) -> Option<String> {
        (variable == "AYANE_DKIM_KEY_example_test").then(|| FIXTURE_KEY.to_owned())
    }

    fn listen(addr: &str, tls: Option<(&str, &str)>) -> MailListener {
        MailListener {
            role: ayane_smtpd::ListenerRole::SubmissionsTls,
            listen: addr.parse().expect("listen addr"),
            role_name: "submissions-tls".to_owned(),
            tls_cert: tls.map(|(cert, _)| std::path::PathBuf::from(cert)),
            tls_key: tls.map(|(_, key)| std::path::PathBuf::from(key)),
            imap_tls: None,
        }
    }

    /// Temp files that remove themselves, for the TLS loader.
    struct TempDir(std::path::PathBuf);
    impl TempDir {
        fn with(pairs: &[(&str, &str)]) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let path =
                std::env::temp_dir().join(format!("ayane-health-{}-{nanos}", std::process::id()));
            std::fs::create_dir_all(&path).expect("mkdir");
            for (name, contents) in pairs {
                std::fs::write(path.join(name), contents).expect("write fixture");
            }
            Self(path)
        }
        fn path(&self, name: &str) -> std::path::PathBuf {
            self.0.join(name)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn cert_days(days: i64) -> Option<Result<crate::net::CertStatus, String>> {
        Some(Ok(crate::net::CertStatus {
            subject: "CN=example.test".to_owned(),
            issuer: "CN=test".to_owned(),
            not_after: 0,
            days_left: days,
        }))
    }

    #[test]
    fn a_wholesome_deployment_audits_clean() {
        let dir = TempDir::with(&[("cert.pem", TEST_CERT), ("key.pem", TEST_KEY)]);
        let stored = state(vec![domain("example.test", Some("ayane"))]);
        let applied = ayane_proto::DesiredState {
            domains: vec![domain("example.test", Some("ayane"))],
            ..Default::default()
        };
        let listeners = [listen(
            "127.0.0.1:1465",
            Some((
                dir.path("cert.pem").to_str().expect("utf8"),
                dir.path("key.pem").to_str().expect("utf8"),
            )),
        )];
        let items = audit(
            &stored,
            Some(&applied),
            facts(true, true, Some("AYANE_DKIM_KEY_{domain}"), &listeners),
            cert_days(90),
            &mut fixture_keys,
        );
        assert!(items.is_empty(), "nothing to report: {items:?}");
    }

    #[test]
    fn an_enabled_domain_without_a_selector_warns_only_when_it_sends() {
        let stored = state(vec![domain("example.test", None)]);
        let sending = audit(
            &stored,
            None,
            facts(true, true, None, &[]),
            None,
            &mut |_| None,
        );
        assert_eq!(
            sending.iter().map(|i| i.id).collect::<Vec<_>>(),
            // Signing first, then the apply leg — the audit's section order.
            vec!["dkim.selector-missing", "apply.no-snapshot"],
        );
        // Receiving-only: signing nothing is the deployment's choice.
        let receiving = audit(
            &stored,
            Some(&stored.desired),
            facts(true, false, None, &[]),
            None,
            &mut |_| None,
        );
        assert!(
            receiving.is_empty(),
            "a receiving-only deployment does not sign by choice: {receiving:?}"
        );

        // And a disabled mail section makes the whole signing leg inert.
        let disabled = audit(
            &stored,
            None,
            facts(false, false, None, &[]),
            None,
            &mut |_| None,
        );
        assert!(disabled.is_empty(), "{disabled:?}");
    }

    #[test]
    fn a_selector_without_a_key_names_both_spellings() {
        let stored = state(vec![domain("example.test", Some("ayane"))]);
        let items = audit(
            &stored,
            Some(&stored.desired),
            facts(true, true, Some("AYANE_DKIM_KEY_{domain}"), &[]),
            None,
            &mut |_| None,
        );
        assert_eq!(items.len(), 1, "{items:?}");
        assert_eq!(items[0].id, "dkim.key-missing");
        assert!(items[0].summary.contains("AYANE_DKIM_KEY_example_test"));
        assert!(items[0].summary.contains("_FILE"));
    }

    #[test]
    fn a_deployment_without_a_key_template_can_never_sign() {
        let stored = state(vec![domain("example.test", Some("ayane"))]);
        let items = audit(
            &stored,
            Some(&stored.desired),
            facts(true, true, None, &[]),
            None,
            &mut fixture_keys,
        );
        assert_eq!(items.len(), 1, "{items:?}");
        assert_eq!(items[0].id, "dkim.key-missing");
        assert!(
            items[0].summary.contains("AYANE_MAIL_DKIM_KEY_ENV"),
            "{items:?}"
        );
    }

    #[test]
    fn a_key_that_will_not_parse_is_an_error_not_a_warn() {
        let stored = state(vec![domain("example.test", Some("ayane"))]);
        let items = audit(
            &stored,
            Some(&stored.desired),
            facts(true, true, Some("AYANE_DKIM_KEY_{domain}"), &[]),
            None,
            &mut |variable| {
                (variable == "AYANE_DKIM_KEY_example_test").then(|| "not a pem".to_owned())
            },
        );
        assert_eq!(items.len(), 1, "{items:?}");
        assert_eq!(items[0].id, "dkim.key-invalid");
    }

    #[test]
    fn a_selector_the_snapshot_has_not_seen_is_stale() {
        let stored = state(vec![domain("example.test", Some("ayane"))]);
        // The snapshot carries a DIFFERENT selector: the engine's signers
        // (loaded at start) disagree with the panel.
        let applied = ayane_proto::DesiredState {
            domains: vec![domain("example.test", Some("old"))],
            ..Default::default()
        };
        let items = audit(
            &stored,
            Some(&applied),
            facts(true, true, Some("AYANE_DKIM_KEY_{domain}"), &[]),
            None,
            &mut fixture_keys,
        );
        assert_eq!(
            items.iter().map(|i| i.id).collect::<Vec<_>>(),
            vec!["apply.dkim-stale"],
            "{items:?}"
        );
        assert!(items[0].summary.contains("example.test"), "{items:?}");

        // And a snapshot the store agrees with raises nothing.
        let agree = audit(
            &stored,
            Some(&stored.desired),
            facts(true, true, Some("AYANE_DKIM_KEY_{domain}"), &[]),
            None,
            &mut fixture_keys,
        );
        assert!(agree.is_empty(), "{agree:?}");
    }

    #[test]
    fn listener_tls_material_is_loaded_the_way_the_engine_loads_it() {
        let good = TempDir::with(&[("cert.pem", TEST_CERT), ("key.pem", TEST_KEY)]);
        let listeners = [
            listen(
                "127.0.0.1:1465",
                Some((
                    good.path("cert.pem").to_str().expect("utf8"),
                    good.path("key.pem").to_str().expect("utf8"),
                )),
            ),
            // One-sided: the shape the parser accepts and the start refuses.
            listen(
                "127.0.0.1:2465",
                Some((good.path("cert.pem").to_str().expect("utf8"), "missing")),
            ),
            listen("127.0.0.1:3465", None),
        ];
        let stored = state(vec![]);
        let items = audit(
            &stored,
            Some(&stored.desired),
            facts(true, false, None, &listeners),
            None,
            &mut |_| None,
        );
        assert_eq!(
            items.iter().map(|i| i.id).collect::<Vec<_>>(),
            vec!["tls.unloadable"],
            "the good pair loads; the one-sided listener is the only error: {items:?}"
        );
        assert!(items[0].summary.contains("127.0.0.1:2465"), "{items:?}");

        // A file that does not exist is the same id, with the path named.
        let missing = [listen(
            "127.0.0.1:465",
            Some((
                good.path("gone.pem").to_str().expect("utf8"),
                good.path("key.pem").to_str().expect("utf8"),
            )),
        )];
        let items = audit(
            &stored,
            Some(&stored.desired),
            facts(true, false, None, &missing),
            None,
            &mut |_| None,
        );
        assert_eq!(items.len(), 1, "{items:?}");
        assert!(items[0].summary.contains("gone.pem"), "{items:?}");
    }

    #[test]
    fn the_certificate_leg_mirrors_the_expiry_badge_the_page_shows() {
        let stored = state(vec![]);
        let applied = stored.desired.clone();

        let expired = audit(
            &stored,
            Some(&applied),
            facts(false, false, None, &[]),
            cert_days(-3),
            &mut |_| None,
        );
        assert_eq!(expired[0].id, "cert.expired");
        assert!(matches!(expired[0].severity, "error"));

        let expiring = audit(
            &stored,
            Some(&applied),
            facts(false, false, None, &[]),
            cert_days(14),
            &mut |_| None,
        );
        assert_eq!(expiring[0].id, "cert.expiring");
        assert!(matches!(expiring[0].severity, "warn"));

        let fresh = audit(
            &stored,
            Some(&applied),
            facts(false, false, None, &[]),
            cert_days(15),
            &mut |_| None,
        );
        assert!(fresh.is_empty(), "{fresh:?}");

        let broken = audit(
            &stored,
            Some(&applied),
            facts(false, false, None, &[]),
            Some(Err("no such file".to_owned())),
            &mut |_| None,
        );
        assert_eq!(broken[0].id, "cert.unreadable");
    }

    #[test]
    fn an_illegal_state_is_reported_and_shadows_nothing() {
        // A selector label that cannot be a DNS name: validate() refuses it,
        // and the audit carries that refusal as its top row even though the
        // signing leg would have opinions too.
        let stored = state(vec![domain("example.test", Some("-bad-"))]);
        let items = audit(
            &stored,
            Some(&stored.desired),
            facts(true, true, Some("AYANE_DKIM_KEY_{domain}"), &[]),
            None,
            &mut fixture_keys,
        );
        assert_eq!(items[0].id, "state.invalid", "{items:?}");
        assert!(matches!(items[0].severity, "error"));
    }

    #[test]
    fn errors_sort_ahead_of_warns() {
        let dir = TempDir::with(&[("cert.pem", TEST_CERT), ("key.pem", TEST_KEY)]);
        let stored = state(vec![
            domain("warned.test", None),
            domain("broken.test", Some("ayane")),
        ]);
        let listeners = [listen(
            "127.0.0.1:1465",
            Some((
                dir.path("cert.pem").to_str().expect("utf8"),
                dir.path("gone.pem").to_str().expect("utf8"),
            )),
        )];
        let items = audit(
            &stored,
            Some(&stored.desired),
            facts(true, true, Some("AYANE_DKIM_KEY_{domain}"), &listeners),
            cert_days(2),
            &mut |variable| {
                (variable == "AYANE_DKIM_KEY_broken_test").then(|| FIXTURE_KEY.to_owned())
            },
        );
        let severities: Vec<&str> = items.iter().map(|i| i.severity).collect();
        assert_eq!(
            severities,
            vec!["error", "warn", "warn"],
            "errors first: {items:?}"
        );
    }
}
