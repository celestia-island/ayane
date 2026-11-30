//! Verifies the positive path: an installed store feeds `value()`.
//!
//! Separate binary on purpose — `deployment::install` writes a
//! process-global `OnceLock`, so it must only ever run where nothing else in
//! the process depends on an empty store; installing inside the unit-test
//! process would occupy it permanently and make the "nothing installed"
//! assumptions of the deployment unit tests depend on test ordering.

use ayane::deployment;

#[test]
fn an_installed_store_feeds_the_deployment_reader() {
    let dir = std::env::temp_dir().join("ayane-deployment-install");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let path = dir.join("ayane.toml");
    std::fs::write(
        &path,
        "[ayane]\n\
         listen = \"127.0.0.1:8426\"\n\
         mail_hostname = \"mx.example.test\"\n",
    )
    .expect("write");

    // The store is pointed at the file through `builder().file(..)` rather
    // than the env path: this binary does not need to mutate the process
    // environment, and the workspace lint (unsafe_code = warn) is meant to
    // see none anyway.
    // comment-gate-ok: this line describes the test's own hygiene, not a
    // behavior claim that needs a mutation — the behavior proof is the
    // assert below (an installed store feeds value()).
    let store = kirino_config::ConfigStore::builder()
        .schema(deployment::schema())
        .file(&path)
        .load()
        .expect("load");
    assert!(
        deployment::install(store).is_none(),
        "a fresh process must accept the first install"
    );

    assert_eq!(
        deployment::value("ayane.listen").as_deref(),
        Some("127.0.0.1:8426"),
        "the installed store must feed value()"
    );
    assert_eq!(
        deployment::value("ayane.mail_hostname").as_deref(),
        Some("mx.example.test")
    );
    // An unset declared key stays None (the Config default applies).
    assert!(deployment::value("ayane.state_dir").is_none());
}

/// The shipped example always loads cleanly — an operator who copies it
/// verbatim always gets a working server, never an exit 78. When the file
/// drifts out of the KEYS table this test reds (it is the only test that
/// covers `deploy/config/ayane.toml.example`; R3's S2 caught the drift this
/// now catches).
///
/// MUT:ayane-example-drift — re-adding the `[ayane.mail]` subsection reds
/// this test with `UnknownKey { key: "ayane.mail.enabled" }` (R4 ran it).
#[test]
fn the_shipped_example_loads_cleanly() {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let example = std::path::Path::new(manifest).join("../../deploy/config/ayane.toml.example");
    let store = kirino_config::ConfigStore::builder()
        .schema(deployment::schema())
        .file(&example)
        .load()
        .expect(
            "the shipped example always loads; a red here catches an example the schema refuses",
        );
    assert_eq!(
        store.plain("ayane.listen").as_deref(),
        Some("127.0.0.1:3023")
    );
    assert_eq!(store.plain("ayane.mail_enabled").as_deref(), Some("true"));
}
