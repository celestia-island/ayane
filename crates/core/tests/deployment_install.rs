//! The positive path: an installed store really feeds `value()`.
//!
//! Separate binary on purpose — `deployment::install` writes a
//! process-global `OnceLock`, so installing inside the unit-test process would
//! occupy it permanently and make the "nothing installed" assumptions of the
//! deployment unit tests depend on test ordering.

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

    // This binary runs one test, so there is no concurrent reader of the
    // variable (the crate denies `unsafe`, so the call is unsafed-free by
    // construction: Rust 2024 marks env mutation unsafe, and this crate's
    // lint forbids the block — the test therefore points the store at the
    // file through `ConfigStore::builder().file(..)` instead of the env path.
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

/// The shipped example must load cleanly — an operator who copies it
/// verbatim gets a working server, not an exit 78. This is the only test
/// that covers `deploy/config/ayane.toml.example` (R3's S2).
#[test]
fn the_shipped_example_loads_cleanly() {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let example = std::path::Path::new(manifest)
        .join("../../deploy/config/ayane.toml.example");
    let store = kirino_config::ConfigStore::builder()
        .schema(deployment::schema())
        .file(&example)
        .load()
        .expect("the shipped example must be loadable by the deployment schema");
    assert_eq!(
        store.plain("ayane.listen").as_deref(),
        Some("127.0.0.1:3023")
    );
    assert_eq!(
        store.plain("ayane.mail_enabled").as_deref(),
        Some("true")
    );
}