//! Producer-side test: requires the `_cli` feature (to build packages).
#![cfg(feature = "_cli")]
//! A restart that fails rolls the update back, and the failed build is not
//! retried. Everything installs to a scratch file, never over the test binary.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rsupd::identity::Identity;
use rsupd::package::{self, BuildOptions};
use rsupd::update::install::sidecar_paths;
use rsupd::{Artifact, Error, Restart, Transport, Updater, ZipPackageTransport};

const RUNNING: &[u8] = b"the build running now";

fn scratch(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("rsupd-test-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Builds a signed package of `demo` at `version` whose binary is `binary`.
fn package(root: &Path, identity: &Identity, version: &str, binary: &[u8]) -> Vec<u8> {
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"1.0.0\"\n",
    )
    .unwrap();
    let bindir = root.join("target").join(rsupd::TARGET).join("release");
    std::fs::create_dir_all(&bindir).unwrap();
    let exe = if rsupd::TARGET.contains("windows") {
        "demo.exe"
    } else {
        "demo"
    };
    std::fs::write(bindir.join(exe), binary).unwrap();
    let mut opts = BuildOptions::new(root);
    opts.channel = "master".to_string();
    opts.version = Some(version.to_string());
    package::build_package(identity, &opts)
        .expect("build package")
        .bytes
}

/// A transport whose package can be swapped, standing in for a new release
/// being published.
#[derive(Clone)]
struct Releases(Arc<Mutex<Vec<u8>>>);

impl Releases {
    fn zip(&self) -> ZipPackageTransport {
        ZipPackageTransport::from_bytes(self.0.lock().unwrap().clone())
    }
    fn publish(&self, package: Vec<u8>) {
        *self.0.lock().unwrap() = package;
    }
}

impl Transport for Releases {
    fn latest_manifest(&self, project: &str, channel: &str) -> rsupd::Result<Vec<u8>> {
        self.zip().latest_manifest(project, channel)
    }
    fn fetch_artifact(
        &self,
        project: &str,
        channel: &str,
        version: &str,
        artifact: &Artifact,
    ) -> rsupd::Result<Vec<u8>> {
        self.zip()
            .fetch_artifact(project, channel, version, artifact)
    }
}

/// What a test hook saw: how often it ran, and the binary it was asked to start.
#[derive(Clone, Default)]
struct Seen(Arc<(AtomicUsize, Mutex<Vec<u8>>)>);

impl Seen {
    fn record(&self, restart: &Restart) {
        self.0.0.fetch_add(1, Ordering::SeqCst);
        *self.0.1.lock().unwrap() = std::fs::read(restart.program()).unwrap();
    }
    fn calls(&self) -> usize {
        self.0.0.load(Ordering::SeqCst)
    }
    fn started(&self) -> Vec<u8> {
        self.0.1.lock().unwrap().clone()
    }
}

/// The installed file holds `bytes` and no sidecar is left next to it.
fn assert_installed(target: &Path, bytes: &[u8]) {
    assert_eq!(std::fs::read(target).unwrap(), bytes);
    let (new, old) = sidecar_paths(target).unwrap();
    assert!(!new.exists(), "{} left behind", new.display());
    assert!(!old.exists(), "{} left behind", old.display());
}

fn updater(
    identity: &Identity,
    releases: &Releases,
    target: &Path,
    hook: impl Fn(Restart) -> rsupd::Result<()> + Send + Sync + 'static,
) -> Updater {
    Updater::builder("demo", "0.9.0")
        .channel("master")
        .fingerprint(identity.fingerprint())
        .transport(Box::new(releases.clone()))
        .install_target(target)
        .on_restart(hook)
        .build()
        .unwrap()
}

#[test]
fn failed_restart_rolls_back_and_skips_that_build() {
    let root = scratch("rollback");
    let identity = Identity::generate("demo").unwrap();
    let releases = Releases(Arc::new(Mutex::new(package(
        &root,
        &identity,
        "1.0.0",
        b"broken build 1.0.0",
    ))));
    let target = root.join("demo-installed");
    std::fs::write(&target, RUNNING).unwrap();

    let seen = Seen::default();
    let hook_seen = seen.clone();
    let updater = updater(&identity, &releases, &target, move |restart| {
        hook_seen.record(&restart);
        Err(Error::Other("new process failed its probation".into()))
    });

    // The hook is asked to start the new build, fails, and the previous binary
    // is back in place.
    let err = updater.update().expect_err("the hook's error is returned");
    assert!(err.to_string().contains("probation"), "{err}");
    assert_eq!(seen.calls(), 1);
    assert_eq!(seen.started(), b"broken build 1.0.0");
    assert_installed(&target, RUNNING);

    // Still published, but not installed or restarted into again.
    assert!(updater.check().unwrap().is_some());
    assert!(!updater.update().unwrap(), "the failed build is skipped");
    assert!(!updater.update().unwrap());
    assert_eq!(seen.calls(), 1, "the hook must not run for a skipped build");
    assert_installed(&target, RUNNING);

    // A different release is attempted (and here fails too).
    releases.publish(package(&root, &identity, "1.0.1", b"broken build 1.0.1"));
    assert!(updater.update().is_err());
    assert_eq!(seen.calls(), 2);
    assert_eq!(seen.started(), b"broken build 1.0.1");
    assert_installed(&target, RUNNING);
    assert!(!updater.update().unwrap());
    assert_eq!(seen.calls(), 2);

    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn successful_restart_keeps_the_new_build() {
    let root = scratch("commit");
    let identity = Identity::generate("demo").unwrap();
    let releases = Releases(Arc::new(Mutex::new(package(
        &root,
        &identity,
        "1.0.0",
        b"good build 1.0.0",
    ))));
    let target = root.join("demo-installed");
    std::fs::write(&target, RUNNING).unwrap();

    let seen = Seen::default();
    let hook_seen = seen.clone();
    let updater = updater(&identity, &releases, &target, move |restart| {
        hook_seen.record(&restart);
        Ok(())
    });

    assert!(updater.update().unwrap());
    assert_eq!(seen.calls(), 1);
    assert_eq!(seen.started(), b"good build 1.0.0");
    assert_installed(&target, b"good build 1.0.0");

    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn install_without_restart_keeps_no_backup() {
    let root = scratch("norestart");
    let identity = Identity::generate("demo").unwrap();
    let releases = Releases(Arc::new(Mutex::new(package(
        &root,
        &identity,
        "1.0.0",
        b"build 1.0.0",
    ))));
    let target = root.join("demo-installed");
    std::fs::write(&target, RUNNING).unwrap();

    let updater = Updater::builder("demo", "0.9.0")
        .channel("master")
        .fingerprint(identity.fingerprint())
        .transport(Box::new(releases.clone()))
        .install_target(&target)
        .auto_restart(false)
        .on_restart(|_| panic!("auto_restart(false) must not run the hook"))
        .build()
        .unwrap();
    assert!(updater.update().unwrap());
    assert_installed(&target, b"build 1.0.0");

    std::fs::remove_dir_all(&root).ok();
}
