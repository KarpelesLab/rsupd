//! # rsupd
//!
//! `rsupd` distributes application releases as **signed manifests** and updates
//! running programs in place. It is the Rust successor to
//! [`goupd`](https://github.com/KarpelesLab/goupd), keeping that project's
//! atomic binary-swap + restart mechanics but replacing the plaintext update
//! files with a cryptographically signed, CBOR manifest built on the
//! [BottleFmt](https://github.com/BottleFmt) stack.
//!
//! There are two sides:
//!
//! * **Producer** (the [`package`] module and the `rsupd` CLI): given a project's
//!   compiled binaries, build a [`manifest::Manifest`] listing every target and
//!   its hashed, zstd-compressed archive, sign it with the project
//!   [`identity::Identity`], and bundle everything into one store-mode zip ready
//!   to upload.
//!
//! * **Consumer** (the [`update`] module): embed the project's public key
//!   fingerprint, ask a [`update::Transport`] for the latest manifest, verify the
//!   signature chain, compare versions, then download / verify / extract / swap
//!   the running executable.
//!
//! The exact upload/download network protocol is intentionally left to the
//! caller via the [`update::Transport`] trait; an offline
//! [`update::ZipPackageTransport`] reads packages produced by this same crate so
//! the whole flow can be exercised without a server.
//!
//! # Updating from GitHub Releases
//!
//! Open source projects can skip the signed distribution altogether: with the
//! **`github`** feature enabled, `.github("owner/repo")` makes the updater
//! follow the repository's GitHub Releases (uploaded by `rsupd publish
//! --github`). That mode has no identity, fingerprint or manifest — a download
//! is checked against the SHA-256 digest the GitHub API reports for the release
//! asset, so trust rests on GitHub rather than on a signing key.
//!
//! # Features
//!
//! The default build is the **consumer** updater only — a small surface
//! ([`Updater`], [`Transport`], [`HttpTransport`], [`Available`], plus
//! [`Error`]/[`Result`]). The **producer** half (building, signing, packaging,
//! publishing, the doctor, and the `rsupd` binary) is behind the non-default
//! **`_cli`** feature, and the unsigned GitHub Releases mode behind the
//! non-default **`github`** feature (which pulls in `serde_json`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]
// Without the `_cli` feature the producer half is compiled but unused (only the
// `rsupd` binary and the `_cli`-gated re-exports reach it); silence dead-code
// noise for that configuration. Consumers never see it — cargo suppresses
// dependency warnings.
#![cfg_attr(not(feature = "_cli"), allow(unused))]

// --- Consumer (updater) surface: always public, intentionally small ---------
pub mod error;
pub mod update;

pub use error::{Error, Result};
pub use manifest::{Artifact, Hash};
pub use update::restart::honor_startup_delay;
pub use update::{
    Available, HttpTransport, Installed, Restart, Transport, Updater, UpdaterBuilder,
    ZipPackageTransport,
};

// --- Shared internals: public only with the producer (`_cli`) feature --------
// These modules are needed by the updater internally, so they always compile,
// but they are part of the public API only when building the producer/CLI.
#[cfg(feature = "_cli")]
pub mod identity;
#[cfg(not(feature = "_cli"))]
pub(crate) mod identity;

#[cfg(feature = "_cli")]
pub mod manifest;
#[cfg(not(feature = "_cli"))]
pub(crate) mod manifest;

#[cfg(feature = "_cli")]
pub mod package;
#[cfg(not(feature = "_cli"))]
pub(crate) mod package;

#[cfg(feature = "_cli")]
pub mod target;
#[cfg(not(feature = "_cli"))]
pub(crate) mod target;

#[cfg(feature = "_cli")]
pub mod config;
#[cfg(not(feature = "_cli"))]
pub(crate) mod config;

#[cfg(feature = "_cli")]
pub mod util;
#[cfg(not(feature = "_cli"))]
pub(crate) mod util;

// --- Producer-only modules and re-exports: only with the `_cli` feature ------
#[cfg(feature = "_cli")]
pub mod doctor;
#[cfg(feature = "_cli")]
pub mod publish;

#[cfg(feature = "_cli")]
pub use doctor::DoctorReport;
#[cfg(feature = "_cli")]
pub use identity::Identity;
#[cfg(feature = "_cli")]
pub use manifest::Manifest;
#[cfg(feature = "_cli")]
pub use package::TargetNaming;
#[cfg(feature = "_cli")]
pub use target::{current_label, label_for_triple};

/// The Rust target triple this build of rsupd is running on, e.g.
/// `x86_64-unknown-linux-gnu`. Captured at compile time by `build.rs`. It names
/// the directory binaries are read from (`target/<triple>/release`); the compact
/// `os_arch` label that identifies an [`Artifact`] is derived from it by
/// [`current_label`].
pub const TARGET: &str = env!("RSUPD_TARGET");

/// The git short hash this build was compiled from, or `""` when built outside a
/// git checkout. Used as the updater's build identity (an exact match means
/// "same build, no update").
pub const BUILD_GIT_TAG: &str = env!("RSUPD_GIT_TAG");

/// The commit Unix timestamp this build was compiled from, as a decimal string,
/// or `""` when unknown. See [`build_date_tag`] for the formatted form.
const BUILD_UNIX: &str = env!("RSUPD_BUILD_UNIX");

/// This build's commit date as a `YYYYMMDDhhmmss` UTC stamp, or `""` if unknown.
/// Mirrors the producer's manifest `date_tag`, so the updater can tell a newer
/// build of the same version from an older one.
pub fn build_date_tag() -> String {
    date_tag_from_unix(BUILD_UNIX)
}

/// Formats a decimal Unix-seconds string as a `YYYYMMDDhhmmss` UTC stamp, or
/// `""` if it is empty or unparseable. Consuming crates whose own `build.rs`
/// captures a commit time (e.g. into `RSUPD_BUILD_UNIX`) use this to feed
/// [`Updater`]'s `date_tag`: `.date_tag(rsupd::date_tag_from_unix(env!("RSUPD_BUILD_UNIX")))`.
pub fn date_tag_from_unix(unix: &str) -> String {
    match unix.trim().parse::<i64>() {
        Ok(secs) if secs > 0 => package::format_date_tag(secs),
        _ => String::new(),
    }
}

/// The channel an empty channel string resolves to, on both producer and
/// consumer. A producer with no explicit channel tracks its git branch and
/// falls back to this; a consumer that leaves its channel unset matches it.
pub const DEFAULT_CHANNEL: &str = "master";

/// Folds a non-default `channel` into `version` as a SemVer pre-release tag, so a
/// beta build of `1.0.0` reports `1.0.0-beta` while master stays `1.0.0`. Applied
/// identically on both sides — the producer stamps the manifest version, and the
/// updater folds its own current version — so the two always agree. An empty
/// channel resolves to [`DEFAULT_CHANNEL`] and leaves the version untouched.
/// Idempotent: a version already carrying the tag is returned unchanged.
pub fn version_with_channel(version: &str, channel: &str) -> String {
    let channel = if channel.is_empty() {
        DEFAULT_CHANNEL
    } else {
        channel
    };
    if channel != DEFAULT_CHANNEL && !version.ends_with(&format!("-{channel}")) {
        format!("{version}-{channel}")
    } else {
        version.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_with_channel_folds_only_non_default() {
        // Default channel (explicit or empty) leaves the version untouched.
        assert_eq!(version_with_channel("1.0.0", "master"), "1.0.0");
        assert_eq!(version_with_channel("1.0.0", ""), "1.0.0");
        // A non-default channel becomes a pre-release tag.
        assert_eq!(version_with_channel("1.0.0", "beta"), "1.0.0-beta");
        // Idempotent: an already-tagged version is not doubled.
        assert_eq!(version_with_channel("1.0.0-beta", "beta"), "1.0.0-beta");
    }
}
