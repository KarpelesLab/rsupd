//! Consumer side: check for, verify, and apply updates to the running program.

#[cfg(feature = "github")]
pub(crate) mod github;
pub mod hide;
pub mod install;
pub mod restart;
pub mod selfexe;
pub mod transport;

use std::cmp::Ordering;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::error::{Error, Result};
use crate::manifest::Manifest;

pub use install::Installed;
pub use restart::Restart;
pub use transport::{HttpTransport, Transport, ZipPackageTransport};

/// A restart hook installed with [`UpdaterBuilder::on_restart`].
type RestartHook = Arc<dyn Fn(Restart) -> Result<()> + Send + Sync>;

/// How often the background updater checks for a new release.
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(3600);

/// A verified, newer release discovered by [`Updater::check`].
pub struct Available {
    /// What was found (kept private so the manifest type stays out of the
    /// consumer's public surface).
    release: Release,
}

/// A newer release, by where it came from.
enum Release {
    /// A verified signed manifest.
    Signed(Manifest),
    /// A GitHub release asset (the `github` feature's `UpdaterBuilder::github`).
    #[cfg(feature = "github")]
    Github(github::GithubRelease),
}

impl Available {
    /// The new version string.
    pub fn version(&self) -> &str {
        match &self.release {
            Release::Signed(m) => &m.version,
            #[cfg(feature = "github")]
            Release::Github(r) => &r.version,
        }
    }
    /// The new build identity (git short tag). Empty for a release found on
    /// GitHub, which carries none.
    pub fn git_tag(&self) -> &str {
        match &self.release {
            Release::Signed(m) => &m.git_tag,
            #[cfg(feature = "github")]
            Release::Github(_) => "",
        }
    }

    /// The build this release is, for remembering one that failed to start.
    fn build_id(&self) -> BuildId {
        match &self.release {
            Release::Signed(m) => BuildId {
                version: m.version.clone(),
                date_tag: m.date_tag.clone(),
                git_tag: m.git_tag.clone(),
            },
            #[cfg(feature = "github")]
            Release::Github(r) => BuildId {
                version: r.version.clone(),
                date_tag: String::new(),
                git_tag: String::new(),
            },
        }
    }
}

/// Identifies one build of a release: a build is the same only if all three
/// match. A GitHub release carries only its version.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BuildId {
    version: String,
    date_tag: String,
    git_tag: String,
}

/// Where an [`Updater`] gets its releases, and with them how it trusts them.
enum Source {
    /// A signed manifest from a [`Transport`], verified against the project
    /// fingerprint.
    Signed {
        fingerprint: Vec<u8>,
        transport: Box<dyn Transport>,
    },
    /// The project's GitHub Releases, verified against the asset digest the
    /// GitHub API reports.
    #[cfg(feature = "github")]
    Github(github::GithubSource),
}

/// Drives update checks and installation for one project/channel against a
/// [`Transport`]. Build one with [`Updater::builder`].
pub struct Updater {
    project: String,
    channel: String,
    cur_version: String,
    cur_date_tag: String,
    cur_git_tag: String,
    source: Source,
    auto_restart: bool,
    restart_hook: Option<RestartHook>,
    /// Where updates are installed; `None` is the running executable.
    target: Option<PathBuf>,
    /// Builds whose restart failed in this process, so they aren't retried.
    failed: Mutex<Vec<BuildId>>,
}

impl Updater {
    /// Starts building an updater for `project` currently at `current_version`
    /// (typically `env!("CARGO_PKG_VERSION")`).
    pub fn builder(
        project: impl Into<String>,
        current_version: impl Into<String>,
    ) -> UpdaterBuilder {
        UpdaterBuilder {
            project: project.into(),
            channel: String::new(),
            cur_version: current_version.into(),
            cur_date_tag: String::new(),
            cur_git_tag: String::new(),
            fingerprint: None,
            build_err: None,
            transport: None,
            #[cfg(feature = "github")]
            github: None,
            auto_restart: true,
            restart_hook: None,
            target: None,
        }
    }

    /// The project name.
    pub fn project(&self) -> &str {
        &self.project
    }

    /// Fetches and verifies the latest release description, returning `Some`
    /// only if it is a genuinely newer release for the running target.
    pub fn check(&self) -> Result<Option<Available>> {
        let (fingerprint, transport) = match &self.source {
            Source::Signed {
                fingerprint,
                transport,
            } => (fingerprint, transport),
            #[cfg(feature = "github")]
            Source::Github(github) => {
                // A GitHub release has no build identity, so "newer" is plain
                // semver: a strictly greater version (never a downgrade).
                let found = github
                    .latest(&self.project, &self.channel)?
                    .filter(|r| cmp_semver(&r.version, &self.cur_version) == Ordering::Greater);
                return Ok(found.map(|r| Available {
                    release: Release::Github(r),
                }));
            }
        };
        let signed = transport.latest_manifest(&self.project, &self.channel)?;
        let manifest = Manifest::open_and_verify(&signed, fingerprint)?;

        if manifest.project != self.project {
            return Err(Error::VerifyFailed(format!(
                "manifest is for project {:?}, expected {:?}",
                manifest.project, self.project
            )));
        }
        if manifest.channel != self.channel {
            // Different channel: not an update for us.
            return Ok(None);
        }
        // It must carry an artifact for our host (triple or os_arch), or it is
        // not actionable.
        if manifest.artifact_for_host().is_none() {
            return Ok(None);
        }
        if self.is_newer(&manifest) {
            Ok(Some(Available {
                release: Release::Signed(manifest),
            }))
        } else {
            Ok(None)
        }
    }

    /// Downloads, verifies, and installs `available`, replacing the running
    /// executable. Does **not** restart, and does not keep the previous binary
    /// (see [`install_reversible`](Self::install_reversible) for that). Returns
    /// the installed path.
    pub fn install(&self, available: &Available) -> Result<PathBuf> {
        let target = self.target_path();
        self.install_to(available, &target)?;
        Ok(target)
    }

    /// Like [`install`](Self::install) but writes to an explicit path (used by
    /// tests and for installing somewhere other than the running binary).
    pub fn install_to(&self, available: &Available, target: &Path) -> Result<()> {
        install::install_bytes(target, &self.fetch(available)?)
    }

    /// Like [`install`](Self::install), but keeps the previous binary until the
    /// returned [`Installed`] is committed or rolled back. Lets a program that
    /// restarts by itself (with [`auto_restart(false)`](UpdaterBuilder::auto_restart))
    /// try the new build and go back to the previous one if it fails:
    ///
    /// ```no_run
    /// # fn try_new_build(_: &std::path::Path) -> bool { true }
    /// # fn run(updater: &rsupd::Updater) -> rsupd::Result<()> {
    /// if let Some(available) = updater.check()? {
    ///     let installed = updater.install_reversible(&available)?;
    ///     if try_new_build(installed.path()) {
    ///         installed.commit();
    ///     } else {
    ///         installed.rollback()?;
    ///     }
    /// }
    /// # Ok(()) }
    /// ```
    ///
    /// [`update`](Self::update) does this by itself around the restart.
    pub fn install_reversible(&self, available: &Available) -> Result<Installed> {
        self.install_reversible_to(available, &self.target_path())
    }

    /// Like [`install_reversible`](Self::install_reversible) but writes to an
    /// explicit path.
    pub fn install_reversible_to(&self, available: &Available, target: &Path) -> Result<Installed> {
        install::install_bytes_reversible(target, &self.fetch(available)?)
    }

    /// Where updates are installed: the running executable unless overridden.
    fn target_path(&self) -> PathBuf {
        self.target.clone().unwrap_or_else(selfexe::self_exe)
    }

    /// Downloads and verifies the binary of `available`.
    fn fetch(&self, available: &Available) -> Result<Vec<u8>> {
        Ok(match (&available.release, &self.source) {
            (Release::Signed(manifest), Source::Signed { transport, .. }) => {
                let artifact = manifest.artifact_for_host().ok_or_else(|| {
                    Error::NoArtifact(format!(
                        "no artifact for {} ({})",
                        crate::TARGET,
                        crate::target::current_label()
                    ))
                })?;
                let stored = transport.fetch_artifact(
                    &self.project,
                    &self.channel,
                    &manifest.version,
                    artifact,
                )?;
                install::decode_and_verify(artifact, &stored)?
            }
            #[cfg(feature = "github")]
            (Release::Github(release), Source::Github(github)) => github.download(release)?,
            #[cfg(feature = "github")]
            _ => {
                return Err(Error::Other(
                    "update was found by a different kind of updater".into(),
                ));
            }
        })
    }

    /// Runs one full update cycle: check, and if a newer release exists, install
    /// it and (unless disabled) restart into it.
    ///
    /// Returns `Ok(false)` when already up to date. With
    /// [`auto_restart(false)`](UpdaterBuilder::auto_restart) it installs the
    /// update like [`install`](Self::install) and returns `Ok(true)`.
    ///
    /// Otherwise the previous binary is kept until the restart's outcome is
    /// known. The default restart re-executes the new binary and does not return
    /// when that succeeds (on Windows it spawns the new process and exits). With
    /// a hook installed by [`UpdaterBuilder::on_restart`], the hook performs the
    /// restart instead, and `update` returns `Ok(true)` once it succeeds (e.g.
    /// after it spawned the new process and handed over to it), having discarded
    /// the previous binary.
    ///
    /// **If the restart fails** (the hook returns an error, or the re-exec
    /// fails), the update is rolled back: the previous binary is put back on disk,
    /// so whatever starts the program next (a supervisor, a reboot) runs the build
    /// that is still running now, not the one that failed. The error is returned
    /// and the current process keeps running. That build (same version,
    /// `date_tag` and `git_tag`) is then remembered as failed: later calls return
    /// `Ok(false)` instead of installing it again, until a different release is
    /// published. The memory is per [`Updater`] and is not persisted, so a
    /// restarted process tries that build once more.
    ///
    /// After a successful re-exec the previous binary is still on disk at
    /// `.<name>.old`, since nothing is left to commit the update. It is harmless:
    /// nothing runs it, and the next install removes it. The same happens when the
    /// process dies between installing and the end of the restart.
    pub fn update(&self) -> Result<bool> {
        let Some(available) = self.check()? else {
            return Ok(false);
        };
        let build = available.build_id();
        if self.failed_builds().contains(&build) {
            // Already logged when it failed.
            return Ok(false);
        }
        if !self.auto_restart {
            self.install(&available)?;
            return Ok(true);
        }
        let installed = self.install_reversible(&available)?;
        let restart = Restart::new(installed.path());
        let outcome = match &self.restart_hook {
            Some(hook) => hook(restart),
            None => restart::default_restart(restart),
        };
        match outcome {
            Ok(()) => {
                installed.commit();
                if self.restart_hook.is_none() {
                    // The default restart only returns success after spawning the
                    // new process (Windows), which this one makes way for.
                    std::process::exit(0);
                }
                Ok(true)
            }
            Err(e) => {
                let path = installed.path().to_path_buf();
                let version = available.version();
                match installed.rollback() {
                    Ok(()) => log_warn(&format!(
                        "[rsupd] restart into {version} failed: {e}; restored the previous \
                         binary, and will not retry this build until a different release appears"
                    )),
                    Err(re) => log_warn(&format!(
                        "[rsupd] restart into {version} failed: {e}; restoring the previous \
                         binary also failed ({re}), so {} still holds the new build; will not \
                         retry this build until a different release appears",
                        path.display()
                    )),
                }
                self.failed_builds().push(build);
                Err(e)
            }
        }
    }

    /// The builds that failed to restart, see [`update`](Self::update).
    fn failed_builds(&self) -> std::sync::MutexGuard<'_, Vec<BuildId>> {
        // The list stays consistent even if a holder panicked.
        self.failed.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Spawns a background thread that runs [`update`](Self::update) immediately
    /// (when `immediate`) and then every [`DEFAULT_INTERVAL`], stopping once an
    /// update has been applied. Returns the thread handle.
    ///
    /// A failed update is logged and retried at the next interval, except for a
    /// failed restart: that update is rolled back and its build is skipped until
    /// a different release appears (see [`update`](Self::update)), so a build
    /// that does not start is not reinstalled every interval.
    pub fn spawn_auto_update(self, immediate: bool) -> std::thread::JoinHandle<()> {
        self.spawn_auto_update_every(immediate, DEFAULT_INTERVAL)
    }

    /// As [`spawn_auto_update`](Self::spawn_auto_update) with a custom interval.
    pub fn spawn_auto_update_every(
        self,
        immediate: bool,
        interval: Duration,
    ) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            if !immediate {
                std::thread::sleep(interval.min(Duration::from_secs(60)));
            }
            loop {
                match self.update() {
                    Ok(true) => return, // updated (and, if restarting, we won't get here)
                    Ok(false) => {}
                    Err(e) => {
                        log_warn(&format!("[rsupd] update check failed: {e}"));
                    }
                }
                std::thread::sleep(interval);
            }
        })
    }

    /// The version-ordering rule (mirrors goupd): an update is newer when its
    /// build identity differs from ours and it sorts strictly after us by
    /// `(semver, date_tag)`.
    fn is_newer(&self, m: &Manifest) -> bool {
        if !m.git_tag.is_empty() && m.git_tag == self.cur_git_tag {
            return false; // same build
        }
        match cmp_semver(&m.version, &self.cur_version) {
            Ordering::Greater => true,
            Ordering::Less => false,
            // Same semantic version: the YYYYMMDDhhmmss stamp breaks the tie, but
            // only when we actually know our own build date. Fixed width means a
            // lexical comparison is chronological.
            Ordering::Equal => {
                !self.cur_date_tag.is_empty()
                    && !m.date_tag.is_empty()
                    && m.date_tag > self.cur_date_tag
            }
        }
    }
}

/// Builder for [`Updater`].
pub struct UpdaterBuilder {
    project: String,
    channel: String,
    cur_version: String,
    cur_date_tag: String,
    cur_git_tag: String,
    fingerprint: Option<Vec<u8>>,
    build_err: Option<String>,
    transport: Option<Box<dyn Transport>>,
    #[cfg(feature = "github")]
    github: Option<github::GithubSource>,
    auto_restart: bool,
    restart_hook: Option<RestartHook>,
    target: Option<PathBuf>,
}

impl UpdaterBuilder {
    /// Sets the release channel. An empty/unset channel resolves to
    /// [`crate::DEFAULT_CHANNEL`].
    pub fn channel(mut self, channel: impl Into<String>) -> Self {
        self.channel = channel.into();
        self
    }

    /// Sets the current build's date tag (`YYYYMMDDhhmmss`), used to detect a
    /// newer build of the same semantic version.
    pub fn date_tag(mut self, date_tag: impl Into<String>) -> Self {
        self.cur_date_tag = date_tag.into();
        self
    }

    /// Sets the current build's git short tag (its build identity).
    pub fn git_tag(mut self, git_tag: impl Into<String>) -> Self {
        self.cur_git_tag = git_tag.into();
        self
    }

    /// Sets the 32-byte expected project fingerprint (the trust anchor) from raw
    /// bytes. Most callers want [`fingerprint_hex`](Self::fingerprint_hex)
    /// instead; this is for when you already hold the bytes. Required (or use
    /// `fingerprint_hex`) unless updating from GitHub Releases (the `github`
    /// feature).
    pub fn fingerprint(mut self, fingerprint: impl Into<Vec<u8>>) -> Self {
        self.fingerprint = Some(fingerprint.into());
        self
    }

    /// Sets the trust anchor from its hex form, as printed by `rsupd id export`
    /// (e.g. `.fingerprint_hex("9258…8334")`). The fingerprint is a hash of a
    /// public key, so it is fine to paste straight into source. The hex is
    /// decoded and length-checked when you call [`build`](Self::build).
    pub fn fingerprint_hex(mut self, hex: &str) -> Self {
        match decode_hex(hex) {
            Some(bytes) => self.fingerprint = Some(bytes),
            None => self.build_err = Some(format!("invalid fingerprint hex: {hex:?}")),
        }
        self
    }

    /// Sets the transport. Optional: when left unset, the updater fetches from
    /// the default [`HttpTransport`] built from the fingerprint (the usual case).
    /// Set it explicitly only for a custom source, e.g. a [`ZipPackageTransport`]
    /// for offline/sideloaded updates or tests.
    pub fn transport(mut self, transport: Box<dyn Transport>) -> Self {
        self.transport = Some(transport);
        self
    }

    /// Updates from the **GitHub Releases** of `repo` instead of the signed
    /// rsupd distribution — the mode for open source projects that publish their
    /// binaries on GitHub (`rsupd publish --github`).
    ///
    /// `repo` is `owner/repo` or the repository URL, so
    /// `.github(env!("CARGO_PKG_REPOSITORY"))` works; a malformed one is
    /// reported by [`build`](Self::build).
    ///
    /// This mode has **no signature and needs no fingerprint**: the updater asks
    /// the GitHub API for the channel's newest release and checks the downloaded
    /// binary against the SHA-256 digest GitHub reports for it. Trust rests on
    /// GitHub — anyone who can publish a release on `repo` can ship an update.
    /// Versions are compared by semver alone ([`git_tag`](Self::git_tag) and
    /// [`date_tag`](Self::date_tag) are unused). It cannot be combined with
    /// [`transport`](Self::transport).
    ///
    /// Requires the **`github`** crate feature.
    #[cfg(feature = "github")]
    pub fn github(mut self, repo: &str) -> Self {
        match github::GithubSource::new(repo) {
            Ok(source) => self.github = Some(source),
            Err(e) => self.build_err = Some(e.to_string()),
        }
        self
    }

    /// Controls whether [`Updater::update`] restarts after installing (default
    /// `true`, matching goupd).
    pub fn auto_restart(mut self, yes: bool) -> Self {
        self.auto_restart = yes;
        self
    }

    /// Installs a hook that performs the restart after an update is installed,
    /// instead of the default re-exec. The hook receives a [`Restart`] for the
    /// freshly installed binary and starts it however the program needs — the
    /// typical use is a server handing its sockets and live connections to the
    /// new process:
    ///
    /// ```no_run
    /// # fn hand_over(r: rsupd::Restart) -> rsupd::Result<()> { r.spawn().map(drop) }
    /// let updater = rsupd::Updater::builder("myapp", "1.0.0")
    ///     .fingerprint_hex("925804220841644e23b6c756b2dc3e611374d08eeb24918fcff0161401da8334")
    ///     .on_restart(|restart| {
    ///         // Prepare (e.g. stop accepting), then start the new process, either
    ///         // replacing this one with `restart.exec()` or alongside it with
    ///         // `restart.spawn()`, after which this process winds down.
    ///         hand_over(restart.startup_delay(0))
    ///     })
    ///     .build();
    /// ```
    ///
    /// The hook runs while the previous binary is still kept aside, and its
    /// result decides what stays on disk:
    ///
    /// - `Ok(())` commits the update: the previous binary is discarded and
    ///   [`Updater::update`] returns `Ok(true)`.
    /// - An error aborts the restart and **rolls the update back**: the previous
    ///   binary is restored in place of the new one, [`Updater::update`] returns
    ///   the error, and the current process keeps running. That build is then
    ///   skipped by this updater until a different release appears, so
    ///   [`Updater::spawn_auto_update`] does not reinstall it every interval.
    ///
    /// So a hook can start the new process, watch it for a while (say, a
    /// probation period after it took over), and return an error if it fails,
    /// for the current process to resume service on the binary it runs from.
    /// A hook that returns an error should have stopped the new process by then.
    /// The new process should not install an update of its own before the hook
    /// returns, since that would replace the previous binary kept for the
    /// rollback.
    ///
    /// Has no effect with [`auto_restart(false)`](Self::auto_restart).
    pub fn on_restart<F>(mut self, hook: F) -> Self
    where
        F: Fn(Restart) -> Result<()> + Send + Sync + 'static,
    {
        self.restart_hook = Some(Arc::new(hook));
        self
    }

    /// Installs updates at `path` instead of over the running executable, and
    /// restarts into it. For tests: [`Updater::update`] then never touches the
    /// running binary.
    #[doc(hidden)]
    pub fn install_target(mut self, path: impl Into<PathBuf>) -> Self {
        self.target = Some(path.into());
        self
    }

    /// Finalizes the updater, validating required fields.
    pub fn build(self) -> Result<Updater> {
        if let Some(e) = self.build_err {
            return Err(Error::Other(e));
        }
        #[cfg(feature = "github")]
        let github = match self.github {
            Some(_) if self.transport.is_some() => {
                return Err(Error::Other(
                    "github() and transport() are mutually exclusive".into(),
                ));
            }
            github => github.map(Source::Github),
        };
        #[cfg(not(feature = "github"))]
        let github = None;
        let source = match github {
            Some(source) => source,
            None => {
                let fingerprint = self
                    .fingerprint
                    .ok_or_else(|| Error::NotConfigured("updater fingerprint not set".into()))?;
                if fingerprint.len() != 32 {
                    return Err(Error::Other(format!(
                        "fingerprint must be 32 bytes, got {}",
                        fingerprint.len()
                    )));
                }
                // Default to the standard dist-go HttpTransport, derived from
                // the fingerprint, so the common case needs no transport line.
                let transport = self
                    .transport
                    .unwrap_or_else(|| Box::new(HttpTransport::new(&fingerprint)));
                Source::Signed {
                    fingerprint,
                    transport,
                }
            }
        };
        // An unset channel resolves to the default, matching a producer that
        // built with no explicit channel.
        let channel = if self.channel.is_empty() {
            crate::DEFAULT_CHANNEL.to_string()
        } else {
            self.channel
        };
        // Fold the channel into our own version exactly as the producer stamped
        // it into the manifest (1.0.0 -> 1.0.0-beta off master), so same-version
        // comparisons line up and the date_tag tiebreak still fires per channel.
        let cur_version = crate::version_with_channel(&self.cur_version, &channel);
        Ok(Updater {
            project: self.project,
            channel,
            cur_version,
            cur_date_tag: self.cur_date_tag,
            cur_git_tag: self.cur_git_tag,
            source,
            auto_restart: self.auto_restart,
            restart_hook: self.restart_hook,
            target: self.target,
            failed: Mutex::new(Vec::new()),
        })
    }
}

fn log_warn(msg: &str) {
    eprintln!("{msg}");
}

/// Decodes an even-length hex string to bytes, or `None` on a bad length or a
/// non-hex character. Surrounding whitespace is trimmed.
fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.is_empty() || !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// Compares two semver-ish version strings: numeric dot-separated core, with a
/// present pre-release sorting before its release. Non-numeric identifiers fall
/// back to lexical comparison.
pub fn cmp_semver(a: &str, b: &str) -> Ordering {
    let (a_core, a_pre) = split_pre(a);
    let (b_core, b_pre) = split_pre(b);

    match cmp_dotted_numeric(a_core, b_core) {
        Ordering::Equal => {}
        other => return other,
    }
    // Equal cores: no pre-release outranks any pre-release.
    match (a_pre, b_pre) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(x), Some(y)) => cmp_pre(x, y),
    }
}

fn split_pre(v: &str) -> (&str, Option<&str>) {
    // Drop build metadata (+...), then split off pre-release (-...).
    let v = v.split('+').next().unwrap_or(v);
    match v.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (v, None),
    }
}

fn cmp_dotted_numeric(a: &str, b: &str) -> Ordering {
    let mut ai = a.split('.');
    let mut bi = b.split('.');
    loop {
        match (ai.next(), bi.next()) {
            (None, None) => return Ordering::Equal,
            (Some(x), None) => {
                if x.parse::<u64>().unwrap_or(0) != 0 {
                    return Ordering::Greater;
                }
            }
            (None, Some(y)) => {
                if y.parse::<u64>().unwrap_or(0) != 0 {
                    return Ordering::Less;
                }
            }
            (Some(x), Some(y)) => {
                let ord = match (x.parse::<u64>(), y.parse::<u64>()) {
                    (Ok(xn), Ok(yn)) => xn.cmp(&yn),
                    _ => x.cmp(y),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

fn cmp_pre(a: &str, b: &str) -> Ordering {
    for (x, y) in a.split('.').zip(b.split('.')) {
        let ord = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(xn), Ok(yn)) => xn.cmp(&yn),
            (Ok(_), Err(_)) => Ordering::Less, // numeric < alphanumeric
            (Err(_), Ok(_)) => Ordering::Greater,
            (Err(_), Err(_)) => x.cmp(y),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.split('.').count().cmp(&b.split('.').count())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_ordering() {
        assert_eq!(cmp_semver("1.2.3", "1.2.3"), Ordering::Equal);
        assert_eq!(cmp_semver("1.2.4", "1.2.3"), Ordering::Greater);
        assert_eq!(cmp_semver("1.10.0", "1.9.0"), Ordering::Greater);
        assert_eq!(cmp_semver("2.0.0", "1.99.99"), Ordering::Greater);
        assert_eq!(cmp_semver("1.0.0", "1.0.0-alpha"), Ordering::Greater);
        assert_eq!(cmp_semver("1.0.0-alpha", "1.0.0-beta"), Ordering::Less);
        assert_eq!(cmp_semver("1.0.0-1", "1.0.0-2"), Ordering::Less);
        assert_eq!(cmp_semver("1.0.0+build", "1.0.0"), Ordering::Equal);
    }
}
