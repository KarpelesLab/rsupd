//! Downloading, verifying, and atomically installing an artifact.

use std::path::{Path, PathBuf};

use compcol::vec::decompress_to_vec_capped;
use compcol::zstd::Zstd;

use crate::error::{Error, Result};
use crate::manifest::Artifact;
use crate::update::hide::hide_file;

/// Upper bound on a decompressed artifact, as a multiple of its declared
/// `raw_size`, to bound work even if a manifest lies. The manifest is signed, so
/// this is belt-and-suspenders.
const DECOMPRESS_SLACK: u64 = 2;

/// Verifies `stored` against `artifact` and returns the decompressed binary.
///
/// Checks the stored size, decompresses according to the artifact's compression,
/// then checks the hash over the decompressed bytes.
pub fn decode_and_verify(artifact: &Artifact, stored: &[u8]) -> Result<Vec<u8>> {
    if stored.len() as u64 != artifact.size {
        return Err(Error::VerifyFailed(format!(
            "artifact {:?}: expected {} stored bytes, got {}",
            artifact.filename,
            artifact.size,
            stored.len()
        )));
    }

    let binary = match artifact.compression.as_str() {
        "none" => stored.to_vec(),
        "zstd" => {
            let cap = artifact.raw_size.saturating_mul(DECOMPRESS_SLACK).max(1);
            decompress_to_vec_capped::<Zstd>(stored, cap)
                .map_err(|e| Error::Compress(format!("zstd decode: {e:?}")))?
        }
        other => {
            return Err(Error::Malformed(format!(
                "artifact {:?}: unknown compression {other:?}",
                artifact.filename
            )));
        }
    };

    if binary.len() as u64 != artifact.raw_size {
        return Err(Error::VerifyFailed(format!(
            "artifact {:?}: expected {} raw bytes, got {}",
            artifact.filename,
            artifact.raw_size,
            binary.len()
        )));
    }
    artifact.hash.verify(&binary)?;
    Ok(binary)
}

/// Atomically replaces the file at `target` with `data`.
///
/// Ported from goupd's `SaveAs`: write `.<name>.new` alongside the target, rename
/// the current file to `.<name>.old`, move the new file into place, then try to
/// delete the old file (hiding it if deletion fails, e.g. a running Windows
/// executable). `data` is the final, verified binary.
///
/// To keep the previous binary until it is known whether the new one works, use
/// [`install_bytes_reversible`] instead.
pub fn install_bytes(target: &Path, data: &[u8]) -> Result<()> {
    install_bytes_reversible(target, data)?.commit();
    Ok(())
}

/// Like [`install_bytes`], but keeps the previous binary aside as `.<name>.old`
/// and returns an [`Installed`] handle that either
/// [`commit`](Installed::commit)s the update or
/// [`rollback`](Installed::rollback)s to the previous binary.
///
/// A `.<name>.old` that is already there was left by an earlier update whose
/// outcome was never recorded: the updating process crashed, or was replaced by
/// a successful `exec`, before committing. It is discarded first. By then the
/// binary at `target` is the one in use, and the stale copy is no longer anyone's
/// way back. The same goes for a leftover `.<name>.failed` (see
/// [`Installed::rollback`]).
pub fn install_bytes_reversible(target: &Path, data: &[u8]) -> Result<Installed> {
    let target = std::fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    let dir = target
        .parent()
        .ok_or_else(|| Error::Other(format!("target has no parent: {}", target.display())))?;
    let name = target
        .file_name()
        .ok_or_else(|| Error::Other(format!("target has no file name: {}", target.display())))?
        .to_string_lossy()
        .to_string();

    let new_path = dir.join(format!(".{name}.new"));
    let old_path = dir.join(format!(".{name}.old"));

    write_executable(&new_path, data)
        .and_then(|()| match_exec_mode(&target, &new_path))
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&new_path);
        })?;

    // Stale sidecars from an earlier, unfinished update (see above). Removing
    // the backup explicitly, rather than letting the rename below replace it,
    // also covers Windows, where replacing a hidden file can fail.
    let _ = std::fs::remove_file(&old_path);
    let _ = std::fs::remove_file(dir.join(format!(".{name}.failed")));

    let had_old = target.exists();
    if had_old {
        std::fs::rename(&target, &old_path).map_err(|e| {
            let _ = std::fs::remove_file(&new_path);
            Error::Io(e)
        })?;
    }

    if let Err(e) = std::fs::rename(&new_path, &target) {
        // Try to restore the original.
        if had_old {
            let _ = std::fs::rename(&old_path, &target);
        }
        let _ = std::fs::remove_file(&new_path);
        return Err(Error::Io(e));
    }

    Ok(Installed {
        path: target,
        previous: had_old.then_some(old_path),
    })
}

/// A freshly installed binary whose predecessor is still kept aside. Returned by
/// [`install_bytes_reversible`] and
/// [`Updater::install_reversible`](crate::Updater::install_reversible).
///
/// The new binary is already in place at [`path`](Self::path). Call
/// [`commit`](Self::commit) once it is known to work, or
/// [`rollback`](Self::rollback) to put the previous binary back.
///
/// Dropping the handle without calling either leaves the previous binary at
/// `.<name>.old` next to the target, and the next install discards it.
#[derive(Debug)]
#[must_use = "an installed update should be committed or rolled back"]
pub struct Installed {
    path: PathBuf,
    previous: Option<PathBuf>,
}

impl Installed {
    /// Where the new binary was installed.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Where the previous binary is kept until [`commit`](Self::commit) or
    /// [`rollback`](Self::rollback). `None` when the install created the target
    /// rather than replacing a file.
    pub fn previous(&self) -> Option<&Path> {
        self.previous.as_deref()
    }

    /// Keeps the new binary and discards the previous one.
    ///
    /// Best effort: where the previous binary cannot be deleted (on Windows,
    /// while a process still runs from it), it is hidden instead and the next
    /// install removes it.
    pub fn commit(self) {
        if let Some(old) = &self.previous {
            discard(old);
        }
    }

    /// Puts the previous binary back at [`path`](Self::path), replacing the new
    /// one. When the install created the target, removes it instead.
    ///
    /// The restore is a single atomic rename where the platform allows it. On
    /// Windows the new binary may still be running (a process started from it
    /// has not exited yet) and cannot be replaced. It is then renamed aside to
    /// `.<name>.failed` first, and deleted or hidden after the restore.
    pub fn rollback(self) -> Result<()> {
        let Some(old) = &self.previous else {
            return match std::fs::remove_file(&self.path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(Error::Io(e)),
                _ => Ok(()),
            };
        };
        let Err(direct) = std::fs::rename(old, &self.path) else {
            return Ok(());
        };
        // Move the new binary out of the way. Renaming a running executable is
        // allowed on Windows, even though replacing it is not.
        let Some(failed) = failed_path(&self.path) else {
            return Err(Error::Io(direct));
        };
        let _ = std::fs::remove_file(&failed);
        if std::fs::rename(&self.path, &failed).is_err() {
            return Err(Error::Io(direct));
        }
        if let Err(e) = std::fs::rename(old, &self.path) {
            let _ = std::fs::rename(&failed, &self.path);
            return Err(Error::Io(e));
        }
        discard(&failed);
        Ok(())
    }
}

/// Deletes a binary that is no longer wanted. If it can't be deleted (e.g. a
/// running Windows executable), restricts and hides it instead.
fn discard(path: &Path) {
    if std::fs::remove_file(path).is_ok() {
        return;
    }
    // Before hiding it, best-effort restrict its permissions so a predictable,
    // world-readable copy isn't left behind. Best-effort only.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    let _ = hide_file(path);
}

/// Where [`Installed::rollback`] moves a new binary it cannot replace in place.
fn failed_path(target: &Path) -> Option<PathBuf> {
    let dir = target.parent()?;
    let name = target.file_name()?.to_string_lossy().to_string();
    Some(dir.join(format!(".{name}.failed")))
}

/// Returns the conventional sidecar paths for `target` (`.name.new`, `.name.old`),
/// exposed for tests and cleanup.
pub fn sidecar_paths(target: &Path) -> Option<(PathBuf, PathBuf)> {
    let dir = target.parent()?;
    let name = target.file_name()?.to_string_lossy().to_string();
    Some((
        dir.join(format!(".{name}.new")),
        dir.join(format!(".{name}.old")),
    ))
}

#[cfg(unix)]
fn write_executable(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    // Clear any stale or attacker-planted sidecar first. `remove_file` unlinks a
    // symlink itself rather than following it to its target, so the `create_new`
    // below cannot be redirected through a planted symlink. `create_new` then
    // guarantees we open a freshly created regular file (failing if one
    // reappears), so we never reuse/follow an existing file or inherit its perms.
    let _ = std::fs::remove_file(path);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o755)
        .open(path)?;
    f.write_all(data)?;
    f.sync_all()?;
    // Force exactly 0o755 regardless of the process umask.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))?;
    Ok(())
}

/// Gives the freshly written `new` file the executable mode of `target`.
///
/// `fullrust` (libc-free Linux, not in the `unix` family) has no
/// `PermissionsExt`, so the file is created `0o666 & !umask` — not executable —
/// and 0o755 cannot be spelled out. Copying an existing mode is the only way to
/// set one: take it from the binary being replaced or, on a fresh install, from
/// the running executable.
#[cfg(target_os = "fullrust")]
fn match_exec_mode(target: &Path, new: &Path) -> Result<()> {
    let perms = std::fs::metadata(target)
        .or_else(|_| std::fs::metadata(std::env::current_exe()?))?
        .permissions();
    std::fs::set_permissions(new, perms)?;
    Ok(())
}

/// Elsewhere `write_executable` already set the mode (or there is none).
#[cfg(not(target_os = "fullrust"))]
fn match_exec_mode(_target: &Path, _new: &Path) -> Result<()> {
    Ok(())
}

#[cfg(not(unix))]
fn write_executable(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    // Clear any stale/planted sidecar, then create a fresh file (failing if one
    // reappears) rather than truncating an existing one.
    let _ = std::fs::remove_file(path);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_replaces_and_keeps_it_executable() {
        let dir = std::env::temp_dir().join(format!("rsupd-install-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("app");
        // A copy of the running test binary stands in for the installed one, so
        // it carries a real executable mode on every platform.
        std::fs::copy(std::env::current_exe().unwrap(), &target).unwrap();
        let before = std::fs::metadata(&target).unwrap().permissions();

        install_bytes(&target, b"new binary").unwrap();

        assert_eq!(std::fs::read(&target).unwrap(), b"new binary");
        let after = std::fs::metadata(&target).unwrap().permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(after.mode() & 0o777, 0o755);
        }
        #[cfg(target_os = "fullrust")]
        assert_eq!(after, before);
        let _ = (before, after);
        let (new, old) = sidecar_paths(&target).unwrap();
        assert!(!new.exists() && !old.exists(), "sidecars left behind");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A fresh scratch directory holding `app` with `contents`.
    fn scratch_app(tag: &str, contents: &[u8]) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("rsupd-install-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("app");
        std::fs::write(&target, contents).unwrap();
        // Canonical, as `Installed::path` reports it.
        let target = std::fs::canonicalize(&target).unwrap();
        (dir, target)
    }

    #[test]
    fn reversible_install_keeps_the_previous_binary_until_commit() {
        let (dir, target) = scratch_app("commit", b"old binary");
        let (new, old) = sidecar_paths(&target).unwrap();

        let installed = install_bytes_reversible(&target, b"new binary").unwrap();
        assert_eq!(installed.path(), target);
        assert_eq!(installed.previous(), Some(old.as_path()));
        assert_eq!(std::fs::read(&target).unwrap(), b"new binary");
        assert_eq!(std::fs::read(&old).unwrap(), b"old binary");
        assert!(!new.exists());

        installed.commit();
        assert_eq!(std::fs::read(&target).unwrap(), b"new binary");
        assert!(!old.exists(), "commit must discard the previous binary");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollback_restores_the_previous_binary() {
        let (dir, target) = scratch_app("rollback", b"old binary");
        let (new, old) = sidecar_paths(&target).unwrap();

        let installed = install_bytes_reversible(&target, b"new binary").unwrap();
        installed.rollback().unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"old binary");
        assert!(!old.exists() && !new.exists(), "sidecars left behind");
        assert!(!failed_path(&target).unwrap().exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollback_of_a_fresh_install_removes_it() {
        let (dir, target) = scratch_app("fresh", b"");
        std::fs::remove_file(&target).unwrap();

        let installed = install_bytes_reversible(&target, b"new binary").unwrap();
        assert_eq!(installed.previous(), None);
        assert!(target.exists());
        installed.rollback().unwrap();
        assert!(!target.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn next_install_discards_a_stale_backup() {
        // An update whose outcome was never recorded (the process crashed or
        // exec'd before committing) leaves `.app.old` behind.
        let (dir, target) = scratch_app("stale", b"v1");
        let (_, old) = sidecar_paths(&target).unwrap();
        drop(install_bytes_reversible(&target, b"v2").unwrap());
        assert_eq!(std::fs::read(&old).unwrap(), b"v1");

        // The next install backs up the binary actually in place (v2), not the
        // stale v1, so a rollback lands on v2.
        let installed = install_bytes_reversible(&target, b"v3").unwrap();
        assert_eq!(std::fs::read(&old).unwrap(), b"v2");
        installed.rollback().unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"v2");
        assert!(!old.exists());

        // The plain install also clears a stale backup and leaves none.
        drop(install_bytes_reversible(&target, b"v3").unwrap());
        install_bytes(&target, b"v4").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"v4");
        assert!(!old.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
