//! Restarting the program after an in-place update.
//!
//! Mirrors goupd: re-exec the (now replaced) executable with the same arguments,
//! setting `RSUPD_DELAY=1` so the fresh process pauses briefly before starting —
//! giving the parent time to exit and release resources. On Unix and `fullrust`
//! this is an `exec` that never returns on success (and keeps the PID); on
//! Windows a new process is spawned and the current one exits.
//!
//! A program that needs to take part in the restart — for example a server that
//! hands its listening sockets and live connections to the new process — installs
//! a hook with [`UpdaterBuilder::on_restart`](crate::update::UpdaterBuilder::on_restart).
//! The hook receives a [`Restart`] describing the new process and decides how and
//! when to start it, with [`Restart::exec`] or [`Restart::spawn`].

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};

use crate::error::{Error, Result};

/// The environment variable a freshly restarted process sees; its value is the
/// number of seconds to sleep before continuing startup.
pub const DELAY_ENV: &str = "RSUPD_DELAY";

/// If `RSUPD_DELAY` is set, sleeps that many seconds. Call once early in `main`
/// so a just-updated process settles before running.
///
/// The variable is intentionally left in place (clearing it would require the
/// `unsafe` `std::env::remove_var`, which this crate forbids); it is only acted
/// on once per process and is harmless to leave set.
pub fn honor_startup_delay() {
    if let Ok(v) = std::env::var(DELAY_ENV)
        && let Ok(secs) = v.parse::<u64>()
    {
        std::thread::sleep(std::time::Duration::from_secs(secs.min(60)));
    }
}

/// The replacement process an update wants to start: which program, with which
/// arguments and extra environment.
///
/// A [`Restart`] is what a hook installed with
/// [`UpdaterBuilder::on_restart`](crate::update::UpdaterBuilder::on_restart)
/// receives. By default it re-runs the freshly installed executable with the
/// current process's arguments and `RSUPD_DELAY=1`; the hook can add environment
/// variables (e.g. to tell the new process where to find handed-over state),
/// change the startup delay, and then either replace the current process with
/// [`exec`](Self::exec) or start the new one alongside it with
/// [`spawn`](Self::spawn).
///
/// The new process inherits every file descriptor that is not close-on-exec, so
/// a hook can hand sockets to it by clearing that flag before starting it.
#[derive(Debug, Clone)]
pub struct Restart {
    program: PathBuf,
    args: Vec<OsString>,
    envs: Vec<(OsString, OsString)>,
    delay: Option<u64>,
}

impl Restart {
    /// A restart of `program` with the current process's arguments and the
    /// default one-second startup delay.
    pub fn new(program: impl Into<PathBuf>) -> Restart {
        Restart {
            program: program.into(),
            args: std::env::args_os().skip(1).collect(),
            envs: Vec::new(),
            delay: Some(1),
        }
    }

    /// The executable that will be started (the freshly installed binary).
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// The arguments the new process gets (not including the program name).
    pub fn get_args(&self) -> &[OsString] {
        &self.args
    }

    /// Replaces the arguments (by default, the current process's own).
    pub fn args<I, S>(mut self, args: I) -> Restart
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.args = args.into_iter().map(|a| a.as_ref().to_owned()).collect();
        self
    }

    /// Adds an environment variable for the new process.
    pub fn env(mut self, key: impl AsRef<OsStr>, value: impl AsRef<OsStr>) -> Restart {
        self.envs
            .push((key.as_ref().to_owned(), value.as_ref().to_owned()));
        self
    }

    /// Adds several environment variables for the new process.
    pub fn envs<I, K, V>(mut self, vars: I) -> Restart
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        for (k, v) in vars {
            self = self.env(k, v);
        }
        self
    }

    /// Sets the startup delay, in seconds, that [`honor_startup_delay`] applies in
    /// the new process (`RSUPD_DELAY`). The default is 1. Pass 0 when the new
    /// process should start serving at once — e.g. when it takes over sockets the
    /// current process keeps open meanwhile.
    pub fn startup_delay(mut self, secs: u64) -> Restart {
        self.delay = Some(secs);
        self
    }

    /// The [`Command`] this restart would run. Useful for starting the process in
    /// some custom way; [`exec`](Self::exec) and [`spawn`](Self::spawn) cover the
    /// usual cases.
    pub fn command(&self) -> Command {
        let mut cmd = Command::new(&self.program);
        cmd.args(&self.args);
        if let Some(delay) = self.delay {
            cmd.env(DELAY_ENV, delay.to_string());
        }
        for (k, v) in &self.envs {
            cmd.env(k, v);
        }
        cmd
    }

    /// Starts the new process alongside the current one and returns it. The
    /// current process keeps running; it is up to the caller to exit once the
    /// new process has taken over.
    pub fn spawn(self) -> Result<Child> {
        Ok(self.command().spawn()?)
    }

    /// Replaces the current process with the new one, keeping the PID. Only
    /// returns on failure.
    ///
    /// `fullrust` (libc-free Linux, not in the `unix` family) carries the same
    /// `CommandExt` under `std::os::fullrust`.
    #[cfg(any(unix, target_os = "fullrust"))]
    pub fn exec(self) -> Error {
        #[cfg(target_os = "fullrust")]
        use std::os::fullrust::process::CommandExt;
        #[cfg(unix)]
        use std::os::unix::process::CommandExt;
        Error::Io(self.command().exec())
    }

    /// Replacing the process image is not available on this platform; always
    /// fails. Use [`spawn`](Self::spawn) and exit instead.
    #[cfg(not(any(unix, target_os = "fullrust")))]
    pub fn exec(self) -> Error {
        Error::Other("exec is not supported on this platform; use spawn".into())
    }
}

/// The restart [`Updater::update`](crate::Updater::update) performs without a
/// hook. Like [`restart`], except that on Windows it returns `Ok` after spawning
/// the new process instead of exiting, so the caller can commit the update
/// first. Elsewhere it only returns on failure.
pub(crate) fn default_restart(restart: Restart) -> Result<()> {
    #[cfg(any(unix, target_os = "fullrust"))]
    return Err(restart.exec());
    #[cfg(windows)]
    return restart.spawn().map(drop);
    #[cfg(not(any(unix, windows, target_os = "fullrust")))]
    {
        let _ = restart;
        Err(Error::Other(
            "restart not supported on this platform".into(),
        ))
    }
}

/// Re-executes `self_exe` with the current process arguments.
#[cfg(any(unix, target_os = "fullrust"))]
pub fn restart(self_exe: &Path) -> Result<()> {
    Err(Restart::new(self_exe).exec())
}

/// Spawns a replacement process and exits the current one.
#[cfg(windows)]
pub fn restart(self_exe: &Path) -> Result<()> {
    Restart::new(self_exe).spawn()?;
    std::process::exit(0);
}

#[cfg(not(any(unix, windows, target_os = "fullrust")))]
pub fn restart(_self_exe: &Path) -> Result<()> {
    Err(Error::Other(
        "restart not supported on this platform".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn envs_of(cmd: &Command) -> Vec<(String, Option<String>)> {
        cmd.get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect()
    }

    #[test]
    fn default_restart_sets_delay_and_keeps_args() {
        let r = Restart::new("/bin/true");
        assert_eq!(r.program(), Path::new("/bin/true"));
        let expected: Vec<OsString> = std::env::args_os().skip(1).collect();
        assert_eq!(r.get_args(), expected.as_slice());
        let cmd = r.command();
        assert_eq!(
            envs_of(&cmd),
            vec![(DELAY_ENV.to_string(), Some("1".to_string()))]
        );
    }

    #[test]
    fn hook_can_add_env_change_args_and_delay() {
        let r = Restart::new("/bin/true")
            .args(["--serve", "x"])
            .env("A", "1")
            .envs(vec![("B".to_string(), "2".to_string())])
            .startup_delay(0);
        let cmd = r.command();
        let args: Vec<_> = cmd.get_args().collect();
        assert_eq!(args, ["--serve", "x"]);
        let envs = envs_of(&cmd);
        assert!(envs.contains(&(DELAY_ENV.to_string(), Some("0".to_string()))));
        assert!(envs.contains(&("A".to_string(), Some("1".to_string()))));
        assert!(envs.contains(&("B".to_string(), Some("2".to_string()))));
    }

    #[cfg(unix)]
    #[test]
    fn spawn_runs_the_program_with_the_env() {
        let child = Restart::new("/bin/sh")
            .args(["-c", "test \"$X\" = yes && test \"$RSUPD_DELAY\" = 0"])
            .env("X", "yes")
            .startup_delay(0)
            .spawn()
            .unwrap();
        let status = child.wait_with_output().unwrap().status;
        assert!(status.success());
    }
}
