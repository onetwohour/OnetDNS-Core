use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use onetdns_core::VERSION;

use super::install::{self, Install, UpdateLock};
use super::record::{Record, StartupAction, State};

/// Antivirus may scan a new executable before it first runs.
const VERSION_TIMEOUT: Duration = Duration::from_secs(15);
/// Long enough to connect to zone source databases.
const CHECK_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_OUTPUT_BYTES: usize = 8 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(20);
/// A grandchild may hold the pipe after the check exits.
const OUTPUT_GRACE: Duration = Duration::from_secs(2);
/// The process that applied the update is letting go of the lock.
const UNDO_LOCK_WAIT: Duration = Duration::from_secs(5);

const _: () = assert!(
    super::trial::STARTUP_LOCK_WAIT.as_secs() > VERSION_TIMEOUT.as_secs() + CHECK_TIMEOUT.as_secs(),
    "a starting server must outwait the preflight of an update being applied"
);

#[derive(Debug)]
pub(crate) struct Swapped {
    pub(crate) from: String,
    pub(crate) to: String,
}

/// The lock is not held during the download, so a server starting meanwhile does not wait.
pub(crate) fn ready_to_apply() -> Result<&'static Path, String> {
    let install = install::current()?;
    let _lock = install
        .lock(Duration::ZERO)
        .map_err(|error| error.to_string())?;
    refuse_unfinished(install)?;
    Ok(install.dir())
}

pub(crate) fn apply(
    executable: File,
    sha256: &[u8; 32],
    version: &str,
    config: Option<&Path>,
) -> Result<Swapped, String> {
    let install = install::current()?;
    let lock = install
        .lock(Duration::ZERO)
        .map_err(|error| error.to_string())?;
    refuse_unfinished(install)?;
    let from_sha256 = install::sha256_file(install.path()).map_err(|error| {
        format!(
            "Could not read the installed executable {}: {error}",
            install.path().display()
        )
    })?;
    install.stage(&lock, executable, sha256)?;
    if let Err(error) = preflight(&install.staged(), version, config) {
        install.discard_staged(&lock);
        return Err(error);
    }
    let pending = Record {
        state: State::Pending,
        from: VERSION.to_string(),
        to: version.to_string(),
        from_sha256,
        to_sha256: *sha256,
        reason: None,
    };
    swap(install, &lock, pending).inspect_err(|_| install.discard_staged(&lock))
}

const NOTHING_TO_ROLL_BACK: &str = "There is no confirmed update to go back from";

/// From the record alone, so nothing creates a lock file when there is no rollback.
pub(crate) fn rollback_ready() -> Result<(), String> {
    committed(install::current()?)
        .map(|_| ())
        .ok_or_else(|| NOTHING_TO_ROLL_BACK.to_string())
}

/// Keeps .previous on failure: it is the only copy of the previous version.
pub(crate) fn rollback(config: Option<&Path>) -> Result<Swapped, String> {
    rollback_ready()?;
    let install = install::current()?;
    let lock = install
        .lock(Duration::ZERO)
        .map_err(|error| error.to_string())?;
    let record = rollback_record(install)?;
    let previous = install.previous();
    if install::sha256_file(&previous).ok() != Some(record.from_sha256) {
        return Err(format!(
            "Cannot go back to version {} because {} is missing or was changed",
            record.from,
            previous.display()
        ));
    }
    install.stage_previous(&lock).map_err(|error| {
        format!(
            "Could not prepare {} for reinstalling: {error}",
            previous.display()
        )
    })?;
    let pending = Record {
        state: State::Pending,
        from: record.to.clone(),
        to: record.from.clone(),
        from_sha256: record.to_sha256,
        to_sha256: record.from_sha256,
        reason: None,
    };
    let result = preflight(&install.staged(), &record.from, config)
        .and_then(|()| swap(install, &lock, pending));
    if result.is_err() {
        install.unstage_previous(&lock);
    }
    result
}

/// This process is the previous version.
pub(crate) fn undo_unstarted(reason: &str) -> Result<(), String> {
    let install = install::current()?;
    let lock = install
        .lock(UNDO_LOCK_WAIT)
        .map_err(|error| error.to_string())?;
    let record = install
        .read_record()
        .ok()
        .flatten()
        .and_then(|text| Record::parse(&text))
        .filter(|record| record.state == State::Pending && record.from == VERSION)
        .ok_or_else(|| "There is no installed update to put back".to_string())?;
    if super::trial::revert(install, &lock, &record, reason) {
        Ok(())
    } else {
        Err(format!(
            "Could not put the previous executable back at {}",
            install.path().display()
        ))
    }
}

/// Hashes are not checked, so status queries read no executables; the rollback checks them.
pub(crate) fn rollback_target() -> Option<String> {
    let install = install::current().ok()?;
    committed(install)
        .filter(|_| matches!(install.previous().try_exists(), Ok(true)))
        .map(|record| record.from)
}

/// Executable hashes are not checked.
fn committed(install: &Install) -> Option<Record> {
    install
        .read_record()
        .ok()
        .flatten()
        .and_then(|text| Record::parse(&text))
        .filter(|record| record.state == State::Committed && record.to == VERSION)
}

/// A record that does not match the executable is stale and safe to overwrite.
fn refuse_unfinished(install: &Install) -> Result<(), String> {
    let text = install.read_record().map_err(|error| {
        format!(
            "Could not read the update record {}: {error}",
            install.record_path().display()
        )
    })?;
    let Some(record) = text.as_deref().and_then(Record::parse) else {
        return Ok(());
    };
    if !matches!(record.state, State::Pending | State::Trial) {
        return Ok(());
    }
    let installed = install::sha256_file(install.path()).map_err(|error| {
        format!(
            "Could not read the installed executable {}: {error}",
            install.path().display()
        )
    })?;
    if record.startup_action(VERSION, &installed) == StartupAction::Discard {
        return Ok(());
    }
    Err(format!(
        "Version {} is installed but has not finished starting; restart OnetDNS before applying another update",
        record.to
    ))
}

/// The installed executable must be the one that update installed.
fn rollback_record(install: &Install) -> Result<Record, String> {
    let installed = install::sha256_file(install.path()).map_err(|error| {
        format!(
            "Could not read the installed executable {}: {error}",
            install.path().display()
        )
    })?;
    install
        .read_record()
        .ok()
        .flatten()
        .and_then(|text| Record::parse(&text))
        .filter(|record| record.startup_action(VERSION, &installed) == StartupAction::Keep)
        .ok_or_else(|| NOTHING_TO_ROLL_BACK.to_string())
}

/// The record goes first: dying after the swap without it would start with no trial.
fn swap(install: &Install, lock: &UpdateLock, pending: Record) -> Result<Swapped, String> {
    let earlier = install
        .read_record()
        .ok()
        .flatten()
        .as_deref()
        .and_then(Record::parse);
    install.write_record(lock, &pending).map_err(|error| {
        format!(
            "Could not write the update record {}: {error}",
            install.record_path().display()
        )
    })?;
    if let Err(error) = install.swap(lock) {
        let restored = match &earlier {
            Some(record) => install.write_record(lock, record),
            None => install.remove_record(lock),
        };
        if let Err(restore) = restored {
            onetdns_core::warn!(event = "update.record_restore_failed", path = %install.record_path().display(), error = %restore, "Could not put the update record back after a failed replacement; the next start removes it");
        }
        return Err(format!(
            "Could not replace {}: {error}",
            install.path().display()
        ));
    }
    onetdns_core::info!(
        event = "update.installed",
        version = %pending.to,
        previous = %pending.from,
        "Replaced the executable; the new version is tried out when it starts"
    );
    Ok(Swapped {
        from: pending.from,
        to: pending.to,
    })
}

fn preflight(executable: &Path, version: &str, config: Option<&Path>) -> Result<(), String> {
    let mut command = Command::new(executable);
    command.arg("--version");
    let finished = run_bounded(command, VERSION_TIMEOUT)?;
    if !finished.success || finished.stdout.trim_end() != crate::update::version_line(version) {
        return Err(format!(
            "The new executable did not report version {version}; {}",
            finished.describe()
        ));
    }
    let mut command = Command::new(executable);
    command.args(["--cli", "check"]);
    if let Some(config) = config {
        command.arg("--config").arg(config);
    }
    let finished = run_bounded(command, CHECK_TIMEOUT)?;
    if !finished.success {
        return Err(format!(
            "The new version rejected the current configuration; {}",
            finished.describe()
        ));
    }
    Ok(())
}

struct Finished {
    success: bool,
    status: String,
    stdout: String,
    stderr: String,
}

impl Finished {
    fn describe(&self) -> String {
        let output: Vec<&str> = [self.stderr.trim(), self.stdout.trim()]
            .into_iter()
            .filter(|text| !text.is_empty())
            .collect();
        if output.is_empty() {
            format!("it ended with {}", self.status)
        } else {
            format!("it ended with {}: {}", self.status, output.join(" / "))
        }
    }
}

/// The rest is read and dropped, since a full pipe would keep the check from exiting.
fn run_bounded(mut command: Command, timeout: Duration) -> Result<Finished, String> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(any(windows, target_os = "linux"))]
    crate::os::net::harden_child_env(&mut command);
    let mut child = spawn(&mut command)?;
    let stdout = drain(child.stdout.take());
    let stderr = drain(child.stderr.take());
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(POLL_INTERVAL),
            Ok(None) => {
                stop(&mut child);
                return Err(format!(
                    "The new executable did not finish within {} seconds",
                    timeout.as_secs()
                ));
            }
            Err(error) => {
                stop(&mut child);
                return Err(format!("Could not wait for the new executable: {error}"));
            }
        }
    };
    Ok(Finished {
        success: status.success(),
        status: status.to_string(),
        stdout: collect(stdout),
        stderr: collect(stderr),
    })
}

/// Linux gives ETXTBSY while a child forked by another thread holds our write handle.
pub(super) fn spawn(command: &mut Command) -> Result<Child, String> {
    #[cfg(target_os = "linux")]
    for _ in 0..20 {
        match command.spawn() {
            Err(error) if error.raw_os_error() == Some(libc::ETXTBSY) => {
                std::thread::sleep(Duration::from_millis(50));
            }
            other => {
                return other.map_err(|error| format!("Could not run the new executable: {error}"))
            }
        }
    }
    command
        .spawn()
        .map_err(|error| format!("Could not run the new executable: {error}"))
}

fn stop(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn drain(pipe: Option<impl Read + Send + 'static>) -> Receiver<Vec<u8>> {
    let (sender, receiver) = mpsc::channel();
    if let Some(mut pipe) = pipe {
        let spawned = std::thread::Builder::new()
            .name("update-preflight".to_string())
            .spawn(move || {
                let mut kept = Vec::new();
                let mut buffer = [0u8; 4096];
                loop {
                    match pipe.read(&mut buffer) {
                        Ok(0) => break,
                        Ok(read) => {
                            let room = MAX_OUTPUT_BYTES.saturating_sub(kept.len());
                            kept.extend_from_slice(&buffer[..read.min(room)]);
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(_) => break,
                    }
                }
                let _ = sender.send(kept);
            });
        if let Err(error) = spawned {
            onetdns_core::warn!(event = "update.preflight_output_lost", %error, "Could not read the output of the update check; it is not shown");
        }
    }
    receiver
}

fn collect(receiver: Receiver<Vec<u8>>) -> String {
    receiver
        .recv_timeout(OUTPUT_GRACE)
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default()
}

#[cfg(test)]
#[path = "../../tests/unit/update/apply.rs"]
mod tests;
