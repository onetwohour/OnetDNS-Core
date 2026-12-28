//! The supervisor's side: starts the worker, starts it again when it exits abnormally, judges an
//! update on trial, and links a successor to the worker it takes over from.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::channel::{self, Hello};
use super::sys::{self, Process};
use super::{RestartDecision, RestartPolicy, MAX_STARTUP_FAILURES};
use crate::error::{BoxResult, Context};
use crate::generation::handoff::wire::{self, Frame, FrameReader, Stream, PROTOCOL};
use crate::generation::handoff::LinkError;
use crate::tui::ChildConsole;
use crate::update::launch::UPDATE_EXIT_CODE;
use crate::update::trial::{Startup, Trial, WAIT_REPORT_INTERVAL};

const RESTARTS_ENV: &str = "ONETDNS_SUPERVISOR_RESTARTS";
const POLL_INTERVAL: Duration = Duration::from_millis(20);
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);
/// A successor that has not introduced itself by then is stopped.
const HELLO_WAIT: Duration = Duration::from_secs(30);
/// How long the previous worker may take to end once its successor runs everything.
const END_GRACE: Duration = Duration::from_secs(30);

/// How to start a worker; the platform adds its end of the channel.
pub(super) struct WorkerCommand<'a> {
    pub(super) image: &'a Path,
    /// `argv[0]`, the name ps and service managers show.
    pub(super) program: &'a Path,
    pub(super) args: Vec<OsString>,
    pub(super) env: Vec<(&'static str, OsString)>,
}

/// A worker process and the supervisor's end of its channel.
pub(super) struct Worker {
    pub(super) process: Process,
    pub(super) channel: Stream,
    reader: FrameReader,
    /// Cleared once the worker closes its end.
    open: bool,
    /// Its hello, until the supervisor answers it.
    hello: Option<Hello>,
    answered: bool,
    ready: bool,
    /// Asked for a successor; cleared when the supervisor takes up the request.
    wants_successor: bool,
    /// Started to take over; once it runs everything, this supervisor execs its version.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    follow: bool,
    started: Instant,
}

impl Worker {
    /// A worker that has not introduced itself yet.
    fn new(process: Process, channel: Stream) -> Self {
        Worker {
            process,
            channel,
            reader: FrameReader::default(),
            open: true,
            hello: None,
            answered: false,
            ready: false,
            wants_successor: false,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            follow: false,
            started: Instant::now(),
        }
    }

    /// Handles what the worker sent. Fails when it broke the protocol; the caller then ends it.
    fn poll(&mut self) -> Result<(), String> {
        while self.open {
            match self.reader.read(&self.channel) {
                Ok(Some(frame)) => self.handle(frame)?,
                Ok(None) => break,
                Err(LinkError::Gone) => self.open = false,
                Err(error) => return Err(error.to_string()),
            }
        }
        Ok(())
    }

    fn handle(&mut self, frame: Frame) -> Result<(), String> {
        if !self.answered && self.hello.is_none() {
            self.hello = Some(Hello::read(&frame).map_err(|error| error.to_string())?);
            return Ok(());
        }
        if self.answered && !self.ready && channel::is_bare(&frame, channel::READY) {
            self.ready = true;
            return Ok(());
        }
        if self.ready && !self.wants_successor && channel::is_bare(&frame, channel::SUCCESSOR) {
            self.wants_successor = true;
            return Ok(());
        }
        Err(format!("It sent message kind {} out of turn", frame.kind))
    }

    /// Lets a worker that does not take over run on its own. Returns the hello of one that speaks
    /// another handoff protocol, left unanswered.
    fn answer_run(&mut self) -> Result<Option<Hello>, String> {
        let Some(hello) = self.hello.take() else {
            return Ok(None);
        };
        if hello.protocol != PROTOCOL {
            return Ok(Some(hello));
        }
        // Started from this supervisor's own image, so it must be this version.
        #[cfg(target_os = "linux")]
        if hello.version != crate::update::VERSION {
            return Err(format!(
                "It is version {}, not {}",
                hello.version,
                crate::update::VERSION
            ));
        }
        self.answered = true;
        wire::send(&self.channel, &Frame::new(channel::RUN))
            .map_err(|error| format!("Could not answer it: {error}"))?;
        Ok(None)
    }

    pub(super) fn tell(&self, frame: &Frame) {
        if let Err(error) = wire::send(&self.channel, frame) {
            onetdns_core::warn!(event = "supervisor.send_failed", pid = self.process.id(), kind = frame.kind, %error, "Could not tell the DNS service process how the update went");
        }
    }
}

/// Starts `image` as a worker.
fn spawn_worker(
    image: &Path,
    program: &Path,
    config_path: Option<&Path>,
    no_web: bool,
    restarts: u64,
) -> BoxResult<Worker> {
    let mut args: Vec<OsString> = vec!["run".into()];
    if let Some(path) = config_path {
        args.push("--config".into());
        args.push(path.into());
    }
    if no_web {
        args.push("--no-web".into());
    }
    args.push("--no-supervisor".into());
    let env = vec![
        (RESTARTS_ENV, restarts.to_string().into()),
        (
            crate::update::install::INSTALL_PATH_ENV,
            crate::update::install::current()
                .map(|install| install.path().as_os_str().to_os_string())
                .unwrap_or_default(),
        ),
    ];
    let (process, channel) = sys::spawn(&WorkerCommand {
        image,
        program,
        args,
        env,
    })?;
    channel
        .set_nonblocking(true)
        .with_context(|| "Could not create the channel to the DNS service process")?;
    Ok(Worker::new(process, channel))
}

/// A worker started from the install path to take over from the current one.
struct Successor {
    worker: Worker,
    /// Set from its introduction until it is ready: its version is on trial, and the current
    /// worker holds the link to it.
    trial: Option<Trial>,
}

enum Failure {
    /// Not known to have exited, so it is stopped.
    Refused(String),
    /// Exited and reaped.
    Exited(String),
    /// Its trial ran out.
    Expired,
}

/// The current worker was told to end because its successor runs everything.
struct Ending {
    deadline: Instant,
    killed: bool,
}

impl Ending {
    /// Kills the current worker once its time to end has run out.
    fn kill_late(&mut self, current: &Worker) {
        if !self.killed && Instant::now() >= self.deadline {
            onetdns_core::warn!(
                event = "supervisor.predecessor_killed",
                pid = current.process.id(),
                "The previous version did not end after the new one took over; killing it"
            );
            current.process.kill();
            self.killed = true;
        }
    }
}

impl Successor {
    fn start(
        program: &Path,
        config_path: Option<&Path>,
        no_web: bool,
        restarts: u64,
        current: &Worker,
    ) -> Result<Self, String> {
        super::room_for_successor(sys::memory(&current.process))?;
        let install = crate::update::install::current()?;
        let worker = spawn_worker(install.path(), program, config_path, no_web, restarts)
            .map_err(|error| error.to_string())?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let worker = Worker {
            follow: true,
            ..worker
        };
        onetdns_core::info!(
            event = "supervisor.successor_started",
            pid = worker.process.id(),
            "Started the new version beside the running one"
        );
        Ok(Self {
            worker,
            trial: None,
        })
    }

    /// Moves it along once; ending the current worker once it is ready.
    fn step(&mut self, current: &Worker, ending: &mut Option<Ending>) -> Option<Failure> {
        let worker = &mut self.worker;
        if let Err(error) = worker.poll() {
            return Some(Failure::Refused(format!(
                "The new version does not follow the supervisor protocol: {error}"
            )));
        }
        if let Some(hello) = worker.hello.take() {
            if hello.protocol != PROTOCOL {
                return Some(Failure::Refused(format!(
                    "The new version speaks handoff protocol {}, not {PROTOCOL}",
                    hello.protocol
                )));
            }
            worker.answered = true;
            match crate::update::trial::for_successor(&hello.version) {
                Ok(trial) => self.trial = Some(trial),
                Err(reason) => return Some(Failure::Refused(reason)),
            }
            match link(worker, current) {
                Ok(()) => {}
                // It ended and closed its channel; the exit check below says how.
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                    ) => {}
                Err(error) => {
                    return Some(Failure::Refused(format!(
                        "Could not connect the new version to the running one: {error}"
                    )))
                }
            }
        }
        if ending.is_some() {
            return None;
        }
        // Checked after the channel: a ready it sent before it exited must not end the running
        // version.
        match worker.process.try_wait() {
            Ok(None) => {}
            Ok(Some(status)) => {
                return Some(Failure::Exited(format!(
                    "The new version exited before it took over ({})",
                    sys::status_text(status)
                )))
            }
            Err(error) => {
                return Some(Failure::Refused(format!(
                    "Could not check the state of the new version: {error}"
                )))
            }
        }
        // Its channel closes as it exits, before the exit can be seen.
        if !worker.open {
            return Some(Failure::Refused(
                "The new version closed its channel".to_string(),
            ));
        }
        if worker.ready {
            if let Some(trial) = self.trial.take() {
                if let Err((trial, error)) = trial.commit() {
                    self.trial = Some(trial);
                    return Some(Failure::Refused(format!(
                        "Could not record that the new version became ready: {error}"
                    )));
                }
            }
            current.tell(&Frame::new(channel::END));
            *ending = Some(Ending {
                deadline: Instant::now() + END_GRACE,
                killed: false,
            });
            return None;
        }
        if !worker.answered && worker.started.elapsed() >= HELLO_WAIT {
            return Some(Failure::Refused(
                "The new version did not start in time".to_string(),
            ));
        }
        self.trial
            .as_ref()
            .is_some_and(Trial::expired)
            .then_some(Failure::Expired)
    }

    /// Stops it unless it exited. Without a trial it took nothing over, and the current worker
    /// restarts the way it does without a successor. Otherwise the update is put back, and the
    /// current worker is told to serve on once the new version is known to have ended. Returns the
    /// trial and reason of an update it could not put back.
    fn give_up(self, current: Option<&Worker>, failure: Failure) -> Option<(Trial, String)> {
        let Successor { worker, trial } = self;
        let ended = matches!(failure, Failure::Exited(_)) || kill_child(&worker, None);
        let reason = match &failure {
            Failure::Refused(reason) | Failure::Exited(reason) => reason.as_str(),
            Failure::Expired => "The new version did not become ready in time",
        };
        let Some(trial) = trial else {
            onetdns_core::warn!(event = "supervisor.successor_failed", %reason, "The new version cannot take over beside the running one; the running one restarts into it");
            if let Some(current) = current {
                current.tell(&channel::no_successor(reason));
            }
            return None;
        };
        let reverted = match failure {
            Failure::Expired => trial.revert_expired(),
            _ => trial.revert(reason),
        };
        match current {
            Some(current) if ended => current.tell(&Frame::new(channel::CANCEL)),
            Some(_) => onetdns_core::error!(event = "supervisor.successor_unconfirmed", "Could not confirm that the new version ended; the running version settles the handoff when it times out"),
            None => {}
        }
        reverted.err().map(|trial| (trial, reason.to_string()))
    }
}

/// Gives the successor its end of a new link to take over through, and the current worker its end
/// to hand over through.
fn link(successor: &Worker, current: &Worker) -> std::io::Result<()> {
    let (handing, taking) = wire::pair()?;
    wire::send(
        &successor.channel,
        &sys::with_stream(
            channel::TAKE_OVER,
            taking,
            &successor.process,
            &current.process,
        )?,
    )?;
    current.tell(&sys::with_stream(
        channel::LINK,
        handing,
        &current.process,
        &successor.process,
    )?);
    Ok(())
}

fn terminate_child(child: &Worker, console: Option<&ChildConsole>) {
    child.process.stop();
    let deadline = Instant::now() + SHUTDOWN_GRACE;
    while Instant::now() < deadline {
        match child.process.try_wait() {
            Ok(Some(status)) => {
                if let Some(console) = console {
                    console.child_exited(status);
                }
                return;
            }
            Ok(None) => std::thread::sleep(POLL_INTERVAL),
            Err(error) => {
                onetdns_core::warn!(event = "supervisor.child_wait_failed", pid = child.process.id(), %error, "Could not check the state of the exiting child process; killing it now");
                break;
            }
        }
    }
    kill_child(child, console);
}

/// Whether it was reaped.
fn kill_child(child: &Worker, console: Option<&ChildConsole>) -> bool {
    child.process.kill();
    match child.process.wait() {
        Ok(status) => {
            if let Some(console) = console {
                console.child_exited(status);
            }
            true
        }
        Err(error) => {
            onetdns_core::warn!(event = "supervisor.child_reap_failed", pid = child.process.id(), %error, "Could not reap the exited child process");
            false
        }
    }
}

/// Returns false if a stop arrived first.
fn sleep_until(delay: Duration, stop: &AtomicBool) -> bool {
    let deadline = Instant::now() + delay;
    while Instant::now() < deadline {
        if stop.load(Ordering::Acquire) {
            return false;
        }
        std::thread::sleep(POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now())));
    }
    !stop.load(Ordering::Acquire)
}

/// Puts the version an update swapped in on trial before its first worker starts, as the supervisor
/// of the previous version: a worker that fails before it says hello is reverted too.
fn trial_after_update() -> Option<Trial> {
    match crate::update::trial::for_installed() {
        Ok(trial) => Some(trial),
        Err(reason) => {
            onetdns_core::warn!(event = "update.trial_start_failed", %reason, "Could not put the new version on trial; it runs without the automatic revert");
            None
        }
    }
}

/// Gives the workers the path of the config file a start reads.
pub fn run(config_path: Option<PathBuf>, no_web: bool) -> BoxResult<()> {
    let config_path = crate::config::auto::start_config(config_path, no_web)?;
    match supervise(
        config_path,
        no_web,
        crate::os::shutdown::install_shutdown_handler(),
        &mut || {},
        None,
    )? {
        Ended::Stopped => Ok(()),
        Ended::Superseded => Err(crate::anyhow!(sys::supersede())),
    }
}

/// Run by the Windows service, which creates no config file: without `--config` it runs on
/// defaults. `starting` is called while the update record is handled and `ready` once a worker is
/// ready, so the service can report both to the service manager.
#[cfg(windows)]
pub fn run_service(
    config_path: Option<PathBuf>,
    stop: Arc<AtomicBool>,
    starting: &mut dyn FnMut(),
    ready: Box<dyn FnOnce()>,
) -> BoxResult<Ended> {
    supervise(config_path, false, stop, starting, Some(ready))
}

/// How supervising ended.
pub enum Ended {
    Stopped,
    /// The installed version has to supervise in this supervisor's place: a worker started from
    /// the install path speaks another handoff protocol, this supervisor could not exec the
    /// version its worker runs, or the update on trial was put back after supervising failed.
    Superseded,
}

/// Supervises workers until `stop` is set. Also settles updates: a new version that exits before
/// ready or misses its deadline is reverted, a child's update exit starts the swapped executable,
/// and a successor that took over is handed to the supervisor of its own version where the platform
/// can exec one.
fn supervise(
    config_path: Option<PathBuf>,
    no_web: bool,
    stop: Arc<AtomicBool>,
    starting: &mut dyn FnMut(),
    ready: Option<Box<dyn FnOnce()>>,
) -> BoxResult<Ended> {
    let next = sys::adopted()?.map(|(process, channel)| Worker {
        answered: true,
        ready: true,
        ..Worker::new(process, channel)
    });
    // A supervisor that hands a worker down has settled that worker's trial.
    let trial = if next.is_some() {
        None
    } else {
        match crate::update::trial::on_start(starting) {
            Startup::Normal => None,
            Startup::Trial(trial) => Some(trial),
            Startup::Reverted => {
                sys::follow_install().map_err(|reason| crate::anyhow!(reason))?;
                None
            }
        }
    };
    let mut supervisor = match Supervisor::new(config_path, no_web, stop, ready, next.is_some()) {
        Ok(supervisor) => Supervisor {
            trial,
            ..supervisor
        },
        Err(error) => return put_back(trial, error),
    };
    match supervisor.run(next, starting) {
        Err(error) => put_back(supervisor.trial.take(), error),
        ended => ended,
    }
}

/// A supervisor that fails while an update is on trial puts it back, and the restored version
/// supervises in its place.
fn put_back(
    trial: Option<Trial>,
    error: Box<dyn std::error::Error + Send + Sync>,
) -> BoxResult<Ended> {
    let reason = format!("The new version could not supervise the DNS service: {error}");
    match trial.map(|trial| trial.revert(&reason)) {
        Some(Ok(())) => Ok(Ended::Superseded),
        _ => Err(error),
    }
}

/// What the supervisor carries from one worker to the next.
struct Supervisor {
    config_path: Option<PathBuf>,
    no_web: bool,
    stop: Arc<AtomicBool>,
    program: PathBuf,
    console: Option<ChildConsole>,
    /// Called once, when a worker is first ready.
    ready: Option<Box<dyn FnOnce()>>,
    /// The version the workers run is on trial.
    trial: Option<Trial>,
    /// An update whose version no longer runs, with why it goes back: putting it back failed, so it
    /// is tried again each time its deadline passes. It keeps the update lock meanwhile, so no
    /// other update replaces the version it restores.
    unreverted: Option<(Trial, String)>,
    policy: RestartPolicy,
    restarts: u64,
    /// The user to drop to once a worker is ready; taken when the supervisor drops to it.
    #[cfg(target_os = "linux")]
    run_as: Option<(String, Option<String>)>,
    /// This supervisor could not exec the version its worker runs; it gives way to the installed
    /// version before it starts another worker, which it would start from its own older image.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    behind: bool,
}

/// How watching one worker ended.
enum Watched {
    /// `stop` was set and the workers are stopped.
    Stopped,
    /// The worker spoke another handoff protocol and was killed.
    Superseded,
    /// The worker was stopped to put the previous version back; the next one starts at once.
    Reverted,
    Exited(Exit),
}

/// What the restart policy weighs of an exited worker.
struct Exit {
    status: ExitStatus,
    ready: bool,
    runtime: Duration,
}

impl Supervisor {
    /// `adopted` when it takes over a worker another supervisor handed down.
    fn new(
        config_path: Option<PathBuf>,
        no_web: bool,
        stop: Arc<AtomicBool>,
        ready: Option<Box<dyn FnOnce()>>,
        adopted: bool,
    ) -> BoxResult<Self> {
        let program = std::env::current_exe()
            .with_context(|| "Could not find the path of the current executable")?;
        let config = onetdns_config::Config::load_or_default(config_path.as_deref())?;
        #[cfg(target_os = "linux")]
        let run_as = config
            .run_as_user
            .clone()
            .map(|user| (user, config.run_as_group.clone()));
        drop(config);
        sys::harden()?;
        let handed_down = sys::handed_down_console();
        let console = if adopted {
            handed_down
        } else {
            ChildConsole::capture()
        };
        Ok(Supervisor {
            config_path,
            no_web,
            stop,
            program,
            console,
            ready,
            trial: None,
            unreverted: None,
            policy: RestartPolicy::default(),
            restarts: 0,
            #[cfg(target_os = "linux")]
            run_as,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            behind: false,
        })
    }

    /// `starting` is called while no worker has been ready yet.
    fn run(&mut self, mut next: Option<Worker>, starting: &mut dyn FnMut()) -> BoxResult<Ended> {
        loop {
            if self.stop.load(Ordering::Acquire) {
                return Ok(Ended::Stopped);
            }
            let child = match next.take() {
                Some(child) => child,
                None => self.spawn()?,
            };
            match self.watch(child, starting)? {
                Watched::Stopped => return Ok(Ended::Stopped),
                Watched::Superseded => return Ok(Ended::Superseded),
                Watched::Reverted => {}
                Watched::Exited(exit) => {
                    if !self.after_exit(exit)? {
                        return Ok(Ended::Stopped);
                    }
                    #[cfg(any(target_os = "linux", target_os = "macos"))]
                    if self.behind {
                        return Ok(Ended::Superseded);
                    }
                }
            }
        }
    }

    fn spawn(&self) -> BoxResult<Worker> {
        let child = spawn_worker(
            &sys::worker_image()?,
            &self.program,
            self.config_path.as_deref(),
            self.no_web,
            self.restarts,
        )?;
        onetdns_core::info!(
            event = "supervisor.child_started",
            pid = child.process.id(),
            restarts = self.restarts,
            "Started the DNS service process"
        );
        Ok(child)
    }

    /// Watches `child`, and the successor that takes over from it, until it ends.
    fn watch(&mut self, mut child: Worker, starting: &mut dyn FnMut()) -> BoxResult<Watched> {
        let mut successor: Option<Successor> = None;
        let mut ending: Option<Ending> = None;
        let mut reported: Option<Instant> = None;
        loop {
            if self.stop.load(Ordering::Acquire) {
                if let Some(successor) = successor.take() {
                    terminate_child(&successor.worker, self.console.as_ref());
                }
                terminate_child(&child, self.console.as_ref());
                return Ok(Watched::Stopped);
            }
            match child.poll().and_then(|()| child.answer_run()) {
                Ok(Some(hello)) => {
                    onetdns_core::info!(event = "supervisor.superseded", version = %hello.version, protocol = hello.protocol, "The installed version speaks another handoff protocol, so its own supervisor takes over from this one");
                    kill_child(&child, self.console.as_ref());
                    return Ok(Watched::Superseded);
                }
                Ok(None) => {}
                Err(error) => {
                    onetdns_core::error!(event = "supervisor.child_refused", pid = child.process.id(), %error, "Stopping a DNS service process that does not follow the supervisor protocol");
                    child.process.kill();
                    child.open = false;
                }
            }
            if let Some(failure) = successor
                .as_mut()
                .and_then(|successor| successor.step(&child, &mut ending))
            {
                if let Some(successor) = successor.take() {
                    self.keep_unreverted(successor.give_up(Some(&child), failure));
                }
            }
            if child.ready {
                self.settle_ready();
                #[cfg(target_os = "linux")]
                self.drop_privileges(&child)?;
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                self.hand_down(&mut child);
            }
            if self.revert_due(&child)? {
                return Ok(Watched::Reverted);
            }
            if child.wants_successor {
                child.wants_successor = false;
                if successor.is_some() || ending.is_some() {
                    child.tell(&channel::no_successor(
                        "A new version is already taking over",
                    ));
                } else {
                    successor = self.start_successor(&child);
                }
            }
            if let Some(ending) = ending.as_mut() {
                ending.kill_late(&child);
            }
            let Some(status) = child.process.try_wait()? else {
                if self.ready.is_some()
                    && reported.is_none_or(|at| at.elapsed() >= WAIT_REPORT_INTERVAL)
                {
                    reported = Some(Instant::now());
                    starting();
                }
                std::thread::sleep(POLL_INTERVAL);
                continue;
            };
            if let Some(taking) = successor.take() {
                if taking.worker.answered {
                    onetdns_core::info!(
                        event = "supervisor.predecessor_ended",
                        status = %sys::status_text(status),
                        "The previous version ended; supervising the new one"
                    );
                    self.trial = taking.trial;
                    child = taking.worker;
                    ending = None;
                    continue;
                }
                self.keep_unreverted(taking.give_up(
                    None,
                    Failure::Refused(
                        "The running version ended before the new one started".to_string(),
                    ),
                ));
            }
            return Ok(Watched::Exited(Exit {
                status,
                ready: child.ready,
                runtime: child.started.elapsed(),
            }));
        }
    }

    /// Reports readiness to the caller once, and confirms the update on trial.
    fn settle_ready(&mut self) {
        if let Some(ready) = self.ready.take() {
            ready();
        }
        if let Some(trial) = self.trial.take() {
            trial.commit_or_leave();
        }
    }

    /// Puts back the updates whose deadline passed. True when it put back the version the workers
    /// run and stopped `child`, so the restored version starts next.
    fn revert_due(&mut self, child: &Worker) -> BoxResult<bool> {
        if let Some((trial, reason)) = self.unreverted.take_if(|(trial, _)| trial.expired()) {
            self.keep_unreverted(trial.revert(&reason).err().map(|trial| (trial, reason)));
        }
        let Some(trial) = self.trial.take_if(|trial| trial.expired()) else {
            return Ok(false);
        };
        if let Err(trial) = trial.revert_expired() {
            self.trial = Some(trial);
            return Ok(false);
        }
        terminate_child(child, self.console.as_ref());
        sys::follow_install().map_err(|reason| crate::anyhow!(reason))?;
        Ok(true)
    }

    /// Holds an update `left` that could not be put back, to try again.
    fn keep_unreverted(&mut self, left: Option<(Trial, String)>) {
        if left.is_some() {
            self.unreverted = left;
        }
    }

    /// Drops to `run_as` once a worker is ready. Failing that, or losing the right to start the
    /// worker again, stops the service.
    #[cfg(target_os = "linux")]
    fn drop_privileges(&mut self, child: &Worker) -> BoxResult<()> {
        let Some((user, group)) = self.run_as.take() else {
            return Ok(());
        };
        if let Err(error) = crate::os::privdrop::drop_privileges(&user, group.as_deref()) {
            terminate_child(child, self.console.as_ref());
            return Err(crate::anyhow!(format!(
                "Stopping the service because the supervisor could not drop privileges: {error}"
            )));
        }
        if let Err(error) =
            crate::os::privdrop::executable_still_runnable(Path::new(sys::SELF_IMAGE))
        {
            terminate_child(child, self.console.as_ref());
            return Err(crate::anyhow!(format!(
                "Stopping the service because {user} cannot run {} to restart the DNS service process: {error}",
                self.program.display()
            )));
        }
        onetdns_core::info!(
            event = "supervisor.privdrop_applied",
            user,
            "Dropped the supervisor's privileges"
        );
        Ok(())
    }

    /// Hands a successor that took over to the supervisor of its own version.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn hand_down(&mut self, child: &mut Worker) {
        if !child.follow {
            return;
        }
        onetdns_core::info!(
            event = "supervisor.update_exec",
            "Starting the supervisor of the new version"
        );
        let error = sys::exec_adopting(child, self.console.as_ref());
        onetdns_core::error!(event = "supervisor.update_exec_failed", %error, "Could not start the supervisor of the new version; this one supervises the DNS service process until it ends, then gives way to the new version");
        child.follow = false;
        self.behind = true;
    }

    /// Starts the installed version beside `child` to take over, or tells `child` why it cannot.
    fn start_successor(&self, child: &Worker) -> Option<Successor> {
        match Successor::start(
            &self.program,
            self.config_path.as_deref(),
            self.no_web,
            self.restarts,
            child,
        ) {
            Ok(started) => Some(started),
            Err(reason) => {
                onetdns_core::warn!(event = "supervisor.successor_failed", %reason, "The new version cannot take over beside the running one; the running one restarts into it");
                child.tell(&channel::no_successor(&reason));
                None
            }
        }
    }

    /// Settles an update the exit decides, or applies the restart policy. False when a stop
    /// arrived.
    fn after_exit(&mut self, exit: Exit) -> BoxResult<bool> {
        let Exit {
            status,
            ready,
            runtime,
        } = exit;
        if let Some(console) = &self.console {
            console.child_exited(status);
        }
        if self.stop.load(Ordering::Acquire) {
            return Ok(false);
        }
        if let Some(trial) = self.trial.take() {
            let reason = format!(
                "The new version exited before it became ready ({})",
                sys::status_text(status)
            );
            match trial.revert(&reason) {
                Ok(()) => {
                    sys::follow_install().map_err(|reason| crate::anyhow!(reason))?;
                    return Ok(true);
                }
                Err(trial) => self.trial = Some(trial),
            }
        } else if status.code() == Some(UPDATE_EXIT_CODE) {
            onetdns_core::info!(
                event = "supervisor.update_exec",
                "The DNS service process installed an update; starting the new version"
            );
            match sys::follow_install() {
                Ok(()) => self.trial = trial_after_update(),
                Err(error) => {
                    onetdns_core::error!(event = "supervisor.update_exec_failed", %error, "Could not start the new version; putting the previous executable back");
                    if let Err(error) = crate::update::apply::undo_unstarted(&format!(
                        "Could not start the new version: {error}"
                    )) {
                        onetdns_core::error!(event = "supervisor.update_undo_failed", %error, "Could not put the previous executable back; supervising the running version");
                    }
                }
            }
            return Ok(true);
        }
        match self.policy.child_exited(ready, runtime) {
            RestartDecision::GiveUp => Err(crate::anyhow!(format!(
                "The DNS child exited {MAX_STARTUP_FAILURES} times in a row before becoming ready ({})",
                sys::status_text(status)
            ))),
            RestartDecision::RestartAfter(delay) => {
                self.restarts = self.restarts.saturating_add(1);
                onetdns_core::error!(event = "supervisor.child_restarted",
                    status = %sys::status_text(status),
                    ready,
                    runtime_ms = runtime.as_millis(),
                    delay_ms = delay.as_millis(),
                    restarts = self.restarts,
                    "DNS service process exited abnormally; restarting it"
                );
                Ok(sleep_until(delay, &self.stop))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generation::handoff::wire::Writer;

    /// Lists no test, so it exits at once.
    const EXITS: [&str; 3] = ["--list", "--exact", "no test has this name"];
    /// Runs until its stdin closes.
    const WAITS: [&str; 3] = [
        "--ignored",
        "--exact",
        "update::install::tests::waits_while_a_test_swaps_its_executable",
    ];

    /// A worker whose process is this test binary run with `args`, the far end of its channel, and
    /// the process's stdin.
    fn worker(args: &[&str]) -> (Worker, Stream, Option<std::process::ChildStdin>) {
        let (ours, theirs) = wire::pair().unwrap();
        ours.set_nonblocking(true).unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take();
        (Worker::new(Process::from(child), ours), theirs, stdin)
    }

    /// A worker that said hello with `protocol`, and the far end of its channel. Its process exits
    /// at once.
    fn introduced(protocol: u32) -> (Worker, Stream) {
        let (worker, theirs, _) = worker(&EXITS);
        let mut hello = Frame::new(channel::HELLO);
        let mut out = Writer(&mut hello.payload);
        out.u32(protocol);
        out.bytes(b"9.9.9");
        wire::send(&theirs, &hello).unwrap();
        (worker, theirs)
    }

    fn supervisor() -> Supervisor {
        Supervisor {
            config_path: None,
            no_web: true,
            stop: Arc::new(AtomicBool::new(false)),
            program: PathBuf::new(),
            console: None,
            ready: None,
            trial: None,
            unreverted: None,
            policy: RestartPolicy::default(),
            restarts: 0,
            #[cfg(target_os = "linux")]
            run_as: None,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            behind: false,
        }
    }

    /// The next thing the supervisor sent, or None once it closed its end.
    fn heard(theirs: &Stream) -> Option<u8> {
        match wire::recv(theirs, Instant::now() + Duration::from_secs(5), &|| false) {
            Ok(frame) => Some(frame.kind),
            Err(LinkError::Gone) => None,
            Err(error) => panic!("{error}"),
        }
    }

    #[test]
    fn a_worker_of_another_protocol_supersedes_the_supervisor() {
        let (child, theirs) = introduced(PROTOCOL + 1);
        assert!(matches!(
            supervisor().watch(child, &mut || {}).unwrap(),
            Watched::Superseded
        ));
        assert_eq!(
            heard(&theirs),
            None,
            "다른 규약의 작업 프로세스에는 답하지 않습니다"
        );
    }

    #[test]
    fn a_successor_of_another_protocol_is_refused() {
        let (current, told) = introduced(PROTOCOL);
        let (worker, theirs) = introduced(PROTOCOL + 1);
        let mut successor = Successor {
            worker,
            trial: None,
        };
        let failure = successor.step(&current, &mut None).expect("거절");
        assert!(matches!(&failure, Failure::Refused(reason) if reason.contains("protocol")));
        assert!(successor.give_up(Some(&current), failure).is_none());
        assert_eq!(heard(&theirs), None, "후속 프로세스를 잇지 않습니다");
        assert_eq!(heard(&told), Some(channel::NO_SUCCESSOR));
    }

    #[test]
    fn a_ready_from_a_successor_that_is_gone_does_not_end_the_running_version() {
        let (current, told) = introduced(PROTOCOL);
        let (worker, theirs, _) = worker(&EXITS);
        wire::send(&theirs, &Frame::new(channel::READY)).unwrap();
        drop(theirs);
        let mut successor = Successor {
            worker: Worker {
                answered: true,
                ..worker
            },
            trial: None,
        };
        let mut ending = None;
        let failure = successor
            .step(&current, &mut ending)
            .expect("끝난 후속 프로세스의 준비는 믿지 않습니다");
        assert!(ending.is_none());
        assert!(successor.give_up(None, failure).is_none());
        drop(current);
        assert_eq!(
            heard(&told),
            None,
            "실행 중인 버전에 끝내라고 하지 않습니다"
        );
    }

    #[test]
    fn the_start_is_reported_until_a_worker_is_ready() {
        let stop = Arc::new(AtomicBool::new(false));
        std::thread::spawn({
            let stop = stop.clone();
            move || {
                std::thread::sleep(Duration::from_secs(10));
                stop.store(true, Ordering::Release);
            }
        });
        let mut supervisor = Supervisor {
            stop: stop.clone(),
            ready: Some(Box::new(|| {})),
            ..supervisor()
        };
        let (child, _theirs, mut stdin) = worker(&WAITS);
        let mut reports = 0;
        let watched = supervisor.watch(child, &mut || {
            reports += 1;
            stdin.take();
            stop.store(true, Ordering::Release);
        });
        assert!(matches!(watched.unwrap(), Watched::Stopped));
        assert_eq!(
            reports, 1,
            "준비 전의 작업 프로세스를 기다리는 동안 알립니다"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_supervisor_behind_its_worker_gives_way_before_starting_another() {
        let mut supervisor = Supervisor {
            behind: true,
            ..supervisor()
        };
        let (child, _theirs) = introduced(PROTOCOL);
        assert!(matches!(
            supervisor.run(Some(child), &mut || {}).unwrap(),
            Ended::Superseded
        ));
    }
}
