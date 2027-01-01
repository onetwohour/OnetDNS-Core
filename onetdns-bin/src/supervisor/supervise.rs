use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::anyhow;
use onetdns_core::error::{BoxResult, Context};
use onetdns_core::signal::Signal;

use super::channel::{self, Hello};
use super::command::WorkerCommand;
use super::policy::{room_for_successor, RestartDecision, RestartPolicy, MAX_STARTUP_FAILURES};
use super::sys::{self, Process};
use crate::link::wire::{self, Frame, FrameReader, Stream, PROTOCOL};
use crate::link::LinkError;
use crate::tui::ChildConsole;
use crate::update::launch::UPDATE_EXIT_CODE;
use crate::update::trial::{Startup, Trial, WAIT_REPORT_INTERVAL};

const RESTARTS_ENV: &str = "ONETDNS_SUPERVISOR_RESTARTS";
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);
const HELLO_WAIT: Duration = Duration::from_secs(30);
const END_GRACE: Duration = Duration::from_secs(30);

pub(super) struct Worker {
    pub(super) process: Process,
    pub(super) channel: Stream,
    reader: FrameReader,
    pub(super) open: bool,
    hello: Option<Hello>,
    answered: bool,
    ready: bool,
    wants_successor: bool,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    follow: bool,
    started: Instant,
}

impl Worker {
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

    fn answer_run(&mut self) -> Result<Option<Hello>, String> {
        let Some(hello) = self.hello.take() else {
            return Ok(None);
        };
        if hello.protocol != PROTOCOL {
            return Ok(Some(hello));
        }
        // Started from this supervisor's own image, so it must be this version.
        #[cfg(target_os = "linux")]
        if hello.version != onetdns_core::VERSION {
            return Err(format!(
                "It is version {}, not {}",
                hello.version,
                onetdns_core::VERSION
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
    Ok(Worker::new(process, channel))
}

struct Successor {
    worker: Worker,
    trial: Option<Trial>,
}

enum Failure {
    Refused(String),
    Exited(String),
    Expired,
}

struct Ending {
    deadline: Instant,
    killed: bool,
}

impl Ending {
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
        room_for_successor(sys::memory(&current.process))?;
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
        // After the channel: a ready sent before an exit must not end the running version.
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
        if worker.ready && worker.open {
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

    /// Returns an update it could not put back.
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

fn wait_for_any(stop: &Signal, workers: &[&Worker], time: Duration) {
    let open = workers.iter().filter(|worker| worker.open);
    let open: Vec<&Stream> = open.map(|worker| &worker.channel).collect();
    let processes: Vec<&Process> = workers.iter().map(|worker| &worker.process).collect();
    sys::wait(stop, &open, &processes, time);
}

fn terminate_child(child: &Worker, console: Option<&ChildConsole>) {
    child.process.stop();
    let deadline = Instant::now() + SHUTDOWN_GRACE;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match child.process.try_wait() {
            Ok(Some(status)) => {
                if let Some(console) = console {
                    restore_after(console, status);
                }
                return;
            }
            Ok(None) if left.is_zero() => break,
            Ok(None) => child.process.await_exit(left),
            Err(error) => {
                onetdns_core::warn!(event = "supervisor.child_wait_failed", pid = child.process.id(), %error, "Could not check the state of the exiting child process; killing it now");
                break;
            }
        }
    }
    kill_child(child, console);
}

fn kill_child(child: &Worker, console: Option<&ChildConsole>) -> bool {
    child.process.kill();
    match child.process.wait() {
        Ok(status) => {
            if let Some(console) = console {
                restore_after(console, status);
            }
            true
        }
        Err(error) => {
            onetdns_core::warn!(event = "supervisor.child_reap_failed", pid = child.process.id(), %error, "Could not reap the exited child process");
            false
        }
    }
}

/// Before the first worker starts, so one that fails before its hello is reverted too.
fn trial_after_update() -> Option<Trial> {
    match crate::update::trial::for_installed() {
        Ok(trial) => Some(trial),
        Err(reason) => {
            onetdns_core::warn!(event = "update.trial_start_failed", %reason, "Could not put the new version on trial; it runs without the automatic revert");
            None
        }
    }
}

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
        Ended::Superseded => Err(anyhow!(sys::supersede())),
    }
}

/// Creates no config file: without `--config` it runs on defaults.
#[cfg(windows)]
pub fn run_service(
    config_path: Option<PathBuf>,
    stop: Arc<Signal>,
    starting: &mut dyn FnMut(),
    ready: Box<dyn FnOnce()>,
) -> BoxResult<Ended> {
    supervise(config_path, false, stop, starting, Some(ready))
}

pub enum Ended {
    Stopped,
    /// The installed version has to supervise in its place.
    Superseded,
}

fn supervise(
    config_path: Option<PathBuf>,
    no_web: bool,
    stop: Arc<Signal>,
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
                sys::follow_install().map_err(|reason| anyhow!(reason))?;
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

struct Supervisor {
    config_path: Option<PathBuf>,
    no_web: bool,
    stop: Arc<Signal>,
    program: PathBuf,
    console: Option<ChildConsole>,
    ready: Option<Box<dyn FnOnce()>>,
    trial: Option<Trial>,
    /// Keeps the update lock, so nothing replaces the version it restores.
    unreverted: Option<(Trial, String)>,
    policy: RestartPolicy,
    restarts: u64,
    #[cfg(target_os = "linux")]
    run_as: Option<(String, Option<String>)>,
    /// Gives way to the installed version before it starts another worker.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    behind: bool,
}

enum Watched {
    Stopped,
    Superseded,
    Reverted,
    Exited(Exit),
}

struct Exit {
    status: ExitStatus,
    ready: bool,
    runtime: Duration,
}

impl Supervisor {
    fn new(
        config_path: Option<PathBuf>,
        no_web: bool,
        stop: Arc<Signal>,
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

    fn run(&mut self, mut next: Option<Worker>, starting: &mut dyn FnMut()) -> BoxResult<Ended> {
        loop {
            if self.stop.is_raised() {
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

    fn watch(&mut self, mut child: Worker, starting: &mut dyn FnMut()) -> BoxResult<Watched> {
        let mut successor: Option<Successor> = None;
        let mut ending: Option<Ending> = None;
        let mut reported: Option<Instant> = None;
        loop {
            if self.stop.is_raised() {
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
                self.wait(&child, successor.as_ref(), ending.as_ref(), reported);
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

    fn wait(
        &self,
        child: &Worker,
        successor: Option<&Successor>,
        ending: Option<&Ending>,
        reported: Option<Instant>,
    ) {
        let due = self.due(successor, ending, reported);
        let time = due.map_or(Duration::MAX, |due| {
            due.saturating_duration_since(Instant::now())
        });
        let taking = successor.filter(|_| ending.is_none());
        let workers = [Some(child), taking.map(|successor| &successor.worker)];
        let workers: Vec<&Worker> = workers.into_iter().flatten().collect();
        wait_for_any(&self.stop, &workers, time);
    }

    fn due(
        &self,
        successor: Option<&Successor>,
        ending: Option<&Ending>,
        reported: Option<Instant>,
    ) -> Option<Instant> {
        let report = reported.filter(|_| self.ready.is_some());
        let report = report.map(|at| at + WAIT_REPORT_INTERVAL);
        let hello = successor.filter(|successor| !successor.worker.answered);
        let hello = hello.map(|successor| successor.worker.started + HELLO_WAIT);
        let end = ending.filter(|ending| !ending.killed);
        let end = end.map(|ending| ending.deadline);
        let trials = [
            self.trial.as_ref(),
            self.unreverted.as_ref().map(|(trial, _)| trial),
            successor.and_then(|successor| successor.trial.as_ref()),
        ];
        let trials = trials.map(|trial| trial.map(Trial::deadline));
        let due = trials.into_iter().chain([report, hello, end]);
        due.flatten().min()
    }

    fn settle_ready(&mut self) {
        if let Some(ready) = self.ready.take() {
            ready();
        }
        if let Some(trial) = self.trial.take() {
            trial.commit_or_leave();
        }
    }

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
        sys::follow_install().map_err(|reason| anyhow!(reason))?;
        Ok(true)
    }

    fn keep_unreverted(&mut self, left: Option<(Trial, String)>) {
        if left.is_some() {
            self.unreverted = left;
        }
    }

    #[cfg(target_os = "linux")]
    fn drop_privileges(&mut self, child: &Worker) -> BoxResult<()> {
        let Some((user, group)) = self.run_as.take() else {
            return Ok(());
        };
        if let Err(error) = crate::os::privdrop::drop_privileges(&user, group.as_deref()) {
            terminate_child(child, self.console.as_ref());
            return Err(anyhow!(format!(
                "Stopping the service because the supervisor could not drop privileges: {error}"
            )));
        }
        if let Err(error) =
            crate::os::privdrop::executable_still_runnable(Path::new(sys::SELF_IMAGE))
        {
            terminate_child(child, self.console.as_ref());
            return Err(anyhow!(format!(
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

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn hand_down(&mut self, child: &mut Worker) {
        if !child.follow {
            return;
        }
        onetdns_core::info!(
            event = "supervisor.update_exec",
            "Starting the supervisor of the new version"
        );
        let error = sys::exec_adopting(&child.process, &child.channel, self.console.as_ref());
        onetdns_core::error!(event = "supervisor.update_exec_failed", %error, "Could not start the supervisor of the new version; this one supervises the DNS service process until it ends, then gives way to the new version");
        child.follow = false;
        self.behind = true;
    }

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

    fn after_exit(&mut self, exit: Exit) -> BoxResult<bool> {
        let Exit {
            status,
            ready,
            runtime,
        } = exit;
        if let Some(console) = &self.console {
            restore_after(console, status);
        }
        if self.stop.is_raised() {
            return Ok(false);
        }
        if let Some(trial) = self.trial.take() {
            let reason = format!(
                "The new version exited before it became ready ({})",
                sys::status_text(status)
            );
            match trial.revert(&reason) {
                Ok(()) => {
                    sys::follow_install().map_err(|reason| anyhow!(reason))?;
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
            RestartDecision::GiveUp => Err(anyhow!(format!(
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
                Ok(!self.stop.sleep(delay))
            }
        }
    }
}

fn restore_after(console: &ChildConsole, status: ExitStatus) {
    if sys::was_killed(status) {
        console.restore();
    }
}

#[cfg(test)]
#[path = "../../tests/unit/supervisor/supervise.rs"]
mod tests;
