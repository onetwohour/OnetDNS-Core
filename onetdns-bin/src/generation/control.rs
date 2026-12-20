//! The management listeners of a generation: the HTTP and HTTPS dashboards, the accounts
//! and tokens they accept, and handing a listener to the next generation.

use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use onetdns_config::Config;
use onetdns_core::{MutexExt, SnapshotCell};

use super::ServeShared;
use crate::config::RestartHook;
use crate::error::BoxResult;
use crate::threads::JobGroup;
use crate::transport::doh;
use crate::transport::TlsSlots;

/// Takes over the previous generation's control listener only for the same address; otherwise
/// it is left in place. Taking it and then dropping it would leave nothing if the next bind
/// failed, which can happen without SO_REUSEPORT.
fn reuse_control_listener(
    slot: &Arc<Mutex<Option<TcpListener>>>,
    caddr: SocketAddr,
) -> Option<TcpListener> {
    let mut slot = slot.lock_recover();
    let same = slot
        .as_ref()
        .and_then(|listener| listener.local_addr().ok())
        .is_some_and(|bound| bound == caddr);
    same.then(|| slot.take()).flatten()
}

/// Beside the config file, so a restart or an update keeps the entries; in memory only without
/// one.
fn audit_log(config_path: Option<&Path>) -> onetdns_control::AuditLog {
    const ENTRIES: usize = 1000;
    match config_path.and_then(Path::parent) {
        Some(dir) => onetdns_control::AuditLog::in_dir(dir, ENTRIES),
        None => onetdns_control::AuditLog::new(ENTRIES),
    }
}

/// Bumped per generation; a different generation starts a new control listener.
static CONTROL_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

impl ServeShared {
    /// Tokens and accounts come from this generation's config; sign-in state and the audit log
    /// carry over.
    pub(super) fn control_state(
        &self,
        cfg: &Config,
        config_path: Option<&Path>,
        stats: onetdns_control::Stats,
        controls: onetdns_control::Controls,
        readiness: Arc<std::sync::atomic::AtomicBool>,
        proxy: Arc<SnapshotCell<onetdns_control::ProxyPolicy>>,
    ) -> BoxResult<onetdns_control::AppState> {
        let mut admin = cfg.control_admin_tokens.clone();
        if !cfg.control_token.is_empty() {
            admin.push(cfg.control_token.clone());
        }
        let auth = onetdns_control::Auth::new(admin, cfg.control_readonly_tokens.clone())
            .with_users(build_user_creds(cfg).map_err(|error| crate::anyhow!(error))?)
            .with_sessions(self.sessions.clone())
            .with_password_guesses(self.password_guesses.clone());
        let audit = self
            .audit
            .lock_recover()
            .get_or_insert_with(|| audit_log(config_path))
            .clone();
        Ok(onetdns_control::AppState {
            stats,
            auth: Arc::new(auth),
            audit,
            controls: Arc::new(controls),
            readiness,
            proxy,
            // The longest request is a config change; a TOML fragment is no longer than the file.
            max_body: crate::config::edit::max_patch_bytes(&crate::config::keys::ALL),
        })
    }

    /// Opens or closes both management listeners. The returned function carries this generation's
    /// tag: a new generation restarts each listener even on the same address, since the old thread
    /// holds the previous data plane.
    pub(super) fn control_restart(
        &self,
        state: onetdns_control::AppState,
        tls: Arc<Mutex<Option<Arc<TlsSlots>>>>,
        self_signed_file: Option<PathBuf>,
        dashboard: doh::DashboardSlot,
    ) -> RestartHook {
        let jobs = self.control_jobs.clone();
        let http_slot = self.control_listener.clone();
        let https_slot = self.control_https_listener.clone();
        let generation = CONTROL_GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Arc::new(move |next: &Config| -> Result<(), String> {
            // Before any request adds an entry, so the new ones go after the saved ones.
            state.audit.start_saving();
            match next.control_listen {
                None => close_control_listener(&jobs, &http_slot, ControlListener::Http),
                Some(addr) => {
                    let state = state.clone();
                    open_control_listener(
                        &jobs,
                        &http_slot,
                        ControlListener::Http,
                        addr,
                        generation,
                        move |listener, stop, bell| {
                            onetdns_control::serve_listener(listener, state, stop, bell)
                        },
                    )?;
                }
            }
            match next.control_listen_https {
                None => {
                    dashboard.publish(None);
                    close_control_listener(&jobs, &https_slot, ControlListener::Https)
                }
                Some(addr) if next.shared_dashboard_addr().is_some() => share_control_listener(
                    &jobs,
                    &https_slot,
                    &dashboard,
                    addr,
                    generation,
                    state.clone(),
                ),
                Some(addr) => {
                    dashboard.publish(None);
                    let certificate =
                        TlsSlots::control_certificate(&tls, next, self_signed_file.as_deref())?;
                    let state = state.clone();
                    open_control_listener(
                        &jobs,
                        &https_slot,
                        ControlListener::Https,
                        addr,
                        generation,
                        move |listener, stop, bell| {
                            onetdns_control::serve_https_listener(
                                listener,
                                state,
                                stop,
                                bell,
                                certificate,
                            )
                        },
                    )?;
                }
            }
            Ok(())
        })
    }
}

/// A management listening address. Both share one job group, so a handoff stops them together;
/// each has its own keys there, named `control` or `control-https` before a `|`.
#[derive(Clone, Copy)]
enum ControlListener {
    /// `control_listen`: plain HTTP on a loopback address.
    Http,
    /// `control_listen_https`.
    Https,
}

impl ControlListener {
    fn name(self) -> &'static str {
        match self {
            Self::Http => "control",
            Self::Https => "control-https",
        }
    }
}

/// With the address removed, only stops the listener; there is nothing to restart.
fn close_control_listener(
    jobs: &JobGroup,
    slot: &Mutex<Option<TcpListener>>,
    kind: ControlListener,
) {
    let had = jobs.retire(kind.name());
    *slot.lock_recover() = None;
    if had {
        match kind {
            ControlListener::Http => onetdns_core::info!(
                event = "control.stopped",
                "control_listen was removed; closed the dashboard and API"
            ),
            ControlListener::Https => onetdns_core::info!(
                event = "control.stopped",
                "control_listen_https was removed; closed the HTTPS dashboard and API"
            ),
        }
    }
}

/// Serves `control_listen_https` through the DoH listener on that address: closes the dashboard's
/// own listener and hands this generation's server to DoH. Retiring the group retires it.
fn share_control_listener(
    jobs: &JobGroup,
    slot: &Mutex<Option<TcpListener>>,
    dashboard: &doh::DashboardSlot,
    addr: SocketAddr,
    generation: u64,
    state: onetdns_control::AppState,
) {
    let name = ControlListener::Https.name();
    let key = format!("{name}|shared@{addr}#{generation}");
    if jobs.lock().contains(&key) {
        return;
    }
    jobs.retire(name);
    *slot.lock_recover() = None;
    let retired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    dashboard.publish(Some((
        addr,
        Arc::new(onetdns_control::SharedWeb::new(state, retired.clone())),
    )));
    jobs.lock().register(key, retired);
    onetdns_core::info!(event = "control.started", %addr, "Serving the HTTPS dashboard and API on the DoH listener at the same address");
}

/// `serve` runs on a new thread and returns once `stop` is set and it no longer accepts. Raising
/// `stop` rings the bell it gets.
fn open_control_listener(
    jobs: &JobGroup,
    slot: &Arc<Mutex<Option<TcpListener>>>,
    kind: ControlListener,
    addr: SocketAddr,
    generation: u64,
    serve: impl FnOnce(
            TcpListener,
            Arc<std::sync::atomic::AtomicBool>,
            onetdns_core::poll::Bell,
        ) -> std::io::Result<std::thread::JoinHandle<()>>
        + Send
        + 'static,
) -> Result<(), String> {
    let key = format!("{}|{addr}#{generation}", kind.name());
    if jobs.lock().contains(&key) {
        return Ok(());
    }
    let listener = match reuse_control_listener(slot, addr) {
        Some(listener) => listener,
        None => onetdns_core::listen::tcp(addr).map_err(|error| {
            format!("Could not open the dashboard listening address: {addr}: {error}")
        })?,
    };
    *slot.lock_recover() = match listener.try_clone() {
        Ok(clone) => Some(clone),
        Err(error) => {
            onetdns_core::warn!(event = "control.listener_share_failed", %addr, %error, "Could not hand the management socket over to the next configuration; the port must be reopened on reload");
            None
        }
    };
    let bound = listener.local_addr().map_err(|error| {
        format!("Could not read the dashboard listening address: {addr}: {error}")
    })?;
    // Start the new listener before stopping the old one, which finishes responses in flight.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let listener_stop = stop.clone();
    let bell = onetdns_core::poll::Bell::new()
        .map_err(|error| format!("Could not start the dashboard thread: {error}"))?;
    let thread = std::thread::Builder::new()
        .name(format!("onetdns-{}", kind.name()))
        .spawn(move || {
            let _sleeper = crate::threads::Sleeper::bell(bell.addr(), &[&listener_stop]);
            // Ends once it stops accepting; the connections it took finish on the thread it
            // returns.
            if let Err(error) = serve(listener, listener_stop, bell) {
                onetdns_core::error!(event = "control.stopped", %error, "Stopped the dashboard service");
            }
        })
        .map_err(|error| format!("Could not start the dashboard thread: {error}"))?;
    {
        let prefix = format!("{}|", kind.name());
        let mut running = jobs.lock();
        running.stop_where(|have| have.starts_with(&prefix));
        running.register(key, stop);
    }
    // The group waits for this thread when it retires, so a process handing the socket over has
    // stopped accepting before the successor serves it. This first waits for the previous
    // listener.
    jobs.keep(kind.name(), thread);
    match kind {
        ControlListener::Http => {
            onetdns_core::info!(event = "control.started", addr = %bound, "Opened the dashboard and API")
        }
        ControlListener::Https => {
            onetdns_core::info!(event = "control.started", addr = %bound, "Opened the HTTPS dashboard and API")
        }
    }
    Ok(())
}

pub(crate) fn control_proxy_policy(cfg: &Config) -> onetdns_control::ProxyPolicy {
    onetdns_control::ProxyPolicy {
        trusted: cfg.control_trusted_proxies.clone(),
        origins: cfg.control_public_origins.clone(),
        allow: cfg.control_allow.clone(),
    }
}

pub(crate) fn build_user_creds(cfg: &Config) -> Result<Vec<onetdns_control::UserCred>, String> {
    let mut names = std::collections::HashSet::new();
    cfg.users
        .iter()
        .enumerate()
        .map(|(index, user)| {
            if user.name.is_empty() || user.password_hash.is_empty() {
                return Err(format!(
                    "users[{index}] needs a non-empty name and password_hash"
                ));
            }
            if !names.insert(user.name.clone()) {
                return Err(format!("users[{index}] has a duplicate name"));
            }
            let role = match user.role.as_str() {
                "admin" => onetdns_control::Role::Admin,
                "readonly" => onetdns_control::Role::ReadOnly,
                other => {
                    return Err(format!(
                        "users[{index}].role has a value that is not allowed: '{other}'"
                    ));
                }
            };
            Ok(onetdns_control::UserCred {
                name: user.name.clone(),
                hash: user.password_hash.clone(),
                role,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// Like every other listener, and as the listen address check assumes, `[::]` takes IPv4 too.
    /// Windows opens IPv6 sockets IPv6-only unless told otherwise.
    fn a_dashboard_on_the_unspecified_ipv6_address_accepts_ipv4() {
        if TcpListener::bind("[::1]:0").is_err() {
            return;
        }
        let jobs = JobGroup::default();
        let slot = Arc::new(Mutex::new(None));
        let any: SocketAddr = "[::]:0".parse().unwrap();
        open_control_listener(
            &jobs,
            &slot,
            ControlListener::Https,
            any,
            1,
            |listener, _, _| Ok(std::thread::spawn(move || drop(listener))),
        )
        .unwrap();
        let open = slot.lock_recover().as_ref().unwrap().local_addr().unwrap();
        assert!(
            std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, open.port())).is_ok(),
            "[::] 로 연 관리 API 가 IPv4 연결을 받지 않습니다"
        );
        jobs.retire_all();
    }

    #[test]
    fn invalid_user_role_cannot_become_admin() {
        let mut cfg = Config::default();
        cfg.users.push(onetdns_config::UserConfig {
            name: "ops".to_string(),
            password_hash: "hash".into(),
            role: "administrator".to_string(),
        });
        assert!(build_user_creds(&cfg).is_err());
    }
}
