//! The management listeners of a generation: the HTTP and HTTPS dashboards, the accounts
//! and tokens they accept, and handing a listener to the next generation.

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use onetdns_config::Config;
use onetdns_control::{control_streams, AppState, ControlServer, PlainControl};
use onetdns_core::{MutexExt, SnapshotCell};
use onetdns_runtime::stream::{Service, StreamListener, Streams};

use super::handoff::{ListeningSocket, SocketPool, SocketRole};
use super::ServeShared;
use crate::config::RestartHook;
use crate::error::BoxResult;
use crate::transport::{self, doh, TlsSlots};

/// Beside the config file, so a restart or an update keeps the entries; in memory only without
/// one.
fn audit_log(config_path: Option<&Path>) -> onetdns_control::AuditLog {
    const ENTRIES: usize = 1000;
    match config_path.and_then(Path::parent) {
        Some(dir) => onetdns_control::AuditLog::in_dir(dir, ENTRIES),
        None => onetdns_control::AuditLog::new(ENTRIES),
    }
}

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
    ) -> BoxResult<AppState> {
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
        Ok(AppState {
            stats,
            auth: Arc::new(auth),
            audit,
            controls: Arc::new(controls),
            readiness,
            proxy,
            requests: onetdns_control::request_budget(),
        })
    }

    /// Opens or closes both management listeners. Those of another generation make way even on the
    /// same address, since they answer with its state.
    pub(super) fn control_restart(
        &self,
        state: AppState,
        tls: Arc<Mutex<Option<Arc<TlsSlots>>>>,
        self_signed_file: Option<PathBuf>,
        dashboard: doh::DashboardSlot,
    ) -> RestartHook {
        let listeners = self.control.clone();
        let state = Arc::new(state);
        Arc::new(move |next: &Config| -> Result<(), String> {
            // Before any request adds an entry, so the new ones go after the saved ones.
            state.audit.start_saving();
            let mut listeners = listeners.0.lock_recover();
            match next.control_listen {
                None => listeners.close(Which::Http),
                Some(addr) => listeners.open(Which::Http, addr, &state, PlainControl::new)?,
            }
            let shared = next.shared_dashboard_addr();
            if shared.is_none() {
                dashboard.publish(None);
            }
            match next.control_listen_https {
                None => listeners.close(Which::Https),
                Some(addr) if shared.is_some() => listeners.share(addr, &state, &dashboard),
                Some(addr) => {
                    let certificate =
                        TlsSlots::control_certificate(&tls, next, self_signed_file.as_deref())?;
                    listeners.open(Which::Https, addr, &state, |server, port| {
                        transport::control::https(certificate, server, port)
                    })?;
                }
            }
            listeners.spare = SocketPool::default();
            Ok(())
        })
    }
}

/// The management listeners. They outlive the generation that opened them, so the dashboard stays
/// up until the next one opens its own.
#[derive(Clone, Default)]
pub(crate) struct ControlListeners(Arc<Mutex<Listeners>>);

impl ControlListeners {
    /// Closes both. Returns once what was asked has been answered, or after DRAIN_LIMIT.
    pub(crate) fn close(&self) {
        let mut listeners = std::mem::take(&mut *self.0.lock_recover());
        let mut own: Vec<_> = listeners.own().collect();
        for listener in &mut own {
            listener.signal_stop();
        }
        for listener in own {
            listener.drain();
        }
    }

    /// Closes both and returns once nothing reads their sockets, which stay open for the listeners
    /// opened next.
    pub(super) fn release(&self) {
        let mut listeners = self.0.lock_recover();
        let mut spare = SocketPool::default();
        for listener in listeners.own() {
            if let Err(error) = spare.put_tcp(SocketRole::Control, listener) {
                onetdns_core::warn!(event = "control.listener_share_failed", addr = %listener.addr(), %error, "Could not keep the management socket open; its port must be opened again");
            }
        }
        *listeners = Listeners {
            spare,
            ..Listeners::default()
        };
    }

    /// Puts duplicates of the sockets into `pool`.
    pub(super) fn export(&self, pool: &mut SocketPool) -> io::Result<()> {
        let mut listeners = self.0.lock_recover();
        let mut own = listeners.own();
        own.try_for_each(|listener| pool.put_tcp(SocketRole::Control, listener))
    }

    /// Takes from `pool` the sockets for the listeners `cfg` opens.
    pub(super) fn adopt(&self, pool: &mut SocketPool, cfg: &Config) {
        let mut listeners = self.0.lock_recover();
        for (addr, _) in cfg.dashboard_addrs() {
            for socket in pool.take_tcp(SocketRole::Control, addr) {
                let socket = ListeningSocket::Tcp(socket);
                listeners.spare.put(SocketRole::Control, addr, socket);
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Which {
    /// `control_listen`, on a loopback address.
    Http,
    /// `control_listen_https`.
    Https,
}

#[derive(Default)]
struct Listeners {
    serving: [Option<Serving>; 2],
    /// The loop of both, started with the first.
    streams: Option<Streams>,
    /// Sockets nothing reads yet.
    spare: SocketPool,
}

/// The server of one generation at one address. Dropping it closes its dashboards, which then
/// connect to the one that took its place.
struct Serving {
    addr: SocketAddr,
    state: Arc<AppState>,
    server: Arc<ControlServer>,
    /// None while the DoH listener at the address serves it.
    listener: Option<StreamListener>,
}

impl Drop for Serving {
    fn drop(&mut self) {
        self.server.retire();
    }
}

impl Listeners {
    fn own(&mut self) -> impl Iterator<Item = &mut StreamListener> {
        let serving = self.serving.iter_mut().flatten();
        serving.filter_map(|serving| serving.listener.as_mut())
    }

    fn serves(&self, which: Which, addr: SocketAddr, state: &Arc<AppState>, shared: bool) -> bool {
        self.serving[which as usize]
            .as_ref()
            .is_some_and(|serving| {
                serving.addr == addr
                    && Arc::ptr_eq(&serving.state, state)
                    && serving.listener.is_none() == shared
            })
    }

    fn close(&mut self, which: Which) {
        if self.serving[which as usize].take().is_none() {
            return;
        }
        match which {
            Which::Http => onetdns_core::info!(
                event = "control.stopped",
                "control_listen was removed; closed the dashboard and API"
            ),
            Which::Https => onetdns_core::info!(
                event = "control.stopped",
                "control_listen_https was removed; closed the HTTPS dashboard and API"
            ),
        }
    }

    /// Has the DoH listener at `addr` serve `control_listen_https`, whose own listener closes first
    /// to leave it the address.
    fn share(&mut self, addr: SocketAddr, state: &Arc<AppState>, dashboard: &doh::DashboardSlot) {
        if self.serves(Which::Https, addr, state, true) {
            return;
        }
        let server = ControlServer::new(AppState::clone(state));
        self.serving[Which::Https as usize] = None;
        dashboard.publish(Some((addr, server.clone())));
        self.serving[Which::Https as usize] = Some(Serving {
            addr,
            state: state.clone(),
            server,
            listener: None,
        });
        onetdns_core::info!(event = "control.started", %addr, "Serving the HTTPS dashboard and API on the DoH listener at the same address");
    }

    /// Opens the address, unless this generation has. The listener it replaces closes only then.
    fn open<S: Service>(
        &mut self,
        which: Which,
        addr: SocketAddr,
        state: &Arc<AppState>,
        service: impl FnOnce(Arc<ControlServer>, u16) -> S,
    ) -> Result<(), String> {
        if self.serves(which, addr, state, false) {
            return Ok(());
        }
        let server = ControlServer::new(AppState::clone(state));
        let listener = self
            .listen(which, addr, |port| service(server.clone(), port))
            .map_err(|error| {
                format!("Could not open the dashboard listening address: {addr}: {error}")
            })?;
        let bound = listener.addr();
        self.serving[which as usize] = Some(Serving {
            addr,
            state: state.clone(),
            server,
            listener: Some(listener),
        });
        match which {
            Which::Http => {
                onetdns_core::info!(event = "control.started", addr = %bound, "Opened the dashboard and API")
            }
            Which::Https => {
                onetdns_core::info!(event = "control.started", addr = %bound, "Opened the HTTPS dashboard and API")
            }
        }
        Ok(())
    }

    /// Reads the socket of the listener it replaces, if that has the address. Closing it and
    /// opening the address again would refuse clients in between.
    fn listen<S: Service>(
        &mut self,
        which: Which,
        addr: SocketAddr,
        service: impl FnOnce(u16) -> S,
    ) -> io::Result<StreamListener> {
        let old = self.serving[which as usize].as_ref();
        let old = old.filter(|serving| serving.addr == addr);
        let mut sockets = match old.and_then(|serving| serving.listener.as_ref()) {
            Some(listener) => listener.sockets()?,
            None => self.spare.take_tcp(SocketRole::Control, addr),
        };
        if sockets.is_empty() {
            sockets.push(onetdns_core::listen::tcp(addr)?);
        }
        let port = sockets[0].local_addr()?.port();
        let streams = match &self.streams {
            Some(streams) => streams,
            None => self.streams.insert(control_streams()?),
        };
        streams.listen(sockets, service(port))
    }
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
#[path = "../../tests/unit/generation/control.rs"]
mod tests;
