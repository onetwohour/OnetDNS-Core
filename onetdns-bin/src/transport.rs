pub(crate) mod client_setup;
pub(crate) mod control;
pub(crate) mod dnr;
pub(crate) mod dnscrypt;
pub(crate) mod doh;
mod doh3;
mod doq;
mod dot;
mod freshness;
mod group;
mod http;
mod key_file;
pub(crate) mod listeners;
mod oblivious;
mod plain;
mod quic;
mod sockets;
#[cfg(test)]
#[path = "../tests/unit/transport/testing.rs"]
mod testing;
mod tls;

use std::net::{SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use onetdns_config::Config;
use onetdns_runtime::stream::{DatagramService, Service, StreamListener};
use onetdns_runtime::worker_count;

use crate::link::SocketRole;
use crate::tls_material::slots::TlsSlots;
use crate::transport::oblivious::open_oblivious;
use group::Key;
use http::HttpService;
use listeners::ListenerSet;
use oblivious::ObliviousDoh;
use plain::PlainListener;
use quic::QuicService;
use sockets::listener_open_error;
use tls::TlsService;

fn http_listener_settings(cfg: &Config, loops: usize) -> String {
    let mut settings = cfg.doh_path.clone();
    if cfg.odoh_target {
        settings.push_str("|odoh");
    }
    if cfg.ohttp_gateway {
        settings.push_str("|ohttp");
    }
    settings.push_str(&format!("|{loops}"));
    settings
}

fn plain_listener_key(cfg: &Config, addr: SocketAddr, workers: usize) -> Key {
    let proxied = cfg.proxy_protocol_ports.contains(&addr.port());
    let proxies = proxied.then_some(&cfg.proxy_protocol_trusted);
    Key {
        addr,
        settings: format!("{}|{}|{workers}|{proxies:?}", cfg.do_udp, cfg.do_tcp),
    }
}

pub(crate) fn reconcile_listeners(
    cfg: &Config,
    set: &ListenerSet,
    handler: &Arc<onetdns_server::NativeServer>,
    tls: &Arc<Mutex<Option<Arc<TlsSlots>>>>,
    config_path: Option<&std::path::Path>,
    tasks: &Arc<Mutex<Vec<JoinHandle<()>>>>,
) -> Result<(), String> {
    set.free_ports_for(cfg);
    reconcile_plain(cfg, set, handler)?;
    let opener = Opener {
        set,
        handler,
        loops: worker_count(cfg.workers),
    };
    opener.reconcile(cfg, tls, config_path)?;
    let (open, sockets) = (&set.dnscrypt, &set.sockets);
    dnscrypt::reconcile_dnscrypt(cfg, open, sockets, handler, config_path, tasks)?;
    set.release_streams();
    Ok(())
}

fn reconcile_plain(
    cfg: &Config,
    set: &ListenerSet,
    handler: &Arc<onetdns_server::NativeServer>,
) -> Result<(), String> {
    let workers = worker_count(cfg.workers);
    let wanted = cfg.listen.iter();
    let wanted: Vec<Key> = wanted
        .map(|addr| plain_listener_key(cfg, *addr, workers))
        .collect();
    set.plain.sync(&wanted, |addr| {
        let listener = PlainListener::open(cfg, &set.sockets, handler, addr, workers)
            .map_err(|error| listener_open_error(SocketRole::Do53, addr, &error))?;
        onetdns_core::info!(
            event = "do53.started",
            %addr,
            workers,
            udp = cfg.do_udp,
            tcp = cfg.do_tcp,
            backend = ?cfg.backend,
            "Listening for plain DNS"
        );
        Ok(listener)
    })
}

struct Opener<'a> {
    set: &'a ListenerSet,
    handler: &'a Arc<onetdns_server::NativeServer>,
    loops: usize,
}

impl Opener<'_> {
    fn reconcile(
        &self,
        cfg: &Config,
        tls: &Arc<Mutex<Option<Arc<TlsSlots>>>>,
        config_path: Option<&std::path::Path>,
    ) -> Result<(), String> {
        let (set, loops) = (self.set, self.loops);
        let slots = || {
            let kept = crate::tls_material::self_signed_file(config_path);
            TlsSlots::get_or_build(tls, cfg, kept.as_deref(), || set.sockets.take_ticket_keys()).map_err(
                |error| {
                    format!("Encrypted DNS needs queries to be forwarded to upstream servers or resolved recursively, plus an ECDSA P-256 or ML-DSA certificate and private key: {error}")
                },
            )
        };
        let [dot, doq] = [&cfg.listen_dot, &cfg.listen_doq]
            .map(|addresses| Key::each(addresses, &loops.to_string()));
        let http_settings = http_listener_settings(cfg, loops);
        let [doh, doh3] = [&cfg.listen_doh, &cfg.listen_doh3]
            .map(|addresses| Key::each(addresses, &http_settings));
        // Before any listener closes, so a bad key file leaves the old ones up.
        let oblivious = if set.doh.hold(&doh) && set.doh3.hold(&doh3) {
            ObliviousDoh::default()
        } else {
            open_oblivious(cfg, config_path)?
        };
        let http = HttpService {
            handler: self.handler.clone(),
            path: cfg.doh_path.clone(),
            oblivious: Arc::new(oblivious),
        };
        set.dot.sync(&dot, |addr| {
            let service = TlsService::new(slots()?.dot.clone(), dot::Dot(self.handler.clone()));
            self.tcp(SocketRole::Dot, addr, service)
        })?;
        set.doh.sync(&doh, |addr| {
            let doh = doh::Doh {
                service: http.clone(),
                dashboard: Some(set.dashboard.at(addr)),
            };
            let service = TlsService::new(slots()?.doh.clone(), doh);
            self.tcp(SocketRole::Doh, addr, service)
        })?;
        set.doq.sync(&doq, |addr| {
            let (slots, handler) = (slots()?, self.handler.clone());
            let (tls, reset) = (slots.doq.clone(), &slots.quic_reset);
            let service = |sockets| QuicService::new(doq::Doq, tls, handler, reset, sockets);
            self.quic(SocketRole::Doq, addr, service)
        })?;
        set.doh3.sync(&doh3, |addr| {
            let (slots, handler) = (slots()?, self.handler.clone());
            let (tls, reset) = (slots.doh3.clone(), &slots.quic_reset);
            let protocol = doh3::Doh3(http.clone());
            let service = |sockets| QuicService::new(protocol, tls, handler, reset, sockets);
            self.quic(SocketRole::Doh3, addr, service)
        })
    }

    fn tcp(
        &self,
        role: SocketRole,
        addr: SocketAddr,
        service: impl Service,
    ) -> Result<StreamListener, String> {
        let open = || {
            let sockets = self.set.sockets.tcp(role, addr, self.loops)?;
            let streams = self.set.sockets.streams(self.handler, self.loops)?;
            streams.listen(sockets, service)
        };
        started(role, addr, open())
    }

    fn quic<S: DatagramService>(
        &self,
        role: SocketRole,
        addr: SocketAddr,
        service: impl FnOnce(usize) -> S,
    ) -> Result<StreamListener<UdpSocket>, String> {
        let open = || {
            let sockets = self.set.sockets.udp(role, addr, self.loops)?;
            let service = service(sockets.len());
            let streams = self.set.sockets.streams(self.handler, self.loops)?;
            streams.listen_udp(sockets, service)
        };
        started(role, addr, open())
    }
}

fn started<S>(
    role: SocketRole,
    addr: SocketAddr,
    listener: std::io::Result<StreamListener<S>>,
) -> Result<StreamListener<S>, String> {
    let listener = listener.map_err(|error| listener_open_error(role, addr, &error))?;
    onetdns_core::info!(
        event = "listener.started",
        transport = %role.label().to_ascii_lowercase(),
        bound = %listener.addr(),
        "Opened encrypted DNS listener"
    );
    Ok(listener)
}

#[cfg(test)]
#[path = "../tests/unit/transport.rs"]
mod tests;
