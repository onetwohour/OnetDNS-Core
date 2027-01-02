use std::io;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use onetdns_core::MutexExt;
use onetdns_runtime::stream::{StreamConfig, Streams};
use onetdns_runtime::{bind_tcp, bind_udp};
use onetdns_server::NativeServer;

use crate::link::{SocketPool, SocketRole};
use crate::tls_material::slots::TicketKeys;

#[derive(Default)]
pub(crate) struct Sockets {
    udp_streams: Mutex<Option<(usize, Streams)>>,
    streams: Mutex<Option<(usize, Streams)>>,
    inherited: Mutex<SocketPool>,
}

impl Sockets {
    pub(crate) fn adopt(&self, pool: SocketPool) {
        *self.inherited.lock_recover() = pool;
    }

    pub(crate) fn drop_unclaimed(&self) {
        let unclaimed = std::mem::take(&mut *self.inherited.lock_recover());
        if !unclaimed.is_empty() {
            onetdns_core::info!(
                event = "listener.handover_unclaimed",
                sockets = %unclaimed.describe(),
                "Closed handed-over listening sockets that the configuration no longer uses"
            );
        }
    }

    /// Those handed over keep what is queued on them.
    pub(super) fn tcp(
        &self,
        role: SocketRole,
        addr: SocketAddr,
        loops: usize,
    ) -> io::Result<Vec<TcpListener>> {
        let adopted = self.inherited.lock_recover().take_tcp(role, addr);
        if adopted.is_empty() {
            bind_tcp(addr, loops)
        } else {
            Ok(adopted)
        }
    }

    pub(super) fn udp(
        &self,
        role: SocketRole,
        addr: SocketAddr,
        loops: usize,
    ) -> io::Result<Vec<UdpSocket>> {
        let adopted = self.inherited.lock_recover().take_udp(role, addr);
        if adopted.is_empty() {
            bind_udp(addr, loops)
        } else {
            Ok(adopted)
        }
    }

    pub(super) fn take_ticket_keys(&self) -> TicketKeys {
        self.inherited.lock_recover().take_ticket_keys()
    }

    pub(super) fn streams(&self, handler: &Arc<NativeServer>, loops: usize) -> io::Result<Streams> {
        let config = StreamConfig {
            loops,
            ..Default::default()
        };
        running(&self.streams, handler, &config)
    }

    pub(super) fn udp_streams(
        &self,
        handler: &Arc<NativeServer>,
        loops: usize,
    ) -> io::Result<Streams> {
        let config = StreamConfig {
            loops,
            ..StreamConfig::of_plain_udp()
        };
        running(&self.udp_streams, handler, &config)
    }

    pub(crate) fn wake(&self) {
        for streams in [&self.udp_streams, &self.streams] {
            if let Some((_, streams)) = &*streams.lock_recover() {
                streams.wake();
            }
        }
    }

    pub(super) fn release_udp_streams(&self) -> Option<Streams> {
        released(&self.udp_streams)
    }

    pub(super) fn release_streams(&self) -> Option<Streams> {
        released(&self.streams)
    }
}

fn released(streams: &Mutex<Option<(usize, Streams)>>) -> Option<Streams> {
    let (_, streams) = streams.lock_recover().take()?;
    Some(streams)
}

fn running(
    streams: &Mutex<Option<(usize, Streams)>>,
    handler: &Arc<NativeServer>,
    config: &StreamConfig,
) -> io::Result<Streams> {
    let mut streams = streams.lock_recover();
    if let Some((_, running)) = streams.as_ref().filter(|(count, _)| *count == config.loops) {
        return Ok(running.clone());
    }
    let started = Streams::start(handler.clone(), config)?;
    *streams = Some((config.loops, started.clone()));
    Ok(started)
}

/// A closed listener frees its socket only after its loop sees the stop.
pub(super) fn open_when_free<T>(mut open: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match open() {
            Ok(value) => return Ok(value),
            Err(error) if error.kind() == io::ErrorKind::AddrInUse && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(error) => return Err(error),
        }
    }
}

/// The OS error does not say who holds the address.
pub(super) fn listener_open_error(role: SocketRole, addr: SocketAddr, error: &io::Error) -> String {
    let label = role.label();
    let mut text = format!("Could not open the {label} listening address: {addr}: {error}");
    if error.kind() == io::ErrorKind::AddrNotAvailable {
        text.push_str(". This machine has no such address. A cloud server's public IP usually belongs to the provider's NAT, not to the machine: listen on 0.0.0.0 or the private address, and give clients the public IP.");
        return text;
    }
    if error.kind() != io::ErrorKind::AddrInUse {
        return text;
    }
    let port = addr.port();
    text.push_str(&format!(". Another process is using port {port}."));
    if cfg!(windows) {
        text.push_str(&format!(
            " Check with: netstat -ano | findstr :{port}, tasklist /svc /FI \"PID eq <PID>\"."
        ));
    } else {
        text.push_str(&format!(" Check with: ss -lnup sport = :{port}."));
    }
    if addr.ip().is_unspecified() {
        text.push_str(" A wildcard address is blocked even when every specific address is free.");
    }
    text
}

#[cfg(test)]
#[path = "../../tests/unit/transport/sockets.rs"]
mod tests;
