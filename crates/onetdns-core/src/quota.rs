use std::sync::{Arc, OnceLock};

use crate::admission::ConnectionLimiter;
use crate::memory::{Budget, Holder};
use crate::places::{Places, Pool};
use crate::udp;

pub const EXCHANGE_HEAP: usize = 5 << 10;
/// With the 3 KiB Linux keeps for a watched UDP socket.
pub const EXCHANGE_BYTES: usize = EXCHANGE_HEAP + (3 << 10);

type Connections = OnceLock<Arc<ConnectionLimiter>>;

static CLIENTS: Connections = OnceLock::new();

static MANAGERS: Connections = OnceLock::new();

pub(crate) static UPSTREAM_SOCKETS: Places = Places::new();

pub static EXCHANGES: Pool = Pool::new(|| {
    let connections = CLIENTS.get().map_or(0, |clients| clients.held());
    Holder::Exchanges.with_lent(Holder::OpenConnections, connections) / EXCHANGE_BYTES
});

pub fn clients() -> &'static Arc<ConnectionLimiter> {
    CLIENTS.get_or_init(|| {
        Arc::new(ConnectionLimiter::paid_by(
            || descriptors_beside(UPSTREAM_SOCKETS.held() + sockets_of(&MANAGERS)),
            Arc::new(Budget::following(client_memory)),
            Holder::Connections.budget().clone(),
        ))
    })
}

/// Apart from the DNS clients', so those cannot keep the users out.
pub fn managers() -> &'static Arc<ConnectionLimiter> {
    MANAGERS.get_or_init(|| {
        let connections = Holder::ControlConnections.budget();
        Arc::new(ConnectionLimiter::paid_by(
            || descriptors_beside(UPSTREAM_SOCKETS.held() + sockets_of(&CLIENTS)),
            connections.clone(),
            connections.clone(),
        ))
    })
}

pub(crate) fn upstream_sockets() -> usize {
    let descriptors = descriptors_beside(sockets_of(&CLIENTS) + sockets_of(&MANAGERS));
    udp::ephemeral_ports().min(descriptors)
}

fn client_memory() -> usize {
    let exchanges = EXCHANGES.taken() * EXCHANGE_BYTES;
    Holder::OpenConnections.with_lent(Holder::Exchanges, exchanges)
}

fn sockets_of(connections: &Connections) -> usize {
    connections.get().map_or(0, |limiter| limiter.sockets())
}

/// Half of what the others leave, so some are always left for listeners and files.
fn descriptors_beside(taken: usize) -> usize {
    udp::descriptor_limit().saturating_sub(taken) / 2
}

#[cfg(test)]
#[path = "../tests/unit/quota.rs"]
mod tests;
