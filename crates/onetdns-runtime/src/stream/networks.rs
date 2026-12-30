//! Which connection closes for a new one when the process may open no more: one of the network that
//! has the most. They take turns, and those in use are passed over.

use std::collections::hash_map::{Entry, HashMap};
use std::net::IpAddr;

use onetdns_core::admission::{client_network, Lack, Socket};

/// The connections of one loop, by the network each came from. Those with a socket of their own and
/// those without make two networks, as only the first give a descriptor back.
#[derive(Default)]
pub(super) struct Networks {
    numbers: HashMap<(IpAddr, Socket), u32>,
    networks: Vec<Network>,
    free: Vec<u32>,
    /// The number of the network each connection came from.
    of: Vec<u32>,
    /// The connections of a network in the order they may close.
    connections: Rings,
    /// The networks with as many connections as one another, in the order they may lose one.
    peers: Rings,
    /// For each kind of socket, whose turn it is among the networks with one connection, with two,
    /// and so on. The last has a network.
    ranks: [Vec<Option<u32>>; 2],
}

pub(super) struct Network {
    pub address: IpAddr,
    pub count: u32,
    socket: Socket,
    /// Whose turn it is among its connections.
    turn: Option<u32>,
}

impl Networks {
    /// It is the last of its network to have its turn.
    pub(super) fn add(&mut self, connection: u32, client: IpAddr, socket: Socket) {
        let address = client_network(client);
        let number = match self.numbers.entry((address, socket)) {
            Entry::Occupied(known) => *known.get(),
            Entry::Vacant(place) => {
                let number = self.free.pop().unwrap_or(self.networks.len() as u32);
                let network = Network {
                    address,
                    count: 0,
                    socket,
                    turn: None,
                };
                put(&mut self.networks, number, network);
                *place.insert(number)
            }
        };
        put(&mut self.of, connection, number);
        let network = &mut self.networks[number as usize];
        self.connections.join(&mut network.turn, connection);
        let count = network.count + 1;
        self.recount(number, count);
    }

    pub(super) fn remove(&mut self, connection: u32) {
        let number = self.of[connection as usize];
        let network = &mut self.networks[number as usize];
        self.connections.leave(&mut network.turn, connection);
        let (key, count) = ((network.address, network.socket), network.count - 1);
        self.recount(number, count);
        if count == 0 {
            self.numbers.remove(&key);
            self.free.push(number);
        }
    }

    /// The network `connection` came from.
    pub(super) fn network(&self, connection: u32) -> &Network {
        &self.networks[self.of[connection as usize] as usize]
    }

    /// The connection to close next for what is lacking. `used` tells whether one was used since it
    /// was last asked about, and its turn passes if so.
    pub(super) fn next_to_close(
        &mut self,
        lack: Lack,
        mut used: impl FnMut(u32) -> bool,
    ) -> Option<u32> {
        let ranks = match lack {
            Lack::Descriptors => &mut self.ranks[Socket::Own as usize],
            Lack::Memory => self.ranks.iter_mut().max_by_key(|ranks| ranks.len())?,
        };
        loop {
            let first = ranks.last_mut()?;
            let number = (*first)?;
            let network = &mut self.networks[number as usize];
            let connection = network.turn?;
            if !used(connection) {
                return Some(connection);
            }
            network.turn = Some(self.connections.after(connection));
            *first = Some(self.peers.after(number));
        }
    }

    fn recount(&mut self, number: u32, count: u32) {
        let network = &mut self.networks[number as usize];
        let before = std::mem::replace(&mut network.count, count);
        let ranks = &mut self.ranks[network.socket as usize];
        if let Some(rank) = before.checked_sub(1) {
            self.peers.leave(&mut ranks[rank as usize], number);
        }
        if let Some(rank) = count.checked_sub(1) {
            if rank as usize == ranks.len() {
                ranks.push(None);
            }
            self.peers.join(&mut ranks[rank as usize], number);
        }
        while let Some(None) = ranks.last() {
            ranks.pop();
        }
    }
}

/// Puts `value` at `at`, which is at most one past the end.
fn put<T>(values: &mut Vec<T>, at: u32, value: T) {
    match values.get_mut(at as usize) {
        Some(place) => *place = value,
        None => values.push(value),
    }
}

/// Disjoint rings of numbers. Whoever keeps one keeps the number whose turn it is, and joins and
/// leaves it through that.
#[derive(Default)]
struct Rings(Vec<Link>);

struct Link {
    before: u32,
    after: u32,
}

impl Rings {
    fn after(&self, member: u32) -> u32 {
        self.0[member as usize].after
    }

    /// Its turn comes after those of all others in the ring.
    fn join(&mut self, turn: &mut Option<u32>, member: u32) {
        let after = *turn.get_or_insert(member);
        let before = if after == member {
            member
        } else {
            self.0[after as usize].before
        };
        put(&mut self.0, member, Link { before, after });
        self.0[before as usize].after = member;
        self.0[after as usize].before = member;
    }

    fn leave(&mut self, turn: &mut Option<u32>, member: u32) {
        let Link { before, after } = self.0[member as usize];
        self.0[before as usize].after = after;
        self.0[after as usize].before = before;
        if *turn == Some(member) {
            *turn = (after != member).then_some(after);
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/stream/networks.rs"]
mod tests;
