use std::collections::{HashSet, VecDeque};
use std::net::Ipv4Addr;

use super::*;

fn client(last: u8) -> IpAddr {
    Ipv4Addr::new(192, 0, 2, last).into()
}

fn of_networks(clients: &[u8]) -> Networks {
    let mut networks = Networks::default();
    for (connection, &last) in clients.iter().enumerate() {
        networks.add(connection as u32, client(last), Socket::Own);
    }
    networks
}

fn next(networks: &mut Networks, lack: Lack) -> Option<u32> {
    networks.next_to_close(lack, |_| false)
}

/// Closes `count` connections, none of them used.
fn closed(networks: &mut Networks, count: usize) -> Vec<u32> {
    let close = |_| {
        let connection = next(networks, Lack::Memory).unwrap();
        networks.remove(connection);
        connection
    };
    (0..count).map(close).collect()
}

#[test]
fn the_network_with_the_most_loses_its_oldest_first() {
    let mut networks = of_networks(&[1, 2, 2, 3, 2]);
    assert_eq!(closed(&mut networks, 2), [1, 2]);
}

#[test]
fn networks_with_as_many_take_turns() {
    let mut networks = of_networks(&[1, 1, 2, 2, 3]);
    assert_eq!(closed(&mut networks, 5), [0, 2, 4, 1, 3]);
    assert_eq!(next(&mut networks, Lack::Memory), None);
}

#[test]
fn only_a_connection_with_a_socket_gives_back_a_descriptor() {
    let mut networks = of_networks(&[1, 2]);
    for connection in 2..5 {
        networks.add(connection, client(2), Socket::Shared);
    }
    assert_eq!(networks.network(1).count, 1);
    assert_eq!(networks.network(2).count, 3);
    assert_eq!(next(&mut networks, Lack::Memory), Some(2));
    for connection in [0, 1] {
        assert_eq!(next(&mut networks, Lack::Descriptors), Some(connection));
        networks.remove(connection);
    }
    assert_eq!(next(&mut networks, Lack::Descriptors), None);
    assert_eq!(next(&mut networks, Lack::Memory), Some(2));
}

#[test]
fn a_connection_in_use_is_passed_over_until_its_turn_comes_again() {
    let mut networks = of_networks(&[1, 1, 1]);
    let mut used = HashSet::from([0, 1]);
    let close = |networks: &mut Networks, used: &mut HashSet<u32>| {
        let connection =
            networks.next_to_close(Lack::Memory, |connection| used.remove(&connection));
        networks.remove(connection.unwrap());
        connection.unwrap()
    };
    assert_eq!(close(&mut networks, &mut used), 2);
    used.insert(0);
    assert_eq!(close(&mut networks, &mut used), 1);
    assert_eq!(close(&mut networks, &mut used), 0);
}

#[test]
/// One IPv6 host may come from any address of its /64.
fn connections_are_counted_by_network() {
    let mut networks = Networks::default();
    let clients = [
        "192.0.2.1",
        "2001:db8::1",
        "::ffff:192.0.2.1",
        "2001:db8::2",
    ];
    for (connection, client) in clients.iter().enumerate() {
        networks.add(connection as u32, client.parse().unwrap(), Socket::Own);
    }
    for connection in 0..4 {
        assert_eq!(networks.network(connection).count, 2);
    }
    let network: IpAddr = "2001:db8::".parse().unwrap();
    assert_eq!(networks.network(3).address, network);
}

/// The same policy over plain queues: whatever is at the front has its turn.
#[derive(Default)]
struct Queues(Vec<VecDeque<(IpAddr, VecDeque<u32>)>>);

impl Queues {
    fn take(&mut self, wanted: impl Fn(&(IpAddr, VecDeque<u32>)) -> bool) -> VecDeque<u32> {
        for rank in &mut self.0 {
            if let Some(at) = rank.iter().position(&wanted) {
                return rank.remove(at).unwrap().1;
            }
        }
        VecDeque::new()
    }

    fn put(&mut self, client: IpAddr, connections: VecDeque<u32>) {
        let Some(rank) = connections.len().checked_sub(1) else {
            return;
        };
        if self.0.len() <= rank {
            self.0.resize(rank + 1, VecDeque::new());
        }
        self.0[rank].push_back((client, connections));
    }

    fn add(&mut self, connection: u32, client: IpAddr) {
        let mut connections = self.take(|(of, _)| *of == client);
        connections.push_back(connection);
        self.put(client, connections);
    }

    fn remove(&mut self, connection: u32, client: IpAddr) {
        let mut connections = self.take(|(of, _)| *of == client);
        connections.retain(|kept| *kept != connection);
        self.put(client, connections);
    }

    fn most(&self) -> Option<usize> {
        self.0.iter().rposition(|rank| !rank.is_empty())
    }

    fn next_to_close(&mut self, mut used: impl FnMut(u32) -> bool) -> Option<u32> {
        loop {
            let most = self.most()?;
            let rank = &mut self.0[most];
            let connections = &mut rank[0].1;
            if !used(connections[0]) {
                return Some(connections[0]);
            }
            connections.rotate_left(1);
            rank.rotate_left(1);
        }
    }
}

#[test]
fn it_agrees_with_plain_queues() {
    const CONNECTIONS: usize = 40;
    const NETWORKS: u8 = 7;
    let mut networks = Networks::default();
    let mut queues = [Queues::default(), Queues::default()];
    let mut open: [Option<(IpAddr, Socket)>; CONNECTIONS] = [None; CONNECTIONS];
    let mut free: Vec<usize> = (0..CONNECTIONS).rev().collect();
    let mut used = HashSet::new();
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    for round in 0..50_000 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let pick = (state >> 32) as usize % CONNECTIONS;
        match (state % 8, open[pick]) {
            (0..=3, _) => {
                let Some(connection) = free.pop() else {
                    continue;
                };
                // Half of them come from one network.
                let last = (state >> 8) as u8 % (2 * NETWORKS - 2);
                let from = client(last.saturating_sub(NETWORKS - 2));
                let socket = [Socket::Own, Socket::Shared][usize::from(state >> 63 == 1)];
                open[connection] = Some((from, socket));
                networks.add(connection as u32, from, socket);
                queues[socket as usize].add(connection as u32, from);
            }
            (4, Some((from, socket))) => {
                open[pick] = None;
                free.push(pick);
                networks.remove(pick as u32);
                queues[socket as usize].remove(pick as u32, from);
            }
            (5 | 6, Some(_)) => {
                used.insert(pick as u32);
            }
            (7, _) => {
                let lack = [Lack::Descriptors, Lack::Memory][usize::from(state >> 62 & 1 == 1)];
                let more_shared = queues[1].most() >= queues[0].most();
                let of = usize::from(lack == Lack::Memory && more_shared);
                let mut also_used = used.clone();
                let was_used = |connection| used.remove(&connection);
                let connection = networks.next_to_close(lack, was_used);
                let was_used = |connection| also_used.remove(&connection);
                let expected = queues[of].next_to_close(was_used);
                assert_eq!(connection, expected, "{round}번째");
                assert_eq!(used, also_used, "{round}번째");
                let Some(connection) = connection else {
                    continue;
                };
                let from = open[connection as usize].take().unwrap();
                let most = open.iter().filter(|of| **of == Some(from)).count() + 1;
                let network = networks.network(connection);
                assert_eq!((network.address, network.count), (from.0, most as u32));
                free.push(connection as usize);
                networks.remove(connection);
                queues[of].remove(connection, from.0);
            }
            _ => {}
        }
    }
    for (connection, from) in open.into_iter().enumerate() {
        if from.is_some() {
            networks.remove(connection as u32);
        }
    }
    assert!(networks.numbers.is_empty());
    assert!(networks.ranks.iter().all(Vec::is_empty));
    assert_eq!(networks.free.len(), networks.networks.len());
    assert!(networks.networks.len() <= 2 * usize::from(NETWORKS));
}
