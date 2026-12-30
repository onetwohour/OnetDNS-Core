//! What a thread's queries travel over.

use std::net::{SocketAddr, UdpSocket};

pub(crate) mod quic;

/// Large enough that truncated responses are still counted.
pub(crate) const RECV_BUF: usize = 4096;

/// One client of the server, with a source port of its own.
pub(crate) trait Flow {
    /// Whether the server has more to say than answers.
    const LISTENS: bool;

    /// Sends `query` as `id`, or returns false when it cannot leave now.
    fn send(&mut self, id: u16, query: &[u8]) -> bool;

    /// Sends what the queries and the answers since the last call left to send.
    fn settle(&mut self) {}

    /// The next of what came.
    fn receive(&mut self) -> Arrival;
}

#[derive(Debug, PartialEq)]
pub(crate) enum Arrival {
    Nothing,
    Answer {
        id: u16,
        rcode: u8,
    },
    /// Matches no query.
    Stray,
}

pub(crate) struct Udp {
    socket: UdpSocket,
    buffer: Vec<u8>,
}

impl Udp {
    pub(crate) fn connect(server: SocketAddr) -> Result<Self, String> {
        Ok(Self {
            socket: connect(server)?,
            buffer: vec![0; RECV_BUF],
        })
    }
}

impl Flow for Udp {
    const LISTENS: bool = false;

    fn send(&mut self, id: u16, query: &[u8]) -> bool {
        let message = &mut self.buffer[..query.len()];
        message.copy_from_slice(query);
        message[..2].copy_from_slice(&id.to_be_bytes());
        self.socket.send(message).is_ok()
    }

    fn receive(&mut self) -> Arrival {
        // WouldBlock ends the socket's turn, and so does an ICMP error an earlier send left
        // behind; the next pass reads on.
        let Ok(len) = self.socket.recv(&mut self.buffer) else {
            return Arrival::Nothing;
        };
        match self.buffer[..len] {
            [i0, i1, _, flags, ..] => Arrival::Answer {
                id: u16::from_be_bytes([i0, i1]),
                rcode: flags & 0xF,
            },
            _ => Arrival::Stray,
        }
    }
}

fn connect(server: SocketAddr) -> Result<UdpSocket, String> {
    let socket = onetdns_core::udp::connect(server)
        .map_err(|e| format!("{server}에 연결하지 못했습니다: {e}"))?;
    socket
        .set_nonblocking(true)
        .map_err(|e| format!("소켓을 논블로킹으로 바꾸지 못했습니다: {e}"))?;
    Ok(socket)
}
