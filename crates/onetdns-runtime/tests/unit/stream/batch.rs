use std::sync::{mpsc, Arc};
use std::time::Duration;

use super::*;
use crate::stream::event_loop::READ_BYTES;
use crate::stream::inbox::ListenSocket;
use crate::stream::source::{Kind, Source};
use crate::stream::Listener;
use crate::testing::{error_count, loopback_client, Letters, LOOPBACK};
use crate::Transport;

fn endpoint() -> Rc<Endpoint> {
    let [open, left, reading] = [(); 3].map(|()| mpsc::channel().0);
    let socket = ListenSocket::Udp {
        socket: Arc::new(onetdns_core::udp::bind(LOOPBACK).unwrap()),
        service: Arc::new(Letters::default()),
        at: 0,
    };
    let listener = Listener::new(Transport::DoQ, Duration::ZERO, open, left);
    let source = Source::new(socket, Arc::new(listener), reading).unwrap();
    match source.kind {
        Kind::Udp(endpoint) => endpoint,
        Kind::Tcp(_) => unreachable!(),
    }
}

#[test]
fn what_has_come_is_taken_without_waiting() {
    let endpoint = endpoint();
    let clients = [(); 2].map(|()| loopback_client());
    let to = endpoint.socket.local_addr().unwrap();
    let longest = endpoint.longest;
    let mut buffer = vec![0; READ_BYTES];
    let mut incoming = Incoming::default();
    incoming
        .receive(&endpoint.socket, &mut buffer, longest)
        .unwrap();
    assert!(incoming.taken.is_empty());

    let batch = endpoint.batch();
    let sent: Vec<_> = (0..2 * batch)
        .map(|at| (vec![at as u8; at * longest / (2 * batch)], &clients[at % 2]))
        .collect();
    for (datagram, client) in &sent {
        client.send_to(datagram, to).unwrap();
    }
    for sent in sent.chunks(batch) {
        assert!(onetdns_core::poll::readable(&*endpoint.socket, Duration::from_secs(5)).unwrap());
        incoming
            .receive(&endpoint.socket, &mut buffer, longest)
            .unwrap();
        assert_eq!(incoming.taken.len(), sent.len());
        for ((range, from), (datagram, client)) in incoming.taken.iter().zip(sent) {
            assert_eq!(&buffer[range.clone()], datagram);
            assert_eq!(*from, client.local_addr().unwrap());
        }
    }
    incoming
        .receive(&endpoint.socket, &mut buffer, longest)
        .unwrap();
    assert!(incoming.taken.is_empty());
}

#[test]
#[cfg(target_os = "linux")]
fn an_error_of_the_socket_is_not_taken_for_nothing_to_read() {
    use std::os::fd::AsRawFd;

    let endpoint = endpoint();
    let on: libc::c_int = 1;
    // SAFETY: the descriptor stays open for the call, and `on` is as long as the call says.
    let set = unsafe {
        libc::setsockopt(
            endpoint.socket.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_RECVERR,
            std::ptr::from_ref(&on).cast(),
            size_of_val(&on) as libc::socklen_t,
        )
    };
    assert_eq!(set, 0);
    let nobody = loopback_client().local_addr().unwrap();
    endpoint.socket.send_to(b"", nobody).unwrap();
    assert!(onetdns_core::poll::readable(&*endpoint.socket, Duration::from_secs(5)).unwrap());
    let mut buffer = vec![0; READ_BYTES];
    let read = Incoming::default().receive(&endpoint.socket, &mut buffer, endpoint.longest);
    assert_eq!(read.unwrap_err().kind(), ErrorKind::ConnectionRefused);
}

#[test]
fn each_datagram_goes_to_its_client_from_its_endpoint() {
    let endpoints = [endpoint(), endpoint()];
    let clients = [(); 2].map(|()| loopback_client());
    let mut outgoing = Outgoing::default();
    let last = 3 * endpoints[0].batch() as u8;
    for number in 0..=last {
        for (endpoint, client) in endpoints.iter().zip(&clients) {
            // Not every buffer that is asked for gets a datagram.
            outgoing.next(endpoint).push(255);
            outgoing.next(endpoint).push(number);
            outgoing.push(client.local_addr().unwrap());
        }
    }
    outgoing.flush();
    for (endpoint, client) in endpoints.iter().zip(&clients) {
        let from = endpoint.socket.local_addr().unwrap();
        for number in 0..=last {
            let mut datagram = [0; 2];
            assert_eq!(client.recv_from(&mut datagram).unwrap(), (1, from));
            assert_eq!(datagram[0], number);
        }
        assert_eq!(Rc::strong_count(endpoint), 1);
    }
}

#[test]
fn a_full_batch_leaves_before_the_round_ends() {
    let endpoint = endpoint();
    let client = loopback_client();
    let mut outgoing = Outgoing::default();
    for _ in 0..=endpoint.batch() {
        outgoing.next(&endpoint).push(1);
        outgoing.push(client.local_addr().unwrap());
    }
    assert_eq!(client.recv(&mut [0; 2]).unwrap(), 1);
    assert_eq!(outgoing.count, 1);
}

#[test]
fn a_datagram_that_cannot_leave_holds_up_no_other() {
    let endpoint = endpoint();
    let client = loopback_client();
    let mut outgoing = Outgoing::default();
    let failed = error_count("doq", "send_datagram");
    let other_family = "[::1]:9".parse().unwrap();
    for to in [other_family, client.local_addr().unwrap()] {
        outgoing.next(&endpoint).push(1);
        outgoing.push(to);
    }
    outgoing.flush();
    assert_eq!(client.recv(&mut [0; 2]).unwrap(), 1);
    assert_eq!(error_count("doq", "send_datagram"), failed + 1);
}
