use std::sync::{mpsc, Arc};
use std::time::Duration;

use super::*;
use crate::stream::Listener;
use crate::testing::{error_count, loopback_client, LOOPBACK};

const LONGEST: usize = 1_500;

const BATCH: usize = 10;

fn outlet() -> Rc<Outlet> {
    let socket = onetdns_core::udp::bind(LOOPBACK).unwrap();
    #[cfg(windows)]
    socket.set_nonblocking(true).unwrap();
    let open = mpsc::channel().0;
    Rc::new(Outlet {
        socket: Arc::new(socket),
        listener: Arc::new(Listener::new("outlet", Duration::ZERO, open)),
        batch: BATCH,
    })
}

#[test]
fn what_has_come_is_taken_without_waiting() {
    let outlet = outlet();
    let clients = [(); 2].map(|()| loopback_client());
    let to = outlet.socket.local_addr().unwrap();
    let mut buffer = vec![0; BATCH * LONGEST + 1];
    let mut incoming = Incoming::default();
    incoming
        .receive(&outlet.socket, &mut buffer, LONGEST)
        .unwrap();
    assert!(incoming.taken.is_empty());

    let sent: Vec<_> = (0..2 * BATCH)
        .map(|at| (vec![at as u8; at * LONGEST / (2 * BATCH)], &clients[at % 2]))
        .collect();
    for (datagram, client) in &sent {
        client.send_to(datagram, to).unwrap();
    }
    for sent in sent.chunks(BATCH) {
        assert!(onetdns_core::poll::readable(&*outlet.socket, Duration::from_secs(5)).unwrap());
        incoming
            .receive(&outlet.socket, &mut buffer, LONGEST)
            .unwrap();
        assert_eq!(incoming.taken.len(), sent.len());
        for ((range, from), (datagram, client)) in incoming.taken.iter().zip(sent) {
            assert_eq!(&buffer[range.clone()], datagram);
            assert_eq!(*from, client.local_addr().unwrap());
        }
    }
    incoming
        .receive(&outlet.socket, &mut buffer, LONGEST)
        .unwrap();
    assert!(incoming.taken.is_empty());
}

#[test]
fn a_client_is_known_by_its_whole_address_in_every_batch() {
    let mut buffer = vec![0; BATCH * LONGEST];
    let mut incoming = Incoming::default();
    for host in ["127.0.0.1:0", "[::1]:0"] {
        let addr: SocketAddr = host.parse().unwrap();
        let [socket, client] = [(); 2].map(|()| onetdns_core::udp::bind(addr).unwrap());
        #[cfg(windows)]
        socket.set_nonblocking(true).unwrap();
        client.send_to(b"a", socket.local_addr().unwrap()).unwrap();
        assert!(onetdns_core::poll::readable(&socket, Duration::from_secs(5)).unwrap());
        incoming.receive(&socket, &mut buffer, LONGEST).unwrap();
        assert_eq!(incoming.taken, [(0..1, client.local_addr().unwrap())]);
    }
}

#[test]
fn a_batch_goes_into_the_buffer_it_is_given() {
    let (outlet, client) = (outlet(), loopback_client());
    let to = outlet.socket.local_addr().unwrap();
    let mut buffers = [BATCH, 2].map(|places| vec![0; places * LONGEST]);
    let mut incoming = Incoming::default();
    for (number, buffer) in (1..).zip(&mut buffers) {
        client.send_to(&[number], to).unwrap();
        assert!(onetdns_core::poll::readable(&*outlet.socket, Duration::from_secs(5)).unwrap());
        incoming.receive(&outlet.socket, buffer, LONGEST).unwrap();
        assert_eq!((incoming.taken.len(), buffer[0]), (1, number));
    }
}

#[test]
#[cfg(target_os = "linux")]
fn an_error_of_the_socket_is_not_taken_for_nothing_to_read() {
    use std::os::fd::AsRawFd;

    let outlet = outlet();
    let on: libc::c_int = 1;
    // SAFETY: the descriptor stays open for the call, and `on` is as long as the call says.
    let set = unsafe {
        libc::setsockopt(
            outlet.socket.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_RECVERR,
            std::ptr::from_ref(&on).cast(),
            size_of_val(&on) as libc::socklen_t,
        )
    };
    assert_eq!(set, 0);
    let nobody = loopback_client().local_addr().unwrap();
    outlet.socket.send_to(b"", nobody).unwrap();
    assert!(onetdns_core::poll::readable(&*outlet.socket, Duration::from_secs(5)).unwrap());
    let mut buffer = vec![0; BATCH * LONGEST];
    let read = Incoming::default().receive(&outlet.socket, &mut buffer, LONGEST);
    assert_eq!(read.unwrap_err().kind(), ErrorKind::ConnectionRefused);
}

#[test]
fn each_datagram_goes_to_its_client_from_its_socket() {
    let outlets = [outlet(), outlet()];
    let clients = [(); 2].map(|()| loopback_client());
    let mut outgoing = Outgoing::default();
    let last = 3 * BATCH as u8;
    for number in 0..=last {
        for (outlet, client) in outlets.iter().zip(&clients) {
            outgoing.next(outlet).push(255);
            outgoing.next(outlet).push(number);
            outgoing.push(client.local_addr().unwrap());
        }
    }
    outgoing.flush();
    for (outlet, client) in outlets.iter().zip(&clients) {
        let from = outlet.socket.local_addr().unwrap();
        for number in 0..=last {
            let mut datagram = [0; 2];
            assert_eq!(client.recv_from(&mut datagram).unwrap(), (1, from));
            assert_eq!(datagram[0], number);
        }
        assert_eq!(Rc::strong_count(outlet), 1);
    }
}

#[test]
fn a_full_batch_leaves_before_the_round_ends() {
    let outlet = outlet();
    let client = loopback_client();
    let mut outgoing = Outgoing::default();
    for _ in 0..=BATCH {
        outgoing.next(&outlet).push(1);
        outgoing.push(client.local_addr().unwrap());
    }
    assert_eq!(client.recv(&mut [0; 2]).unwrap(), 1);
    assert_eq!(outgoing.count, 1);
}

#[test]
fn a_datagram_that_cannot_leave_holds_up_no_other() {
    let outlet = outlet();
    let client = loopback_client();
    let mut outgoing = Outgoing::default();
    let failed = error_count("outlet", "send_datagram");
    let other_family = "[::1]:9".parse().unwrap();
    for to in [other_family, client.local_addr().unwrap()] {
        outgoing.next(&outlet).push(1);
        outgoing.push(to);
    }
    outgoing.flush();
    assert_eq!(client.recv(&mut [0; 2]).unwrap(), 1);
    assert_eq!(error_count("outlet", "send_datagram"), failed + 1);
}
