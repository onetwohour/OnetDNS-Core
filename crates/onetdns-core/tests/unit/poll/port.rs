use std::net::UdpSocket;

use super::*;
use crate::poll::Waker;
use crate::test_sockets::ready_within;
use crate::test_time::WAIT;

fn socket() -> UdpSocket {
    crate::udp::bind(([127, 0, 0, 1], 0)).unwrap()
}

fn fill(socket: &UdpSocket) {
    socket.send_to(b"x", socket.local_addr().unwrap()).unwrap();
}

fn waited(poller: &Poller, timeout: Duration) -> Vec<u32> {
    let ready = ready_within(poller, timeout);
    ready.iter().map(|ready| ready.tag).collect()
}

fn slots(poller: &Poller) -> usize {
    poller.0.lock_recover().slots.len()
}

#[test]
fn a_slot_serves_another_once_its_socket_or_waker_goes() {
    let poller = Poller::new().unwrap();
    let waker = Waker::new().unwrap();
    for turn in 0..100 {
        let (socket, mut watch) = (socket(), Watch::default());
        if turn % 2 == 0 {
            watch.follow(&poller, &socket, Interest::Read, 1).unwrap();
        } else {
            watch.follow(&poller, &waker, Interest::Read, 1).unwrap();
        }
        if turn % 3 == 0 {
            assert_eq!(waited(&poller, Duration::ZERO), []);
        }
        drop((socket, watch));
        assert_eq!(waited(&poller, Duration::ZERO), []);
    }
    assert!(slots(&poller) <= 2, "{}", slots(&poller));
}

#[test]
fn an_open_socket_keeps_no_slot_it_no_longer_needs() {
    let leaves: [fn(&mut Watch, &Poller, &UdpSocket); 2] = [
        |watch, poller, socket| watch.end(poller, socket).unwrap(),
        |watch, poller, socket| {
            watch.follow(poller, socket, Interest::Write, 2).unwrap();
            assert_eq!(waited(poller, WAIT), [2]);
        },
    ];
    for leave in leaves {
        let (poller, socket, mut watch) = (Poller::new().unwrap(), socket(), Watch::default());
        for _ in 0..GROUP {
            watch.follow(&poller, &socket, Interest::Read, 1).unwrap();
            assert_eq!(waited(&poller, Duration::ZERO), []);
            leave(&mut watch, &poller, &socket);
        }
        assert!(slots(&poller) < GROUP, "{}", slots(&poller));
    }
}

#[test]
fn a_wake_nobody_took_goes_with_its_watch() {
    let poller = Poller::new().unwrap();
    let waker = Waker::new().unwrap();
    let mut watch = Watch::default();
    watch.follow(&poller, &waker, Interest::Read, 1).unwrap();
    assert_eq!(waited(&poller, Duration::ZERO), []);
    waker.wake();
    drop(watch);

    let (socket, mut watch) = (socket(), Watch::default());
    watch.follow(&poller, &socket, Interest::Read, 2).unwrap();
    assert_eq!(slots(&poller), 1);
    assert_eq!(waited(&poller, Duration::ZERO), []);
    fill(&socket);
    assert_eq!(waited(&poller, WAIT), [2]);
}

#[test]
fn a_watch_whose_socket_went_first_can_follow_another() {
    let poller = Poller::new().unwrap();
    let mut watch = Watch::default();
    for tag in 0..4 {
        let socket = socket();
        watch.follow(&poller, &socket, Interest::Read, tag).unwrap();
        if tag % 2 == 0 {
            fill(&socket);
            assert_eq!(waited(&poller, WAIT), [tag]);
        } else {
            assert_eq!(waited(&poller, Duration::ZERO), []);
        }
        drop(socket);
        assert_eq!(waited(&poller, Duration::from_millis(50)), []);
    }
    assert!(slots(&poller) <= 2, "{}", slots(&poller));
}

#[test]
fn a_request_the_system_cancels_is_made_again() {
    let poller = Poller::new().unwrap();
    let (socket, mut watch) = (socket(), Watch::default());
    watch.follow(&poller, &socket, Interest::Read, 4).unwrap();
    assert_eq!(waited(&poller, Duration::ZERO), []);
    afd::cancel_all(&poller.0.lock_recover().groups[0].device);
    assert_eq!(waited(&poller, Duration::from_millis(50)), []);
    fill(&socket);
    assert_eq!(waited(&poller, WAIT), [4]);
}

struct Deaf(OwnedHandle);

impl Deaf {
    fn new() -> Self {
        const EVENT_MODIFY_STATE: u32 = 2;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CreateEventExW(
                attributes: *const c_void,
                name: *const u16,
                flags: u32,
                access: u32,
            ) -> std::os::windows::io::HandleOrNull;
        }
        // SAFETY: null stands for the default attributes and for no name.
        let event = unsafe { CreateEventExW(null(), null(), 0, EVENT_MODIFY_STATE) };
        Self(event.try_into().unwrap())
    }
}

impl Pollable for Deaf {
    fn target(&self) -> Target {
        Target::Event(self.0.as_raw_handle() as usize)
    }
}

#[test]
fn a_source_the_system_will_not_watch_holds_up_no_other() {
    let poller = Poller::new().unwrap();
    let (deaf, socket) = (Deaf::new(), socket());
    let mut watches = [Watch::default(), Watch::default()];
    watches[0]
        .follow(&poller, &deaf, Interest::Read, 1)
        .unwrap();
    watches[1]
        .follow(&poller, &socket, Interest::Read, 2)
        .unwrap();
    let refused = |poller: &Poller| {
        let started = std::time::Instant::now();
        poller.wait(&mut Vec::new(), Some(2 * WAIT)).unwrap_err();
        assert!(started.elapsed() < WAIT);
    };
    refused(&poller);
    fill(&socket);
    for _ in 0..2 {
        assert_eq!(waited(&poller, WAIT), [2]);
    }
    socket.recv(&mut [0]).unwrap();
    refused(&poller);
    drop((watches, deaf));
    assert_eq!(waited(&poller, Duration::ZERO), []);
}
