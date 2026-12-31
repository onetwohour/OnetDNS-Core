use std::sync::Arc;
use std::time::Duration;

use super::*;
use crate::poll::{handle, Interest, Poller, Ready, Watch};

const TAG: u32 = 7;

fn watched(mailbox: &Mailbox) -> (Poller, Watch) {
    let poller = Poller::new().unwrap();
    let mut watch = Watch::default();
    watch
        .follow(&poller, mailbox.socket(), Interest::Read, TAG)
        .unwrap();
    (poller, watch)
}

fn events(poller: &Poller, timeout: Duration) -> Vec<Ready> {
    let mut ready = Vec::new();
    poller.wait(&mut ready, Some(timeout)).unwrap();
    ready
}

#[test]
fn a_ticket_from_another_thread_wakes_the_poller() {
    let mailbox = Arc::new(Mailbox::new().unwrap());
    let (poller, mut watch) = watched(&mailbox);
    let poster = mailbox.clone();
    std::thread::spawn(move || {
        poster.post(1);
        poster.post(2);
    })
    .join()
    .unwrap();

    let woken = events(&poller, Duration::from_secs(5));
    assert_eq!(woken.len(), 1);
    assert_eq!(
        (woken[0].socket, woken[0].tag),
        (handle(mailbox.socket()), TAG)
    );
    let mut tickets = Vec::new();
    mailbox.collect(&mut tickets);
    assert_eq!(tickets, [1, 2]);
    let _ = watch.end(&poller, mailbox.socket());
}

#[test]
fn a_collected_mailbox_gives_up_what_a_burst_took() {
    let mailbox = Mailbox::new().unwrap();
    for ticket in 0..1000 {
        mailbox.post(ticket);
    }
    mailbox.collect(&mut Vec::new());
    assert!(mailbox.tickets.lock_recover().capacity() < 100);
}

#[test]
fn a_collected_mailbox_sleeps_until_the_next_ticket() {
    let mailbox = Mailbox::new().unwrap();
    let (poller, mut watch) = watched(&mailbox);
    let mut tickets = Vec::new();
    for ticket in 0..3 {
        mailbox.post(ticket);
        assert_eq!(events(&poller, Duration::from_secs(5)).len(), 1);
        mailbox.collect(&mut tickets);
        assert!(
            events(&poller, Duration::ZERO).is_empty(),
            "비운 우편함이 폴러를 계속 깨웁니다"
        );
    }
    assert_eq!(tickets, [0, 1, 2]);
    let _ = watch.end(&poller, mailbox.socket());
}
