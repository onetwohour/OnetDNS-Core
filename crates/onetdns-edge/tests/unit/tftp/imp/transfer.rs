use super::*;
use onetdns_core::poll::Waker;
use onetdns_core::test_scratch::ScratchDir;
use std::sync::mpsc;
use std::time::Duration;

#[test]
fn a_failed_disk_job_ends_the_transfer_with_an_error() {
    let root = ScratchDir::new();
    std::fs::write(root.join("boot.bin"), [1u8; 10]).unwrap();
    let disk = Disk::start("tftp-test", Arc::new(Waker::new().unwrap())).unwrap();
    let peer = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let unreadable = Done::Read {
        file: File::open(root.join("boot.bin")).unwrap(),
        block: Box::new([0; BLOCK]),
        read: Err(io::ErrorKind::Other.into()),
    };
    for (case, op, done) in [
        ("블록을 읽지 못한 읽기 전송", Op::Read, Some(unreadable)),
        ("디스크 스레드가 멈춘 읽기 전송", Op::Read, None),
        ("디스크 스레드가 멈춘 업로드", Op::Write, None),
    ] {
        let (outcome, job) = mpsc::sync_channel(1);
        if let Some(done) = done {
            outcome.send(done).unwrap();
        }
        drop(outcome);
        let client = peer.local_addr().unwrap();
        let sock = onetdns_core::upstream::udp_at(client.ip()).unwrap();
        let mut transfer = Transfer::new(sock, client, "boot.bin".into(), op, &disk, job);
        let going = transfer.step(false, &mut [0; 4 + BLOCK], Instant::now());
        assert!(!going, "{case}: 전송이 끝나지 않았다");
        let mut packet = [0u8; 64];
        peer.recv_from(&mut packet)
            .unwrap_or_else(|error| panic!("{case}: 상대에게 ERROR 를 보내지 않았다: {error}"));
        assert_eq!(&packet[..4], &[0, OP_ERROR as u8, 0, 0], "{case}");
    }
}

#[test]
fn a_finished_upload_waits_for_repeats_until_the_peer_is_quiet() {
    let disk = Disk::start("tftp-test", Arc::new(Waker::new().unwrap())).unwrap();
    let peer = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let client = peer.local_addr().unwrap();
    let sock = onetdns_core::upstream::udp_at(client.ip()).unwrap();
    let (outcome, job) = mpsc::sync_channel(1);
    outcome.send(Done::Installed(Ok(()))).unwrap();
    let mut transfer = Transfer::new(sock, client, "boot.bin".into(), Op::Write, &disk, job);
    let now = Instant::now();
    assert!(transfer.step(false, &mut [0; 4 + BLOCK], now));
    assert_eq!(transfer.due, Some(now + SUSPECT_AFTER));
}

#[test]
fn an_unanswered_block_goes_out_again_after_waits_that_double() {
    let root = ScratchDir::new();
    let path = root.join("boot.bin");
    std::fs::write(&path, [1u8; 10]).unwrap();
    let disk = Disk::start("tftp-test", Arc::new(Waker::new().unwrap())).unwrap();
    let peer = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let client = peer.local_addr().unwrap();
    let sock = onetdns_core::upstream::udp_at(client.ip()).unwrap();
    let (outcome, job) = mpsc::sync_channel(1);
    outcome.send(Done::Opened(File::open(&path))).unwrap();
    let mut transfer = Transfer::new(sock, client, "boot.bin".into(), Op::Read, &disk, job);
    let mut now = Instant::now();
    let give_up = now + Duration::from_secs(5);
    while transfer.due.is_none() {
        assert!(transfer.step(false, &mut [0; 4 + BLOCK], now));
        assert!(Instant::now() < give_up, "첫 블록을 보내지 않았다");
        std::thread::yield_now();
    }
    let mut waits = Vec::new();
    loop {
        let mut packet = [0u8; 4 + BLOCK];
        let (len, _) = peer.recv_from(&mut packet).unwrap();
        assert_eq!((len, &packet[..4]), (14, &[0, OP_DATA as u8, 0, 1][..]));
        let due = transfer.due.unwrap();
        waits.push((due - now).as_secs());
        now = due;
        if !transfer.step(false, &mut [0; 4 + BLOCK], now) {
            break;
        }
    }
    assert_eq!(waits, [1, 2, 4, 8]);
    assert_eq!(SUSPECT_AFTER.as_secs(), waits.iter().sum::<u64>());
}
