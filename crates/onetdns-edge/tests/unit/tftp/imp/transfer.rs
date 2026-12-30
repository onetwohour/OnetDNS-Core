use super::*;
use onetdns_core::poll::Bell;
use onetdns_core::test_scratch::ScratchDir;
use std::sync::mpsc;

#[test]
/// A transfer whose disk job fails, or whose disk thread is gone, ends with an ERROR, so the
/// peer does not send again until it gives up (RFC 1350).
fn a_failed_disk_job_ends_the_transfer_with_an_error() {
    let root = ScratchDir::new();
    std::fs::write(root.join("boot.bin"), [1u8; 10]).unwrap();
    let bell = Bell::new().unwrap();
    let disk = Disk::start("tftp-test", bell.addr()).unwrap();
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
        let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        let client = peer.local_addr().unwrap();
        let mut transfer = Transfer::new(sock, client, "boot.bin".into(), op, &disk, job);
        let going = transfer.step(false, &mut [0; 4 + BLOCK], Instant::now());
        assert!(!going, "{case}: 전송이 끝나지 않았다");
        let mut packet = [0u8; 64];
        peer.recv_from(&mut packet)
            .unwrap_or_else(|error| panic!("{case}: 상대에게 ERROR 를 보내지 않았다: {error}"));
        assert_eq!(&packet[..4], &[0, OP_ERROR as u8, 0, 0], "{case}");
    }
}
