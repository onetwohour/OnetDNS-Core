use super::super::disk::Report;
use super::*;
use onetdns_core::poll::{readable, Mailbox};
use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::test_time::WAIT;
use std::time::Duration;

fn disk() -> (Arc<Mailbox<Report<Done>>>, Disk<Done>) {
    let reports = Arc::new(Mailbox::new().unwrap());
    let disk = Disk::start("tftp-test", reports.clone()).unwrap();
    (reports, disk)
}

fn transfer(disk: &Disk<Done>, client: SocketAddr, op: Op) -> Transfer<'_> {
    let sock = onetdns_core::upstream::udp_at(client.ip()).unwrap();
    let watched = (Watch::default(), sock);
    Transfer::new(watched, client, "boot.bin".into(), op, disk, 0)
}

#[test]
fn a_failed_disk_job_ends_the_transfer_with_an_error() {
    let root = ScratchDir::new();
    std::fs::write(root.join("boot.bin"), [1u8; 10]).unwrap();
    let (_reports, disk) = disk();
    let peer = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    peer.set_read_timeout(Some(WAIT)).unwrap();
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
        let mut transfer = transfer(&disk, peer.local_addr().unwrap(), op);
        let going = transfer.resume(done, Instant::now());
        assert!(!going, "{case}: 전송이 끝나지 않았다");
        let mut packet = [0u8; 64];
        peer.recv_from(&mut packet)
            .unwrap_or_else(|error| panic!("{case}: 상대에게 ERROR 를 보내지 않았다: {error}"));
        assert_eq!(&packet[..4], &[0, OP_ERROR as u8, 0, 0], "{case}");
    }
}

#[test]
fn only_its_peer_can_give_up_a_transfer() {
    let root = ScratchDir::new();
    let path = root.join("boot.bin");
    std::fs::write(&path, [1u8; 10]).unwrap();
    let (_reports, disk) = disk();
    let [peer, other] = [(); 2].map(|()| onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap());
    let mut transfer = transfer(&disk, peer.local_addr().unwrap(), Op::Read);
    let (to, now) = (transfer.sock.local_addr().unwrap(), Instant::now());
    let mut is_given_up_by = |sender: &UdpSocket| {
        sender.send_to(&[0, OP_ERROR as u8, 0, 0], to).unwrap();
        assert!(readable(&*transfer.sock, WAIT).unwrap());
        assert!(transfer.receive(&mut [0; 4 + BLOCK], now));
        matches!(transfer.stage, Stage::Waiting { abandoned: true })
    };
    assert!(!is_given_up_by(&other), "다른 주소의 패킷을 받아들였다");
    assert!(is_given_up_by(&peer));
    let read = Done::Read {
        file: File::open(&path).unwrap(),
        block: Box::new([0; BLOCK]),
        read: Ok(10),
    };
    for done in [Done::Opened(File::open(&path)), read] {
        assert!(
            !transfer.resume(Some(done), now),
            "포기한 상대에게 계속 보낸다"
        );
    }
}

#[test]
fn a_finished_upload_waits_for_repeats_until_the_peer_is_quiet() {
    let (_reports, disk) = disk();
    let peer = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let mut transfer = transfer(&disk, peer.local_addr().unwrap(), Op::Write);
    let now = Instant::now();
    assert!(transfer.resume(Some(Done::Installed(Ok(()))), now));
    let quiet = now + SUSPECT_AFTER;
    assert_eq!(transfer.due, Some(quiet));
    assert!(transfer.expire(quiet - Duration::from_nanos(1)));
    assert!(!transfer.expire(quiet), "조용해진 뒤에도 전송을 남겼다");
}

#[test]
fn a_transfer_waiting_for_the_disk_has_no_alarm() {
    let root = ScratchDir::new();
    let (_reports, disk) = disk();
    let peer = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let mut transfer = transfer(&disk, peer.local_addr().unwrap(), Op::Write);
    let handle = Arc::new(RootHandle::open(&root).unwrap());
    let upload = TempUpload::create(handle, "boot.bin", false);
    let now = Instant::now();
    assert!(transfer.resume(Some(Done::Created(upload)), now));
    assert!(transfer.due.is_some(), "첫 블록을 기다리는 시한이 없다");
    assert!(transfer.answer(&[0, OP_DATA as u8, 0, 1, 7], now));
    assert_eq!(transfer.due, None, "지난 시한이 다시 울린다");
}

#[test]
fn an_unanswered_block_goes_out_again_after_waits_that_double() {
    let root = ScratchDir::new();
    let path = root.join("boot.bin");
    std::fs::write(&path, [1u8; 10]).unwrap();
    let (reports, disk) = disk();
    let peer = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    peer.set_read_timeout(Some(WAIT)).unwrap();
    let mut transfer = transfer(&disk, peer.local_addr().unwrap(), Op::Read);
    let mut now = Instant::now();
    assert!(transfer.resume(Some(Done::Opened(File::open(&path))), now));
    if transfer.due.is_none() {
        assert!(readable(reports.waker(), WAIT).unwrap());
        let mut ended = Vec::new();
        reports.collect(&mut ended);
        let (_, done) = ended.remove(0);
        assert!(transfer.resume(done, now));
    }
    let mut waits = Vec::new();
    loop {
        let mut packet = [0u8; 4 + BLOCK];
        let (len, _) = peer.recv_from(&mut packet).unwrap();
        assert_eq!((len, &packet[..4]), (14, &[0, OP_DATA as u8, 0, 1][..]));
        let due = transfer.due.unwrap();
        waits.push((due - now).as_secs());
        now = due;
        if !transfer.expire(now) {
            break;
        }
    }
    assert_eq!(waits, [1, 2, 4, 8]);
    assert_eq!(SUSPECT_AFTER.as_secs(), waits.iter().sum::<u64>());
}
