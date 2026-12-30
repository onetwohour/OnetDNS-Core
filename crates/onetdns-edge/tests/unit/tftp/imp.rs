use super::*;
use onetdns_core::test_scratch::ScratchDir;
use std::io::{Read, Write};

#[test]
fn parse_rrq_and_wrq() {
    let mut rrq = vec![0, OP_RRQ as u8];
    rrq.extend_from_slice(b"boot.bin\0octet\0");
    assert_eq!(parse_request(&rrq).unwrap(), (Op::Read, "boot.bin".into()));

    let wrq = vec![0, OP_WRQ as u8, b'x', 0, b'o', b'c', b't', b'e', b't', 0];
    assert_eq!(parse_request(&wrq).unwrap(), (Op::Write, "x".into()));
    assert!(parse_request(b"\0\x01x\0netascii\0").is_err());
    assert!(parse_request(b"\0\x01x\0").is_err());

    let bad = vec![0, 9u8, b'x', 0];
    assert!(parse_request(&bad).is_err());
}

#[test]
fn only_loopback_and_listed_sources_are_served() {
    let lan: Vec<IpNet> = vec!["192.168.1.0/24".parse().unwrap()];
    for (source, nets, allowed) in [
        ("127.0.0.1", &[][..], true),
        ("::1", &[][..], true),
        ("192.168.1.20", &[][..], false),
        ("192.168.1.20", &lan[..], true),
        ("::ffff:192.168.1.20", &lan[..], true),
        ("192.168.2.20", &lan[..], false),
        ("2001:db8::20", &lan[..], false),
    ] {
        assert_eq!(
            source_allowed(source.parse().unwrap(), nets),
            allowed,
            "{source} in {nets:?}"
        );
    }
}

#[test]
fn error_packets_end_with_nul() {
    let e = error_packet(1, "파일을 찾을 수 없습니다");
    assert_eq!(&e[..4], &[0, OP_ERROR as u8, 0, 1]);
    assert_eq!(e.last(), Some(&0u8));
}

/// A server on a loopback port, stopped and joined on drop.
struct Running {
    addr: SocketAddr,
    server: Arc<Server>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Running {
    fn reads(&self) -> &Disk {
        &self.server.reads
    }

    fn uploads(&self) -> &Disk {
        self.server.uploads.as_ref().unwrap()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.server.waker().wake();
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
    }
}

fn writable(server: &mut Server) {
    server.uploads = Some(Disk::start("tftp-upload", server.waker.clone()).unwrap());
}

fn serve(root: &Path, configure: impl FnOnce(&mut Server)) -> Running {
    let listen = "127.0.0.1:0".parse().unwrap();
    let mut server = Server::open(root, listen, Vec::new(), false, Vec::new(), false).unwrap();
    configure(&mut server);
    let server = Arc::new(server);
    let addr = server.sock.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (serving, running) = (server.clone(), stop.clone());
    let thread = std::thread::spawn(move || serving.run(&running));
    Running {
        addr,
        server,
        stop,
        thread: Some(thread),
    }
}

fn peer() -> UdpSocket {
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    sock
}

fn request(op: u16, name: &str) -> Vec<u8> {
    [&op.to_be_bytes(), name.as_bytes(), b"\0octet\0"].concat()
}

fn packet(op: u16, number: u16, payload: &[u8]) -> Vec<u8> {
    [&op.to_be_bytes(), &number.to_be_bytes(), payload].concat()
}

/// The opcode, number and rest of the next packet, and where it came from.
fn receive(sock: &UdpSocket) -> Option<(u16, u16, Vec<u8>, SocketAddr)> {
    let mut buf = [0u8; 1024];
    let (len, from) = sock.recv_from(&mut buf).ok()?;
    let op = u16::from_be_bytes([buf[0], buf[1]]);
    let number = u16::from_be_bytes([buf[2], buf[3]]);
    Some((op, number, buf[4..len].to_vec(), from))
}

fn header(sock: &UdpSocket) -> Option<(u16, u16)> {
    receive(sock).map(|(op, number, ..)| (op, number))
}

#[test]
/// Each block waits for the ACK of the one before, a short block ends the file, and an empty
/// one ends a file whose size is a multiple of the block.
fn a_file_goes_out_block_by_block_from_its_own_port() {
    let root = ScratchDir::new();
    let odd: Vec<u8> = (0..1200u32).map(|i| i as u8).collect();
    let even = vec![7u8; 2 * BLOCK];
    std::fs::write(root.join("odd.bin"), &odd).unwrap();
    std::fs::write(root.join("even.bin"), &even).unwrap();
    let server = serve(&root, |_| {});
    let client = peer();
    for (name, expected) in [("odd.bin", odd), ("even.bin", even)] {
        client.send_to(&request(OP_RRQ, name), server.addr).unwrap();
        let mut received = Vec::new();
        for block in 1.. {
            let (op, number, data, from) = receive(&client).expect("다음 블록이 오지 않았다");
            assert_eq!((op, number), (OP_DATA, block));
            assert_ne!(from, server.addr, "전송은 자기 포트에서 보낸다");
            received.extend_from_slice(&data);
            client.send_to(&packet(OP_ACK, block, b""), from).unwrap();
            if data.len() < BLOCK {
                break;
            }
        }
        assert_eq!(received, expected, "{name}");
    }
}

#[test]
/// A late ACK brings the block again, without waiting on the disk; a repeated ACK does not, or
/// every later block would go out twice.
fn a_late_ack_brings_the_block_again_and_a_repeated_one_does_not() {
    let root = ScratchDir::new();
    std::fs::write(root.join("boot.bin"), vec![1u8; 3 * BLOCK]).unwrap();
    let server = serve(&root, |_| {});
    let client = peer();
    client
        .send_to(&request(OP_RRQ, "boot.bin"), server.addr)
        .unwrap();
    let (_, first, _, from) = receive(&client).unwrap();
    assert_eq!(first, 1);
    let release = server.reads().hold();
    assert_eq!(
        header(&client),
        Some((OP_DATA, 1)),
        "디스크 스레드가 바쁜 동안 늦은 ACK 의 블록을 다시 보내지 않았다"
    );
    drop(release);
    let ack = packet(OP_ACK, 1, b"");
    client.send_to(&ack, from).unwrap();
    client.send_to(&ack, from).unwrap();
    assert_eq!(header(&client), Some((OP_DATA, 2)));
    client
        .set_read_timeout(Some(transfer::RETRANSMIT / 2))
        .unwrap();
    assert_eq!(header(&client), None, "되풀이한 ACK 에 블록을 또 보냈다");
}

/// Whether the kernel reads `file` from the page cache without waiting on the disk. glibc
/// answers apart from the code under test; elsewhere the code under test answers.
fn reads_without_waiting(file: &File) -> bool {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        use std::os::fd::AsRawFd;
        let mut byte = [0u8; 1];
        let iov = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: 1,
        };
        // SAFETY: the one iovec covers `byte`, which outlives the call.
        unsafe { libc::preadv2(file.as_raw_fd(), &iov, 1, 0, libc::RWF_NOWAIT) == 1 }
    }
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    transfer::read_cached(file, &mut [0; 1], 0).is_ok()
}

#[test]
/// A block the page cache holds goes out while the disk thread is busy, where the kernel can
/// read without waiting on the disk; elsewhere it waits for the disk thread.
fn a_cached_block_goes_out_while_the_disk_is_busy() {
    let root = ScratchDir::new();
    let path = root.join("boot.bin");
    std::fs::write(&path, vec![5u8; BLOCK + 10]).unwrap();
    let in_place = reads_without_waiting(&File::open(&path).unwrap());
    let server = serve(&root, |_| {});
    let client = peer();
    client
        .send_to(&request(OP_RRQ, "boot.bin"), server.addr)
        .unwrap();
    let (_, _, _, from) = receive(&client).unwrap();
    let release = server.reads().hold();
    client.send_to(&packet(OP_ACK, 1, b""), from).unwrap();
    if !in_place {
        client
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        assert_eq!(
            header(&client),
            None,
            "캐시를 바로 읽을 수 없는데 디스크 스레드를 거치지 않았다"
        );
        drop(release);
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
    }
    let next = receive(&client).map(|(op, number, data, _)| (op, number, data.len()));
    assert_eq!(
        next,
        Some((OP_DATA, 2, 10)),
        "캐시에 있는 블록이 디스크 스레드를 기다렸다"
    );
}

#[test]
/// The upload takes its name only once complete, and a repeated block gets its ACK again.
fn an_upload_lands_whole_under_its_name() {
    let root = ScratchDir::new();
    let server = serve(&root, writable);
    let client = peer();
    client
        .send_to(&request(OP_WRQ, "up.bin"), server.addr)
        .unwrap();
    let (op, number, _, from) = receive(&client).unwrap();
    assert_eq!((op, number), (OP_ACK, 0));
    let first = packet(OP_DATA, 1, &[3u8; BLOCK]);
    client.send_to(&first, from).unwrap();
    assert_eq!(header(&client), Some((OP_ACK, 1)));
    client.send_to(&first, from).unwrap();
    assert_eq!(
        header(&client),
        Some((OP_ACK, 1)),
        "되풀이한 블록에 ACK 가 없다"
    );
    assert!(
        !root.join("up.bin").exists(),
        "끝나지 않은 업로드가 제 이름으로 보였다"
    );
    client.send_to(&packet(OP_DATA, 2, b"end"), from).unwrap();
    assert_eq!(header(&client), Some((OP_ACK, 2)));
    let written = std::fs::read(root.join("up.bin")).unwrap();
    assert_eq!(written, [&[3u8; BLOCK][..], b"end"].concat());
}

#[test]
/// A request past the limit is refused, and the transfers within it all move on the one thread.
fn transfers_share_the_server_thread_up_to_the_limit() {
    let root = ScratchDir::new();
    std::fs::write(root.join("boot.bin"), vec![9u8; BLOCK + 100]).unwrap();
    let server = serve(&root, |server| server.limit = 3);
    let clients: Vec<UdpSocket> = (0..4).map(|_| peer()).collect();
    let mut ports = Vec::new();
    for client in &clients[..3] {
        client
            .send_to(&request(OP_RRQ, "boot.bin"), server.addr)
            .unwrap();
        let (op, number, _, from) = receive(client).unwrap();
        assert_eq!((op, number), (OP_DATA, 1));
        ports.push(from);
    }
    clients[3]
        .send_to(&request(OP_RRQ, "boot.bin"), server.addr)
        .unwrap();
    let (op, code, message, from) = receive(&clients[3]).unwrap();
    assert_eq!((op, code, from), (OP_ERROR, 0, server.addr));
    assert!(message.starts_with(b"Server busy"));
    for (client, port) in clients.iter().zip(&ports).rev() {
        client.send_to(&packet(OP_ACK, 1, b""), *port).unwrap();
        let (op, number, data, _) = receive(client).unwrap();
        assert_eq!((op, number, data.len()), (OP_DATA, 2, 100));
    }
}

#[test]
/// Stopping the server ends its transfers, and an unfinished upload leaves nothing behind.
fn stopping_leaves_no_partial_upload() {
    let root = ScratchDir::new();
    let server = serve(&root, writable);
    let client = peer();
    client
        .send_to(&request(OP_WRQ, "up.bin"), server.addr)
        .unwrap();
    let (_, _, _, from) = receive(&client).unwrap();
    client
        .send_to(&packet(OP_DATA, 1, &[3u8; BLOCK]), from)
        .unwrap();
    assert_eq!(header(&client), Some((OP_ACK, 1)));
    assert_eq!(std::fs::read_dir(&*root).unwrap().count(), 1);
    drop(server);
    assert_eq!(std::fs::read_dir(&*root).unwrap().count(), 0);
}

#[test]
/// An install that takes long holds up no other transfer, and the last ACK goes out only once
/// the upload is in place.
fn a_slow_install_holds_up_no_other_transfer() {
    let root = ScratchDir::new();
    std::fs::write(root.join("boot.bin"), [9u8; 100]).unwrap();
    let server = serve(&root, writable);
    let uploader = peer();
    uploader
        .send_to(&request(OP_WRQ, "up.bin"), server.addr)
        .unwrap();
    let (_, _, _, from) = receive(&uploader).unwrap();
    let release = server.uploads().hold();
    uploader.send_to(&packet(OP_DATA, 1, b"end"), from).unwrap();
    let reader = peer();
    reader
        .send_to(&request(OP_RRQ, "boot.bin"), server.addr)
        .unwrap();
    assert_eq!(
        header(&reader),
        Some((OP_DATA, 1)),
        "옮기는 동안 다른 전송이 멈췄다"
    );
    uploader.set_nonblocking(true).unwrap();
    assert_eq!(header(&uploader), None, "옮기기 전에 마지막 ACK 를 보냈다");
    assert!(!root.join("up.bin").exists());
    uploader.set_nonblocking(false).unwrap();
    drop(release);
    assert_eq!(header(&uploader), Some((OP_ACK, 1)));
    assert_eq!(std::fs::read(root.join("up.bin")).unwrap(), b"end");
}

#[test]
/// A transfer keeps its slot while its disk job is held up, even once the peer gives up, so
/// the transfer limit also bounds the jobs queued. Once the job is done it sends nothing more,
/// and an upload it held leaves no file behind.
fn a_transfer_holds_its_slot_until_its_disk_job_is_done() {
    let root = ScratchDir::new();
    std::fs::write(root.join("boot.bin"), [9u8; 100]).unwrap();
    let server = serve(&root, |server| {
        writable(server);
        server.limit = 2;
    });
    let uploader = peer();
    uploader
        .send_to(&request(OP_WRQ, "up.bin"), server.addr)
        .unwrap();
    let (_, _, _, from) = receive(&uploader).unwrap();
    let release = server.uploads().hold();
    uploader
        .send_to(&packet(OP_DATA, 1, &[3u8; BLOCK]), from)
        .unwrap();
    uploader.send_to(&packet(OP_ERROR, 0, b"\0"), from).unwrap();
    let reader = peer();
    reader
        .send_to(&request(OP_RRQ, "boot.bin"), server.addr)
        .unwrap();
    assert_eq!(header(&reader), Some((OP_DATA, 1)));
    let third = peer();
    third
        .send_to(&request(OP_RRQ, "boot.bin"), server.addr)
        .unwrap();
    assert_eq!(
        header(&third),
        Some((OP_ERROR, 0)),
        "디스크 일을 기다리는 전송이 자리를 내줬다"
    );
    drop(release);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        third
            .send_to(&request(OP_RRQ, "boot.bin"), server.addr)
            .unwrap();
        match header(&third) {
            Some((OP_DATA, 1)) => break,
            Some((OP_ERROR, 0)) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            other => panic!("디스크 일을 마친 전송이 자리를 비우지 않았다: {other:?}"),
        }
    }
    let left = std::fs::read_dir(&*root).unwrap().count();
    assert_eq!(left, 1, "상대가 포기한 업로드의 임시 파일이 남았다");
    uploader.set_nonblocking(true).unwrap();
    assert_eq!(header(&uploader), None, "포기한 상대에게 ACK 를 보냈다");
}

#[test]
/// Boots take the whole limit while nothing uploads, and uploads take at most half of it, so
/// uploads held up by their disk leave boots the rest.
fn held_up_uploads_leave_boots_the_rest() {
    let root = ScratchDir::new();
    std::fs::write(root.join("boot.bin"), [9u8; 100]).unwrap();
    let server = serve(&root, |server| {
        writable(server);
        server.limit = 2;
    });
    let readers = [peer(), peer()];
    let mut ports = Vec::new();
    for reader in &readers {
        reader
            .send_to(&request(OP_RRQ, "boot.bin"), server.addr)
            .unwrap();
        let (op, number, _, from) = receive(reader).unwrap();
        assert_eq!(
            (op, number),
            (OP_DATA, 1),
            "업로드가 없는데 부팅이 한도를 다 쓰지 못했다"
        );
        ports.push(from);
    }
    for (reader, port) in readers.iter().zip(ports) {
        reader.send_to(&packet(OP_ACK, 1, b""), port).unwrap();
    }

    let _held = server.uploads().hold();
    let (first, second) = (peer(), peer());
    first
        .send_to(&request(OP_WRQ, "one.bin"), server.addr)
        .unwrap();
    second
        .send_to(&request(OP_WRQ, "two.bin"), server.addr)
        .unwrap();
    assert_eq!(
        header(&second),
        Some((OP_ERROR, 0)),
        "업로드가 한도의 절반을 넘게 차지했다"
    );
    let reader = peer();
    reader
        .send_to(&request(OP_RRQ, "boot.bin"), server.addr)
        .unwrap();
    assert_eq!(
        header(&reader),
        Some((OP_DATA, 1)),
        "막힌 업로드가 부팅의 자리를 차지했다"
    );
}

#[test]
/// A FIFO under the name asked for is refused at once, so it holds up no boot after it.
fn a_fifo_holds_up_no_boot() {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;

    let root = ScratchDir::new();
    std::fs::write(root.join("boot.bin"), [9u8; 100]).unwrap();
    let fifo = root.join("pipe");
    let path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: mkfifo reads only the NUL-terminated path, which outlives the call.
    let made = unsafe { libc::mkfifo(path.as_ptr(), 0o600) };
    assert_eq!(made, 0, "{}", std::io::Error::last_os_error());
    let server = serve(&root, |_| {});
    let client = peer();
    client
        .send_to(&request(OP_RRQ, "pipe"), server.addr)
        .unwrap();
    let answer = header(&client);
    // A writer frees a disk thread held in open, so a failure here ends instead of hanging.
    let _writer = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&fifo);
    assert_eq!(
        answer,
        Some((OP_ERROR, 1)),
        "FIFO 를 여는 데서 디스크 스레드가 멈췄다"
    );
    client
        .send_to(&request(OP_RRQ, "boot.bin"), server.addr)
        .unwrap();
    assert_eq!(header(&client), Some((OP_DATA, 1)));
}

#[test]
fn dirfd_pins_root_against_ancestor_replacement() {
    let dir = ScratchDir::new();
    use std::os::unix::fs::symlink;

    let base = dir.join("tftp-dirfd");
    let root = base.join("root");
    let pinned = base.join("pinned");
    let outside = base.join("outside");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(root.join("inside.bin"), b"inside").unwrap();
    std::fs::write(outside.join("secret.bin"), b"outside").unwrap();

    let handle = Arc::new(RootHandle::open(&root).unwrap());
    std::fs::rename(&root, &pinned).unwrap();
    symlink(&outside, &root).unwrap();

    assert!(handle.open_read("secret.bin").is_err());
    let mut inside = String::new();
    handle
        .open_read("inside.bin")
        .unwrap()
        .read_to_string(&mut inside)
        .unwrap();
    assert_eq!(inside, "inside");

    let mut upload = TempUpload::create(handle, "written.bin", false).unwrap();
    upload.file_mut().unwrap().write_all(b"pinned").unwrap();
    upload.commit().unwrap();
    assert_eq!(
        std::fs::read(pinned.join("written.bin")).unwrap(),
        b"pinned"
    );
    assert!(!outside.join("written.bin").exists());
}

#[test]
fn overwrite_gate_blocks_existing_file_unless_allowed() {
    let base = ScratchDir::new();
    std::fs::write(base.join("existing.bin"), b"original").unwrap();

    let handle = Arc::new(RootHandle::open(&base).unwrap());

    let denied = TempUpload::create(handle.clone(), "existing.bin", false);
    assert_eq!(
        denied.err().map(|e| e.kind()),
        Some(std::io::ErrorKind::AlreadyExists),
        "덮어쓰기 비활성 시 기존 파일은 거부되어야"
    );
    assert_eq!(
        std::fs::read(base.join("existing.bin")).unwrap(),
        b"original"
    );

    let mut upload = TempUpload::create(handle, "existing.bin", true).unwrap();
    upload.file_mut().unwrap().write_all(b"replaced").unwrap();
    upload.commit().unwrap();
    assert_eq!(
        std::fs::read(base.join("existing.bin")).unwrap(),
        b"replaced"
    );
}

#[test]
fn concurrent_commit_no_overwrite_only_one_wins() {
    let base = ScratchDir::new();
    let handle = Arc::new(RootHandle::open(&base).unwrap());

    let mut a = TempUpload::create(handle.clone(), "race.bin", false).unwrap();
    let mut b = TempUpload::create(handle.clone(), "race.bin", false).unwrap();
    a.file_mut().unwrap().write_all(b"aaaa").unwrap();
    b.file_mut().unwrap().write_all(b"bbbb").unwrap();

    let ta = std::thread::spawn(move || a.commit());
    let tb = std::thread::spawn(move || b.commit());
    let ra = ta.join().unwrap();
    let rb = tb.join().unwrap();

    let oks = [ra.is_ok(), rb.is_ok()].into_iter().filter(|x| *x).count();
    assert_eq!(oks, 1, "덮어쓰기 금지 동시 커밋은 하나만 성공");
    let err = ra
        .err()
        .unwrap_or_else(|| rb.expect_err("성공은 하나뿐이므로 나머지는 반드시 실패"));
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
}

mod fuzz {
    use super::super::*;

    #[test]
    fn request_parsing_never_panics_on_malformed_bytes() {
        use onetdns_core::fuzz::{havoc, Rng};

        let mut seed = vec![0u8, 1];

        seed.extend_from_slice(b"pxelinux.0\0octet\0blksize\x001468\0tsize\x000\0");
        let mut rng = Rng::new(0x7F7F_0BAD_5EED_4321);
        for index in 0..20_000u32 {
            let bytes = if index % 3 == 0 {
                rng.rand_bytes(200)
            } else {
                havoc(&mut rng, &seed)
            };
            let _ = parse_request(&bytes);
        }
    }
}
