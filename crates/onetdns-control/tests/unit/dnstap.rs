use super::*;
use onetdns_core::test_scratch::ScratchDir;
use std::io::Read;
use std::time::{Duration, Instant};

/// Waits for the writer thread to end the stream and close the file.
fn finished(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while OPEN.lock_recover().iter().any(|(open, _)| open == path) {
        assert!(
            Instant::now() < deadline,
            "dnstap 기록 스레드가 끝나지 않았습니다"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn encode_message(
    client: SocketAddr,
    proto: DnstapProtocol,
    received: SystemTime,
    sent: SystemTime,
    response: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    Message {
        client,
        proto,
        received,
        sent,
        response,
    }
    .encode(&mut out);
    out
}

#[cfg(unix)]
#[test]
/// Frames past what the share pays for are dropped, not waited for.
fn a_stalled_reader_does_not_hold_up_queries() {
    let dir = ScratchDir::new();
    let path = dir.join("dnstap_fifo");
    let made = std::process::Command::new("mkfifo").arg(&path).status();
    assert!(
        made.is_ok_and(|status| status.success()),
        "FIFO를 만들지 못했습니다"
    );
    let reader_path = path.clone();
    let reader = std::thread::spawn(move || File::open(reader_path).unwrap());
    let budget = Arc::new(Budget::new(1 << 16));
    let writer = DnstapWriter::create_with_budget(&path, "a", &budget).unwrap();
    let mut reader = reader.join().unwrap();
    let kept = writer.with_identity("a");

    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        while writer.failures() == 0 {
            writer.log_client_response(
                "192.0.2.1:1234".parse().unwrap(),
                DnstapProtocol::Udp,
                SystemTime::UNIX_EPOCH,
                &[0u8; 512],
            );
        }
        let _ = done_tx.send(());
    });
    let stalled = done_rx.recv_timeout(Duration::from_secs(5));
    let drained = std::thread::spawn(move || io::copy(&mut reader, &mut io::sink()));
    let deadline = Instant::now() + Duration::from_secs(5);
    while budget.used() > 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    let used = budget.used();
    drop(kept);
    finished(&path);
    drained.join().unwrap().unwrap();
    stalled.expect("읽지 않는 수집기가 질의를 붙잡았습니다");
    assert_eq!(used, 0, "파일에 쓴 프레임이 몫을 돌려주지 않았습니다");
}

#[test]
fn a_second_writer_for_a_file_joins_its_stream() {
    let dir = ScratchDir::new();
    let path = dir.join("dnstap_join.fstrm");
    {
        let first = DnstapWriter::create(&path, "a").unwrap();
        let second = DnstapWriter::create(&path, "b").unwrap();
        for writer in [&first, &second] {
            writer.log_client_response(
                "192.0.2.1:1234".parse().unwrap(),
                DnstapProtocol::Udp,
                SystemTime::UNIX_EPOCH,
                b"\x00\x01response",
            );
        }
    }
    finished(&path);
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(
        frame_kinds(&bytes),
        vec![CONTROL_START, 0, 0, CONTROL_STOP],
        "같은 파일에 스트림을 하나 더 열었습니다"
    );
}

#[derive(Debug, PartialEq)]
enum Pb {
    Varint(u64),
    Fixed32(u32),
    Bytes(Vec<u8>),
}

fn pb_find(buf: &[u8], field: u32) -> Option<Pb> {
    let mut p = 0;
    while p < buf.len() {
        let (key, n) = read_varint(&buf[p..])?;
        p += n;
        let value = match key & 7 {
            0 => {
                let (v, n) = read_varint(&buf[p..])?;
                p += n;
                Pb::Varint(v)
            }
            5 => {
                let v = u32::from_le_bytes(buf.get(p..p + 4)?.try_into().ok()?);
                p += 4;
                Pb::Fixed32(v)
            }
            2 => {
                let (len, n) = read_varint(&buf[p..])?;
                p += n;
                let end = p + len as usize;
                let v = buf.get(p..end)?.to_vec();
                p = end;
                Pb::Bytes(v)
            }
            _ => return None,
        };
        if key >> 3 == u64::from(field) {
            return Some(value);
        }
    }
    None
}

fn pb_find_bytes(buf: &[u8], field: u32) -> Option<Vec<u8>> {
    match pb_find(buf, field)? {
        Pb::Bytes(v) => Some(v),
        _ => None,
    }
}

fn read_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let mut v = 0u64;
    let mut shift = 0;
    for (i, &b) in buf.iter().enumerate() {
        v |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Some((v, i + 1));
        }
        shift += 7;
    }
    None
}

#[test]
fn protobuf_message_roundtrips_response_wire() {
    let resp = b"\xAB\xCD fake dns response wire";
    // Windows keeps time in 100 ns steps.
    let received = SystemTime::UNIX_EPOCH + Duration::new(1_700_000_000, 500);
    let sent = received + Duration::from_millis(3);
    let m = encode_message(
        "203.0.113.9:5353".parse().unwrap(),
        DnstapProtocol::Udp,
        received,
        sent,
        resp,
    );

    assert_eq!(pb_find_bytes(&m, 14).as_deref(), Some(resp.as_slice()));
    assert_eq!(
        (pb_find(&m, 3), pb_find(&m, 16)),
        (Some(Pb::Varint(1)), None)
    );
    assert_eq!(
        (pb_find(&m, 8), pb_find(&m, 9)),
        (Some(Pb::Varint(1_700_000_000)), Some(Pb::Fixed32(500))),
        "query_time 이 질의가 도착한 시각이 아닙니다"
    );
    assert_eq!(
        (pb_find(&m, 12), pb_find(&m, 13)),
        (
            Some(Pb::Varint(1_700_000_000)),
            Some(Pb::Fixed32(3_000_500))
        ),
        "response_time 이 응답을 보낸 시각이 아닙니다"
    );

    assert_eq!(pb_find_bytes(&m, 4), Some(vec![203, 0, 113, 9]));

    let message = Message {
        client: "203.0.113.9:5353".parse().unwrap(),
        proto: DnstapProtocol::Udp,
        received,
        sent,
        response: resp,
    };
    let dt = &framed(b"id", &message)[4..];
    let inner = pb_find_bytes(dt, 14).unwrap();
    assert_eq!(inner, m);
    assert_eq!(
        (pb_find_bytes(dt, 1), pb_find_bytes(dt, 2), pb_find(dt, 15)),
        (
            Some(b"id".to_vec()),
            Some(b"OnetDNS".to_vec()),
            Some(Pb::Varint(1))
        )
    );
    let anonymous = &framed(b"", &message)[4..];
    assert_eq!(
        pb_find(anonymous, 1),
        None,
        "빈 identity 를 필드로 남겼습니다"
    );
}

/// `message` in a frame, checked against the length the frame counted for itself.
fn framed(identity: &[u8], message: &Message) -> Vec<u8> {
    let frame = Frame::new(identity, b"OnetDNS", message);
    let mut bytes = Vec::new();
    frame.write(&mut bytes);
    assert_eq!(bytes.len(), frame.len(), "센 길이와 쓴 길이가 다릅니다");
    let stated = u32::from_be_bytes(bytes[..4].try_into().unwrap());
    assert_eq!(stated as usize, bytes.len() - 4);
    bytes
}

#[test]
/// The lengths a frame states match the bytes it writes, at every length width.
fn a_frame_states_the_lengths_it_writes() {
    let client = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 443));
    for size in [0, 1, 127, 128, 16_383, 16_384, u16::MAX as usize] {
        let response = vec![0xA5; size];
        let message = Message {
            client,
            proto: DnstapProtocol::Doh3,
            received: SystemTime::now(),
            sent: SystemTime::now(),
            response: &response,
        };
        let bytes = framed(b"id", &message);
        let inner = pb_find_bytes(&bytes[4..], 14).unwrap();
        assert_eq!(pb_find_bytes(&inner, 14), Some(response), "{size}");
    }
}

#[test]
/// Once its slot has room, a query's frame is encoded straight into it: nothing is allocated.
fn a_frame_takes_no_allocation_once_its_slot_has_room() {
    let message = Message {
        client: "192.0.2.1:1234".parse().unwrap(),
        proto: DnstapProtocol::Udp,
        received: SystemTime::UNIX_EPOCH,
        sent: SystemTime::UNIX_EPOCH,
        response: &[0; 512],
    };
    let frame = Frame::new(b"id", b"OnetDNS", &message);
    let share = Share::new(Arc::new(Budget::new(1 << 20)));
    let mut frames = Frames::default();
    assert_eq!(frames.push(&frame, &share), Ok(true));
    for _ in 0..2 {
        assert_eq!(frames.push(&frame, &share), Ok(false));
    }
    assert_eq!(frames.bytes.capacity(), 4 * frame.len());
    assert_eq!(share.held(), frames.held);
    let peak = onetdns_core::test_alloc::peak(|| {
        frames.push(&Frame::new(b"id", b"OnetDNS", &message), &share)
    });
    assert_eq!(peak, 0, "자리가 있는 슬롯에 프레임을 넣으며 할당했습니다");
    assert_eq!(frames.count, 4);
}

#[test]
/// A busy slot keeps the emptied buffer; an idle one frees both.
fn a_slot_keeps_its_buffers_only_while_queries_come() {
    let message = Message {
        client: "192.0.2.1:1234".parse().unwrap(),
        proto: DnstapProtocol::Udp,
        received: SystemTime::UNIX_EPOCH,
        sent: SystemTime::UNIX_EPOCH,
        response: &[0; 512],
    };
    let frame = Frame::new(b"id", b"OnetDNS", &message);
    let budget = Arc::new(Budget::new(1 << 20));
    let share = Share::new(budget.clone());
    let slot = Slot::default();
    let push = |frames: usize| {
        for _ in 0..frames {
            slot.0.lock_recover().push(&frame, &share).unwrap();
        }
    };
    let capacity = |slot: &Slot| {
        let frames = slot.0.lock_recover();
        (frames.bytes.capacity(), frames.spare.capacity())
    };
    push(1);
    let (taken, count) = slot.take().unwrap();
    assert_eq!((taken.len(), count), (frame.len(), 1));
    push(1);
    assert_eq!(
        share.held(),
        taken.capacity() + capacity(&slot).0,
        "기록 스레드가 쓰는 버퍼를 몫이 치르지 않습니다"
    );
    let held = share.held();
    slot.give_back(taken, &share);
    assert_eq!(share.held(), held, "비운 버퍼를 슬롯이 돌려받지 않았습니다");
    assert_eq!(capacity(&slot).1, frame.len());

    // A burst grows a buffer to four frames; once the queries fill one a cycle, it goes.
    push(3);
    let (burst, _) = slot.take().unwrap();
    assert_eq!(burst.capacity(), 4 * frame.len());
    push(1);
    slot.give_back(burst, &share);
    for _ in 0..2 {
        let (taken, _) = slot.take().unwrap();
        push(1);
        slot.give_back(taken, &share);
    }
    let (bytes, spare) = capacity(&slot);
    assert!(
        bytes.max(spare) < 4 * frame.len(),
        "몰릴 때 키운 버퍼를 계속 쥡니다"
    );
    assert_eq!(share.held(), bytes + spare);

    let (taken, _) = slot.take().unwrap();
    slot.give_back(taken, &share);
    assert_eq!(budget.used(), 0, "쉬는 슬롯이 버퍼를 놓지 않았습니다");
    assert!(slot.take().is_none());
}

#[test]
/// A frame the stream's share cannot pay for is dropped and counted, never waited for.
fn a_frame_the_share_cannot_pay_for_is_dropped_and_counted() {
    let dir = ScratchDir::new();
    let path = dir.join("dnstap_poor.fstrm");
    let budget = Arc::new(Budget::new(64));
    let writer = DnstapWriter::create_with_budget(&path, "a", &budget).unwrap();
    for _ in 0..3 {
        writer.log_client_response(
            "192.0.2.1:1234".parse().unwrap(),
            DnstapProtocol::Udp,
            SystemTime::UNIX_EPOCH,
            &[0; 512],
        );
    }
    assert_eq!((writer.failures(), budget.used()), (3, 0));
    drop(writer);
    finished(&path);
}

#[test]
/// A frame put into an empty slot wakes the writer.
fn a_frame_wakes_the_sleeping_writer() {
    let dir = ScratchDir::new();
    let path = dir.join("dnstap_wake.fstrm");
    let writer = DnstapWriter::create(&path, "a").unwrap();
    let started = std::fs::metadata(&path).unwrap().len();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !writer.stream.queue.idle.load(Ordering::SeqCst) {
        assert!(Instant::now() < deadline, "기록 스레드가 잠들지 않았습니다");
        std::thread::sleep(Duration::from_millis(1));
    }
    writer.log_client_response(
        "192.0.2.1:1234".parse().unwrap(),
        DnstapProtocol::Udp,
        SystemTime::UNIX_EPOCH,
        b"\x00\x01response",
    );
    while std::fs::metadata(&path).unwrap().len() == started {
        assert!(
            Instant::now() < deadline,
            "잠든 기록 스레드가 깨지 않았습니다"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    drop(writer);
    finished(&path);
}

#[test]
fn each_transport_keeps_its_dnstap_protocol() {
    let ip: std::net::Ipv6Addr = "2001:db8::9".parse().unwrap();
    let client = SocketAddr::from((ip, 443));
    let fields = |proto| {
        let m = encode_message(client, proto, SystemTime::now(), SystemTime::now(), b"");
        (pb_find(&m, 3), pb_find(&m, 16))
    };
    assert_eq!(
        fields(DnstapProtocol::Doh3),
        (Some(Pb::Varint(4)), Some(Pb::Varint(3))),
        "DoH3 가 HTTP/3 위의 DoH 로 남지 않았습니다"
    );
    assert_eq!(fields(DnstapProtocol::Doh), (Some(Pb::Varint(4)), None));
    assert_eq!(
        fields(DnstapProtocol::DnscryptTcp),
        (Some(Pb::Varint(6)), None),
        "TCP 로 온 DNSCrypt 가 DNSCryptTCP 로 남지 않았습니다"
    );

    let m = encode_message(
        client,
        DnstapProtocol::Tcp,
        SystemTime::now(),
        SystemTime::now(),
        b"",
    );
    assert_eq!(
        (pb_find(&m, 2), pb_find_bytes(&m, 4)),
        (Some(Pb::Varint(2)), Some(ip.octets().to_vec()))
    );
}

#[test]
fn file_has_framestreams_start_and_data() {
    let dir = ScratchDir::new();
    let path = dir.join("dnstap_test.fstrm");
    {
        let w = DnstapWriter::create(&path, "test-id").unwrap();
        w.log_client_response(
            "192.0.2.1:1234".parse().unwrap(),
            DnstapProtocol::Udp,
            SystemTime::UNIX_EPOCH,
            b"\x00\x01response",
        );
    }
    finished(&path);

    let mut bytes = Vec::new();
    File::open(&path).unwrap().read_to_end(&mut bytes).unwrap();

    assert_eq!(&bytes[0..4], &[0, 0, 0, 0], "escape");
    let ctrl_len = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    let ctrl = &bytes[8..8 + ctrl_len];
    assert_eq!(&ctrl[0..4], &[0, 0, 0, 2], "단방향 스트림은 START 로 연다");

    assert!(
        ctrl.windows(CONTENT_TYPE.len()).any(|w| w == CONTENT_TYPE),
        "content-type in START frame"
    );

    let mut p = 8 + ctrl_len;
    let dlen = u32::from_be_bytes([bytes[p], bytes[p + 1], bytes[p + 2], bytes[p + 3]]) as usize;
    assert!(dlen > 0, "data frame 길이 > 0");
    p += 4;
    let dnstap = &bytes[p..p + dlen];
    let inner = pb_find_bytes(dnstap, 14).expect("Dnstap.message");
    assert_eq!(
        pb_find_bytes(&inner, 14).as_deref(),
        Some(b"\x00\x01response".as_slice())
    );
}

/// Splits a file into frames: control frames as their type, data frames as 0.
fn frame_kinds(bytes: &[u8]) -> Vec<u32> {
    let word = |at: usize| u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap());
    let mut kinds = Vec::new();
    let mut p = 0;
    while p < bytes.len() {
        let len = word(p) as usize;
        if len == 0 {
            let ctrl_len = word(p + 4) as usize;
            kinds.push(word(p + 8));
            p += 8 + ctrl_len;
        } else {
            kinds.push(0);
            p += 4 + len;
        }
    }
    kinds
}

#[test]
// A second stream on the file would put its stop frame in the middle of the first.
fn identity_change_keeps_one_stream() {
    let dir = ScratchDir::new();
    let path = dir.join("dnstap_identity.fstrm");
    {
        let first = DnstapWriter::create(&path, "a").unwrap();
        let second = first.with_identity("b");
        drop(first);
        second.log_client_response(
            "192.0.2.1:1234".parse().unwrap(),
            DnstapProtocol::Udp,
            SystemTime::UNIX_EPOCH,
            b"\x00\x01response",
        );
    }
    finished(&path);
    let mut bytes = Vec::new();
    File::open(&path).unwrap().read_to_end(&mut bytes).unwrap();
    assert_eq!(frame_kinds(&bytes), vec![CONTROL_START, 0, CONTROL_STOP]);
}

#[cfg(windows)]
#[test]
fn a_new_dnstap_file_is_readable_only_by_the_owner_on_windows() {
    let dir = ScratchDir::new();
    let path = dir.join("dnstap_acl.fstrm");
    drop(DnstapWriter::create(&path, "a").unwrap());
    finished(&path);
    let rules = onetdns_core::fs::access_rules(&path).unwrap();
    let expected = onetdns_core::fs::private_rules(&path).unwrap();
    assert_eq!(rules, expected);
}
