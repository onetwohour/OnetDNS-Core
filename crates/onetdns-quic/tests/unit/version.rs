use super::*;

const V2: u32 = 0x6b33_43cf;
const RESERVED: u32 = 0x1a2a_3a4a;
const CLIENT: &[u8] = b"CLIENTID";
const SERVER: &[u8] = b"INITDCID";

fn packet(first: u8, version: u32, dcid: &[u8], scid: &[u8], rest: &[u8]) -> Vec<u8> {
    let lengths = [dcid, scid].map(|id| [id.len() as u8]);
    let fields = [
        &[first],
        &version.to_be_bytes()[..],
        &lengths[0],
        dcid,
        &lengths[1],
        scid,
        rest,
    ];
    fields.concat()
}

#[test]
fn a_client_of_another_version_is_told_ours() {
    for (first, version, dcid, scid) in [
        (0xd3, V2, 8, 5),
        (0xc0, RESERVED, 20, 0),
        (0x80, 2, 0, 20),
        (0xff, u32::MAX, 255, 255),
    ] {
        let (dcid, scid) = (vec![0xd1; dcid], vec![0x5c; scid]);
        let mut datagram = packet(first, version, &dcid, &scid, b"");
        datagram.resize(1200, 0x5a);
        let mut told = b"an earlier reply".to_vec();
        assert_eq!(negotiate(&datagram, &mut told), Some(version));
        assert_eq!(told, packet(0xc0, 0, &scid, &dcid, &[0, 0, 0, 1]));
    }
}

#[test]
fn no_other_datagram_draws_a_version_negotiation() {
    for (why, first, version, len) in [
        ("버전 1", 0xc0, 1, 1200),
        ("버전 협상", 0xc0, 0, 1200),
        ("짧은 헤더", 0x7f, V2, 1200),
        ("연결을 열 수 없는 길이", 0xc0, V2, 1199),
        ("식별자가 잘림", 0xc0, V2, 20),
        ("버전이 잘림", 0xc0, V2, 4),
        ("빈 데이터그램", 0xc0, V2, 0),
    ] {
        let mut datagram = packet(first, version, SERVER, CLIENT, &[0; 1200]);
        datagram.truncate(len);
        let mut told = b"an earlier reply".to_vec();
        assert_eq!(negotiate(&datagram, &mut told), None, "{why}");
        assert_eq!(told, b"an earlier reply", "{why}");
    }
}

#[test]
fn only_the_server_asked_refuses_and_only_without_our_version() {
    let list = |versions: &[u32]| versions.iter().flat_map(|v| v.to_be_bytes()).collect();
    let others: Vec<u8> = list(&[RESERVED, V2]);
    for first in [0x80, 0xc0, 0xff] {
        let refusal = packet(first, 0, CLIENT, SERVER, &others);
        assert!(refuses(&refusal, CLIENT, SERVER));
    }
    let with_ours: Vec<u8> = list(&[V2, 1]);
    for (why, packet) in [
        (
            "버전 1 을 지원함",
            packet(0xc0, 0, CLIENT, SERVER, &with_ours),
        ),
        ("목록이 빔", packet(0xc0, 0, CLIENT, SERVER, b"")),
        ("목록이 잘림", packet(0xc0, 0, CLIENT, SERVER, &others[..7])),
        ("버전 협상이 아님", packet(0xc0, 1, CLIENT, SERVER, &others)),
        ("짧은 헤더", packet(0x40, 0, CLIENT, SERVER, &others)),
        (
            "다른 클라이언트에 보냄",
            packet(0xc0, 0, b"OTHER_ID", SERVER, &others),
        ),
        (
            "다른 서버가 보냄",
            packet(0xc0, 0, CLIENT, b"OTHER_ID", &others),
        ),
        (
            "식별자가 잘림",
            packet(0xc0, 0, CLIENT, b"", b"")[..14].to_vec(),
        ),
    ] {
        assert!(!refuses(&packet, CLIENT, SERVER), "{why}");
    }
}
