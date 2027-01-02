use super::*;

use crate::raft::Msg;
use crate::transport::encode_msg;
use crate::transport::testing::{peer, seed, TEST_VERSION};

const SECRET: [u8; 32] = [7; 32];

const NEXT_SEED: [u8; 32] = [0x99; 32];

fn keys(id: NodeId, members: &[NodeId]) -> FrameKeys {
    FrameKeys::new(id, &SECRET, &seed(id), None, &others(id, members)).unwrap()
}

fn others(id: NodeId, members: &[NodeId]) -> HashMap<NodeId, Peer> {
    members
        .iter()
        .filter(|member| **member != id)
        .map(|&member| (member, peer(member, "127.0.0.1:1".parse().unwrap())))
        .collect()
}

fn sealer(keys: FrameKeys) -> FrameSealer {
    FrameSealer::new(Arc::new(keys), TEST_VERSION, 77).unwrap()
}

fn opens(keys: &FrameKeys, mut framed: &[u8]) -> Result<(NodeId, String, Vec<u8>), Unopened> {
    let mut buffer = Vec::new();
    let frame = keys.read(&mut framed, &mut buffer)?;
    Ok((frame.from, frame.version.into(), frame.message.into()))
}

#[test]
fn raft_frame_encrypts_and_authenticates_payload() {
    let message = encode_msg(&Msg::RequestVoteResp {
        term: 3,
        granted: true,
    });
    let framed = sealer(keys(9, &[9, 10])).seal(10, &message).unwrap();
    for secret in [message.as_slice(), TEST_VERSION.as_bytes()] {
        assert!(
            !framed.windows(secret.len()).any(|window| window == secret),
            "메시지와 제품 버전은 봉한 본문 안에만 있어야 합니다"
        );
    }

    let (length, frame) = framed.split_at(2);
    assert_eq!(length, (frame.len() as u16).to_be_bytes());
    assert_eq!(frame[0], RAFT_FRAME_VERSION);
    assert_eq!(frame[1..9], 9u64.to_be_bytes());
    assert_eq!(frame[9..17], 10u64.to_be_bytes());
    assert_eq!(frame[41], 1, "서명 수");
    assert_eq!(
        opens(&keys(10, &[9, 10]), &framed),
        Ok((9, TEST_VERSION.into(), message))
    );
}

#[test]
fn a_frame_cut_short_is_refused() {
    let framed = sealer(keys(9, &[9, 10])).seal(10, b"message").unwrap();
    let keys = keys(10, &[9, 10]);
    let whole = &framed[LENGTH_LEN..];
    for length in 0..whole.len() {
        let cut = [&(length as Length).to_be_bytes(), &whole[..length]].concat();
        assert!(opens(&keys, &cut).is_err(), "{length}");
    }
}

#[test]
fn a_frame_changed_anywhere_is_refused() {
    let framed = sealer(keys(9, &[9, 10])).seal(10, b"message").unwrap();
    let receiver = keys(10, &[9, 10]);
    assert!(opens(&receiver, &framed).is_ok());
    for position in 0..framed.len() {
        let mut changed = framed.clone();
        changed[position] ^= 1;
        assert!(opens(&receiver, &changed).is_err(), "바이트 {position}");
    }
    for length in 0..framed.len() {
        assert!(
            opens(&receiver, &framed[..length]).is_err(),
            "{length}바이트"
        );
    }
}

#[test]
fn a_frame_is_refused_by_other_nodes_and_clusters() {
    let framed = sealer(keys(9, &[9, 10, 11])).seal(10, b"message").unwrap();
    assert!(opens(&keys(10, &[9, 10, 11]), &framed).is_ok());
    assert_eq!(
        opens(&keys(11, &[9, 10, 11]), &framed),
        Err(Unopened::Invalid),
        "받는 노드"
    );
    assert!(
        opens(&keys(10, &[9, 10, 12]), &framed).is_ok(),
        "설정에 적힌 다른 노드가 달라도 통신합니다"
    );
    let peers = others(10, &[9, 10, 11]);
    let other_secret = FrameKeys::new(10, &[8; 32], &seed(10), None, &peers).unwrap();
    assert_eq!(
        opens(&other_secret, &framed),
        Err(Unopened::Invalid),
        "비밀이 다른 클러스터"
    );
    let same_cipher = FrameKeys {
        cipher: keys(10, &[9, 10, 11]).cipher,
        ..other_secret
    };
    assert_eq!(
        opens(&same_cipher, &framed),
        Err(Unopened::Invalid),
        "서명도 비밀에 묶여야 합니다"
    );
}

#[test]
fn raft_frame_signature_rejects_impersonation() {
    let receiver = keys(10, &[9, 10]);
    let attacker_key = SigningKey::from_bytes(&[1; 32]);
    let forged = |key_id: KeyId| {
        let mut attacker = keys(9, &[9, 10]);
        attacker.signing = Box::new([(key_id, attacker_key.clone())]);
        opens(&receiver, &sealer(attacker).seal(10, b"message").unwrap())
    };
    let listed = keys(9, &[9, 10]).signing[0].0;
    assert_eq!(
        forged(listed),
        Err(Unopened::Invalid),
        "노드의 키 ID 를 단 다른 키의 서명"
    );
    assert_eq!(
        forged(key_id(&attacker_key.verifying_key())),
        Err(Unopened::UnlistedKey(9)),
        "목록에 없는 키의 서명"
    );
}

#[test]
fn a_node_changing_its_key_reaches_nodes_that_list_either() {
    let members = [9, 10];
    let node_9 = |seed: &[u8; 32], next: Option<&[u8; 32]>| {
        FrameKeys::new(9, &SECRET, seed, next, &others(9, &members)).unwrap()
    };
    let mut lists_next = others(10, &members);
    lists_next.insert(
        9,
        Peer {
            address: "127.0.0.1:1".parse().unwrap(),
            public_key: node_public_key(&NEXT_SEED),
        },
    );
    let lists_next = FrameKeys::new(10, &SECRET, &seed(10), None, &lists_next).unwrap();
    let lists_current = keys(10, &members);
    let message = Ok((9, TEST_VERSION.into(), b"message".to_vec()));

    let changing = sealer(node_9(&seed(9), Some(&NEXT_SEED)))
        .seal(10, b"message")
        .unwrap();
    assert_eq!(
        opens(&lists_current, &changing),
        message,
        "지금 키를 둔 노드"
    );
    assert_eq!(opens(&lists_next, &changing), message, "다음 키를 둔 노드");

    let moved = sealer(node_9(&NEXT_SEED, None))
        .seal(10, b"message")
        .unwrap();
    assert_eq!(opens(&lists_next, &moved), message);
    assert_eq!(
        opens(&lists_current, &moved),
        Err(Unopened::UnlistedKey(9)),
        "다음 키를 아직 두지 않은 노드"
    );
}

#[test]
fn keys_refuse_a_weak_secret_and_shared_identities() {
    let peers = others(9, &[9, 10]);
    let refused = |secret: &[u8], next: Option<&[u8; 32]>, peers: &HashMap<NodeId, Peer>| {
        FrameKeys::new(9, secret, &seed(9), next, peers).is_err()
    };
    assert!(!refused(&SECRET, None, &peers));
    assert!(
        refused(&SECRET[..31], None, &peers),
        "32바이트보다 짧은 비밀"
    );

    let mut own_id = peers.clone();
    own_id.insert(9, peer(11, "127.0.0.1:1".parse().unwrap()));
    assert!(refused(&SECRET, None, &own_id), "자기 노드 번호");
    let mut own_key = peers.clone();
    own_key.insert(11, peer(9, "127.0.0.1:1".parse().unwrap()));
    assert!(refused(&SECRET, None, &own_key), "자기 공개 키");
    let mut same_key = peers.clone();
    same_key.insert(11, peer(10, "127.0.0.1:1".parse().unwrap()));
    assert!(
        refused(&SECRET, None, &same_key),
        "다른 노드와 같은 공개 키"
    );

    assert!(!refused(&SECRET, Some(&NEXT_SEED), &peers));
    assert!(
        refused(&SECRET, Some(&seed(9)), &peers),
        "지금 키와 같은 다음 키"
    );
    assert!(
        refused(&SECRET, Some(&seed(10)), &peers),
        "다른 노드와 같은 다음 키"
    );
}

#[test]
fn a_product_version_is_short_and_printable() {
    let taken: Vec<u8> = (0..=255)
        .filter(|&byte| product_version_valid(&[byte]))
        .collect();
    assert_eq!(taken, (b'!'..=b'~').collect::<Vec<u8>>());
    assert!(!product_version_valid(b""));
    assert!(!product_version_valid(&[b'1'; MAX_VERSION_LEN + 1]));
}

#[test]
fn versioned_plaintext_rejects_malformed_versions() {
    assert_eq!(
        split_versioned(b"\x051.0.0rest"),
        Some(("1.0.0", &b"rest"[..]))
    );
    assert_eq!(split_versioned(b"\x051.0.0"), Some(("1.0.0", &b""[..])));
    assert_eq!(split_versioned(&[]), None);
    assert_eq!(split_versioned(&[0, 1, 2]), None, "빈 버전");
    assert_eq!(split_versioned(b"\x051.0."), None, "잘린 버전");
    assert_eq!(split_versioned(b"\x031 0rest"), None, "공백");
    assert_eq!(split_versioned(b"\x031\n0rest"), None, "제어 문자");
    assert_eq!(
        split_versioned(&[2, 0xc3, 0xa9, 1]),
        None,
        "ASCII 밖의 글자"
    );
    let mut longest = vec![u8::MAX];
    longest.extend([b'1'; MAX_VERSION_LEN]);
    assert!(split_versioned(&longest).is_some());
}

#[test]
fn session_ids_preserve_the_epoch_and_randomize_the_suffix() {
    let keys = Arc::new(keys(9, &[9, 10]));
    let session = |boot| {
        FrameSealer::new(keys.clone(), TEST_VERSION, boot)
            .expect("OS CSPRNG")
            .session
    };
    let first = session(0x0102_0304_0506_0708);
    let second = session(0x1112_1314_1516_1718);

    assert_eq!(&first[..8], &0x0102_0304_0506_0708u64.to_be_bytes());
    assert_eq!(&second[..8], &0x1112_1314_1516_1718u64.to_be_bytes());
    assert_ne!(&first[8..], &second[8..]);
}

#[test]
fn frame_seq_exhaustion_is_permanent() {
    let mut sealer = sealer(keys(9, &[9, 10]));
    sealer.sequence = u64::MAX;

    assert!(sealer.seal(10, b"x").is_none());
    assert!(sealer.seal(10, b"x").is_none());
}

#[test]
fn the_longest_message_fits_beside_the_longest_version_and_both_signatures() {
    let version: &'static str = String::leak("9".repeat(MAX_VERSION_LEN));
    let peers = others(9, &[9, 10]);
    let two = FrameKeys::new(9, &SECRET, &seed(9), Some(&NEXT_SEED), &peers).unwrap();
    let mut sealer = FrameSealer::new(Arc::new(two), version, 77).unwrap();

    let message = vec![0; MAX_MESSAGE];
    let framed = sealer.seal(10, &message).unwrap();
    assert_eq!(framed.len(), LENGTH_LEN + usize::from(Length::MAX));
    assert_eq!(
        opens(&keys(10, &[9, 10]), &framed),
        Ok((9, version.into(), message))
    );
    assert!(sealer.seal(10, &[0; MAX_MESSAGE + 1]).is_none());
}
