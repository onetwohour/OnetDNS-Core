use super::*;

use crate::raft::Msg;
use crate::transport::encode_msg;
use crate::transport::testing::{peer, seed, TEST_VERSION};

const SECRET: [u8; 32] = [7; 32];

const MAX_MESSAGE: usize = 1024;

/// The keys of node `id` in the cluster of `members`.
fn keys(id: NodeId, members: &[NodeId]) -> FrameKeys {
    FrameKeys::new(id, &SECRET, &seed(id), &others(id, members), MAX_MESSAGE).unwrap()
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

fn opens(keys: &FrameKeys, mut framed: &[u8]) -> Option<(NodeId, String, Vec<u8>)> {
    let mut buffer = Vec::new();
    let frame = keys.read(&mut framed, &mut buffer)?;
    Some((frame.from, frame.version.into(), frame.message.into()))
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

    let length = u32::from_be_bytes(framed[..4].try_into().unwrap()) as usize;
    assert_eq!(length, framed.len() - 4);
    assert_eq!(framed[4], RAFT_FRAME_VERSION);
    assert_eq!(framed[5..13], 9u64.to_be_bytes());
    assert_eq!(framed[13..21], 10u64.to_be_bytes());
    assert_eq!(
        opens(&keys(10, &[9, 10]), &framed),
        Some((9, TEST_VERSION.into(), message))
    );
}

#[test]
fn a_frame_changed_anywhere_is_refused() {
    let framed = sealer(keys(9, &[9, 10])).seal(10, b"message").unwrap();
    let receiver = keys(10, &[9, 10]);
    assert!(opens(&receiver, &framed).is_some());
    for position in 0..framed.len() {
        let mut changed = framed.clone();
        changed[position] ^= 1;
        assert_eq!(opens(&receiver, &changed), None, "바이트 {position}");
    }
    for length in 0..framed.len() {
        assert_eq!(opens(&receiver, &framed[..length]), None, "{length}바이트");
    }
}

#[test]
fn a_frame_is_refused_by_other_nodes_and_clusters() {
    let framed = sealer(keys(9, &[9, 10, 11])).seal(10, b"message").unwrap();
    assert!(opens(&keys(10, &[9, 10, 11]), &framed).is_some());
    assert_eq!(opens(&keys(11, &[9, 10, 11]), &framed), None, "받는 노드");
    assert_eq!(
        opens(&keys(10, &[9, 10, 12]), &framed),
        None,
        "비밀이 같아도 구성원이 다른 클러스터"
    );
    let other_secret = FrameKeys::new(
        10,
        &[8; 32],
        &seed(10),
        &others(10, &[9, 10, 11]),
        MAX_MESSAGE,
    )
    .unwrap();
    assert_eq!(opens(&other_secret, &framed), None, "비밀이 다른 클러스터");
}

#[test]
/// Holding the cluster secret is not enough to pose as a node.
fn raft_frame_signature_rejects_impersonation() {
    let mut attacker = keys(9, &[9, 10]);
    attacker.signing = SigningKey::from_bytes(&[1; 32]);
    let framed = sealer(attacker).seal(10, b"message").unwrap();
    assert_eq!(opens(&keys(10, &[9, 10]), &framed), None);
}

#[test]
fn keys_refuse_a_weak_secret_and_shared_identities() {
    let refused = |secret: &[u8], peers: &HashMap<NodeId, Peer>| {
        FrameKeys::new(9, secret, &seed(9), peers, MAX_MESSAGE).is_err()
    };
    let peers = others(9, &[9, 10]);
    assert!(!refused(&SECRET, &peers));
    assert!(refused(&SECRET[..31], &peers), "32바이트보다 짧은 비밀");

    let mut own_id = peers.clone();
    own_id.insert(9, peer(11, "127.0.0.1:1".parse().unwrap()));
    assert!(refused(&SECRET, &own_id), "자기 노드 번호");
    let mut own_key = peers.clone();
    own_key.insert(11, peer(9, "127.0.0.1:1".parse().unwrap()));
    assert!(refused(&SECRET, &own_key), "자기 공개 키");
    let mut same_key = peers.clone();
    same_key.insert(11, peer(10, "127.0.0.1:1".parse().unwrap()));
    assert!(refused(&SECRET, &same_key), "다른 노드와 같은 공개 키");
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
/// Wrapping around would let earlier frames be reused.
fn frame_seq_exhaustion_is_permanent() {
    let mut sealer = sealer(keys(9, &[9, 10]));
    sealer.sequence = u64::MAX;

    assert!(sealer.seal(10, b"x").is_none());
    assert!(sealer.seal(10, b"x").is_none());
}

#[test]
fn a_frame_over_the_limit_is_neither_sealed_nor_opened() {
    let mut sealer = sealer(keys(9, &[9, 10]));
    let room = sealer.keys.max_frame - MIN_FRAME - 1 - TEST_VERSION.len();
    let framed = sealer.seal(10, &vec![0; room]).unwrap();
    assert!(opens(&keys(10, &[9, 10]), &framed).is_some());
    assert!(sealer.seal(10, &vec![0; room + 1]).is_none());

    let peers = others(10, &[9, 10]);
    let smaller = FrameKeys::new(10, &SECRET, &seed(10), &peers, MAX_MESSAGE - 1).unwrap();
    assert_eq!(opens(&smaller, &framed), None);
}
