use super::*;

fn hex(text: &str) -> Vec<u8> {
    let text: String = text.split_whitespace().collect();
    onetdns_core::from_hex(&text).unwrap()
}

fn array<const N: usize>(text: &str) -> [u8; N] {
    hex(text).try_into().unwrap()
}

// RFC 9180 appendix A.1.1.
const INFO: &str = "4f6465206f6e2061204772656369616e2055726e";
const IKM_E: &str = "7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234";
const PK_EM: &str = "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431";
const SK_EM: &str = "52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736";
const IKM_R: &str = "6db9df30aa07dd42ee5e8181afdb977e538f5e1fec8a06223f33f7013e525037";
const PK_RM: &str = "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d";
const SK_RM: &str = "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8";
const SHARED_SECRET: &str = "fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc";
const KEY: &str = "4531685d41d65f03dc48f6b8302c05b0";
const BASE_NONCE: &str = "56d890e5accaaf011cff4b7d";
const EXPORTER_SECRET: &str = "45ff1c2e220db587171952c0592d5f5ebe103f1561a2614e38f2ffd47e99e3f8";
const PT: &str = "4265617574792069732074727574682c20747275746820626561757479";
const ENCRYPTIONS: [(u64, &str); 6] = [
    (
        0,
        "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a9\
         6d8770ac83d07bea87e13c512a",
    ),
    (
        1,
        "af2d7e9ac9ae7e270f46ba1f975be53c09f8d875bdc8535458c2494e8a6eab25\
         1c03d0c22a56b8ca42c2063b84",
    ),
    (
        2,
        "498dfcabd92e8acedc281e85af1cb4e3e31c7dc394a1ca20e173cb7251649158\
         8d96a19ad4a683518973dcc180",
    ),
    (
        4,
        "583bd32bc67a5994bb8ceaca813d369bca7b2a42408cddef5e22f880b631215a\
         09fc0012bc69fccaa251c0246d",
    ),
    (
        255,
        "7175db9717964058640a3a11fb9007941a5d1757fda1a6935c805c21af32505b\
         f106deefec4a49ac38d71c9e0a",
    ),
    (
        256,
        "957f9800542b0b8891badb026d79cc54597cb2d225b54c00c5238c25d05c30e3\
         fbeda97d2e0e1aba483a2df9f2",
    ),
];
const EXPORTS: [(&str, &str); 3] = [
    (
        "",
        "3853fe2b4035195a573ffc53856e77058e15d9ea064de3e59f4961d0095250ee",
    ),
    (
        "00",
        "2e8f0b54673c7029649d4eb9d5e33bf1872cf76d623ff164ac185da9e88c21a5",
    ),
    (
        "54657374436f6e74657874",
        "e9e43065102c3836401bed8c3c3c75ae46be1639869391d62c61f1ec7af54931",
    ),
];

fn vector_contexts() -> ([u8; N_ENC], SenderContext, ReceiverContext) {
    let sk_e = PrivateKey::derive(&hex(IKM_E));
    let sk_r = PrivateKey::derive(&hex(IKM_R));
    let (enc, sender) = setup_sender_with(&hex(PK_RM), &hex(INFO), &sk_e).unwrap();
    let receiver = setup_receiver(&enc, &sk_r, &hex(INFO)).unwrap();
    (enc, sender, receiver)
}

#[test]
fn derived_key_pairs_match_the_rfc_vectors() {
    let sk_e = PrivateKey::derive(&hex(IKM_E));
    assert_eq!(*sk_e.to_bytes(), array::<32>(SK_EM));
    assert_eq!(sk_e.public_key(), array::<32>(PK_EM));
    let sk_r = PrivateKey::derive(&hex(IKM_R));
    assert_eq!(*sk_r.to_bytes(), array::<32>(SK_RM));
    assert_eq!(sk_r.public_key(), array::<32>(PK_RM));
}

#[test]
fn both_sides_reach_the_rfc_key_schedule() {
    let sk_e = PrivateKey::derive(&hex(IKM_E));
    let sk_r = PrivateKey::derive(&hex(IKM_R));
    let sent = sk_e.dh(&hex(PK_RM)).unwrap();
    let received = sk_r.dh(&hex(PK_EM)).unwrap();
    for dh in [sent, received] {
        assert_eq!(
            *extract_and_expand(&dh, &hex(PK_EM), &hex(PK_RM)),
            array::<32>(SHARED_SECRET)
        );
    }

    let (enc, sender, receiver) = vector_contexts();
    assert_eq!(enc, array::<32>(PK_EM));
    for schedule in [&sender.0, &receiver.0] {
        assert_eq!(*schedule.key, array::<16>(KEY));
        assert_eq!(*schedule.base_nonce, array::<12>(BASE_NONCE));
        assert_eq!(*schedule.exporter_secret, array::<32>(EXPORTER_SECRET));
    }
}

fn sealed(sender: &mut SenderContext, aad: &[u8], message: &[u8]) -> Vec<u8> {
    let mut out = message.to_vec();
    let tag = sender.seal(aad, &mut out).unwrap();
    out.extend_from_slice(&tag);
    out
}

#[test]
fn sealing_in_sequence_matches_the_rfc_ciphertexts() {
    let (_, mut sender, mut receiver) = vector_contexts();
    let pt = hex(PT);
    for seq in 0..=256u64 {
        let aad = format!("Count-{seq}");
        let ct = sealed(&mut sender, aad.as_bytes(), &pt);
        if let Some((_, want)) = ENCRYPTIONS.iter().find(|(at, _)| *at == seq) {
            assert_eq!(ct, hex(want), "sequence {seq}");
        }
        assert_eq!(receiver.open(aad.as_bytes(), &ct).unwrap(), pt);
    }
}

#[test]
fn exports_match_the_rfc_values() {
    let (_, sender, receiver) = vector_contexts();
    for (context, want) in EXPORTS {
        for exported in [
            {
                let mut out = [0u8; 32];
                sender.export(&hex(context), &mut out).unwrap();
                out
            },
            {
                let mut out = [0u8; 32];
                receiver.export(&hex(context), &mut out).unwrap();
                out
            },
        ] {
            assert_eq!(exported, array::<32>(want), "context {context:?}");
        }
    }
}

#[test]
fn a_failed_open_leaves_the_sequence_where_it_was() {
    let (_, mut sender, mut receiver) = vector_contexts();
    let first = sealed(&mut sender, b"", b"first");
    let mut tampered = first.clone();
    tampered[0] ^= 1;
    assert_eq!(receiver.open(b"", &tampered), Err(HpkeError::Open));
    assert_eq!(receiver.open(b"other aad", &first), Err(HpkeError::Open));
    assert_eq!(receiver.open(b"", &first).unwrap(), b"first");
}

#[test]
fn low_order_and_malformed_public_keys_are_refused() {
    // The all-zero point is of low order: any private key gives the all-zero secret.
    assert_eq!(
        setup_sender(&[0u8; 32], b"").err(),
        Some(HpkeError::InvalidKey)
    );
    assert_eq!(
        setup_sender(&[9u8; 31], b"").err(),
        Some(HpkeError::InvalidKey)
    );
    let sk_r = PrivateKey::generate();
    assert!(matches!(
        setup_receiver(&[0u8; 32], &sk_r, b""),
        Err(HpkeError::InvalidKey)
    ));
}

#[test]
fn fresh_ephemeral_keys_still_reach_the_receiver() {
    let sk_r = PrivateKey::generate();
    let (enc, mut sender) = setup_sender(&sk_r.public_key(), b"info").unwrap();
    let (other_enc, _) = setup_sender(&sk_r.public_key(), b"info").unwrap();
    assert_ne!(enc, other_enc, "each setup draws a new ephemeral key");
    let mut receiver = setup_receiver(&enc, &sk_r, b"info").unwrap();
    let ct = sealed(&mut sender, b"aad", b"message");
    assert_eq!(receiver.open(b"aad", &ct).unwrap(), b"message");

    let mut wrong_info = setup_receiver(&enc, &sk_r, b"other").unwrap();
    assert_eq!(wrong_info.open(b"aad", &ct), Err(HpkeError::Open));
}

#[test]
fn export_length_is_bounded_by_the_kdf() {
    let (_, sender, _) = vector_contexts();
    let mut at_limit = vec![0u8; 255 * N_H];
    assert!(sender.export(b"", &mut at_limit).is_ok());
    let mut over = vec![0u8; 255 * N_H + 1];
    assert_eq!(sender.export(b"", &mut over), Err(HpkeError::TooLong));
}
