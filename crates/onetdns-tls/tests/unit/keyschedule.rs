use super::*;
use crate::handshake::HandshakeType;

fn hex(text: &str) -> Vec<u8> {
    onetdns_core::from_hex(text).unwrap()
}

const EXCHANGED: &str = "8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d";
const RESUMPTION_PSK: &str = "4ecd0eb6ec3b4d87f5d6028f922ca4c5851a277fd41311c9e62d2c9492e1c4f3";

#[test]
fn the_application_secrets_match_rfc_8448() {
    let hash = Hash::Sha256;
    let (mut schedule, _) = KeySchedule::new(hash, None, &hex(EXCHANGED), &[]);
    let flight = hex("9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13");
    let [client, server] = schedule.enter_master(&flight);
    assert_eq!(
        client[..],
        hex("9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5")
    );
    assert_eq!(
        server[..],
        hex("a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643")
    );
    let whole = hex("209145a96ee8e2a122ff810047cc952684658d6049e86429426db87c54ad143d");
    let resumption = schedule.resumption_master_secret(&whole);
    assert_eq!(
        resumption[..],
        hex("7df235f2031d2a051287d02b0241b0bfdaf86cc856231f2d5aba46c434ec196c")
    );
    assert_eq!(
        resumption_psk(hash, &resumption, &[0, 0])[..],
        hex(RESUMPTION_PSK)
    );
}

#[test]
fn the_early_secrets_match_rfc_8448() {
    let early = EarlySecrets::new(Hash::Sha256, &hex(RESUMPTION_PSK));
    assert_eq!(early.hash(), Hash::Sha256);
    let truncated = hex("63224b2e4573f2d3454ca84b9d009a04f6be9e05711a8396473aefa01e924a14");
    assert_eq!(
        early.binder(&truncated)[..],
        hex("3add4fb2d8fdf822a0ca3cf7678ef5e88dae990141c5924d57bb6fa31b9e5f9d")
    );
    let hello = hex("08ad0fa05d7c7233b1775ba2ff9f4c5b8b59276b7f227f13a976245f5d960913");
    assert_eq!(
        early.client_traffic_secret(&hello)[..],
        hex("3fbbe6a60deb66c30a32795aba0eff7eaa10105586e7be5c09678d63b6caab62")
    );
}

/// From Python's hashlib.
#[test]
fn both_hashes_schedule_with_and_without_a_psk() {
    for (hash, resumes, want) in [
        (
            Hash::Sha256,
            false,
            [
                "e346d92d1d7d4dd514452aec51595bb7b22b322b579db08bbc63b555c595b5ce",
                "bfba9a8ec1851f07aba05c6ab42fd4ab31604f0a592afa7a9f4a1e8fd846d394",
                "9cf231bdabd21226bca7130d305f752fbb9364547bd54c7374fe3a997dfb6a85",
            ],
        ),
        (
            Hash::Sha256,
            true,
            [
                "9d5bca16d4e894f354666bd7a256338d66cfc5b90b557683e97614205c96df1c",
                "f2531d3c32fcc10f4197ece038192c426252b6e30b609c732bf43bebe8aa781c",
                "f8fd71974a5573d86a56daccfb2c15ff88fd008d6e1e7272c5cf9972070c11e2",
            ],
        ),
        (
            Hash::Sha384,
            false,
            [
                "f694d59708b79b9cccd2a5d194e8975889c75ee31d46a520e4990ed018f110c0\
                 20abfecf54aed29952a2a9dbcb55417e",
                "173b455116aa5c3f714615039a0487c59c91466c7ee2ce7980db1d0901a7deb3\
                 abf7880decc0cda6853e0153a51b8e9f",
                "b1bc4ff50d4f7ccb6b877f1739c987276eb6feea680b5c777450a7233b37036a\
                 ccf91a24462da45123fbac6356631f6a",
            ],
        ),
        (
            Hash::Sha384,
            true,
            [
                "a9750d9da04fb0fd384ad75c2cc6bf6d5f9d0056338bf6668077ca683156f2db\
                 e5f14adc76ff0ceb9c65b2149b8be0d8",
                "50eef618f3aa4a37c54444f9c9cdb1736a515ec1fe612b43539931f9d6feb604\
                 57b4b457cee7e45ed858736cf7ce625a",
                "dc2c7db67bd5cc86b08c4e94a4c6336f7ee26bb4d2c4a34711ca8ab30e24fdc8\
                 9e82e5a21ef93fb211ec10718e660e09",
            ],
        ),
    ] {
        let transcript: Vec<u8> = (0..hash.len() as u8).collect();
        let early = resumes.then(|| EarlySecrets::new(hash, &vec![7; hash.len()]));
        let (mut schedule, [client, server]) =
            KeySchedule::new(hash, early.as_ref(), &hex(EXCHANGED), &transcript);
        assert_eq!(schedule.hash(), hash);
        let [_, application] = schedule.enter_master(&transcript);
        for (secret, want) in [client, server, application].iter().zip(want) {
            assert_eq!(secret[..], hex(want), "{hash:?}, PSK {resumes}");
        }
    }
}

#[test]
fn a_schedule_lives_on_the_stack() {
    let psk = [7; 48];
    let run = || {
        let early = EarlySecrets::new(Hash::Sha384, &psk);
        let (mut schedule, [client, _]) =
            KeySchedule::new(Hash::Sha384, Some(&early), &[1; 64], &[2; 48]);
        finished_verify_data(Hash::Sha384, &client, &[2; 48]);
        schedule.enter_master(&[3; 48]);
        schedule.resumption_master_secret(&[4; 48]);
    };
    run();
    assert_eq!(onetdns_core::test_alloc::peak(run), 0);
}

#[test]
fn a_retry_replaces_the_first_hello_with_its_hash() {
    let message = |kind, body: &[u8]| HandshakeMsg::new(kind, body.to_vec());
    let first = message(HandshakeType::ClientHello, b"first hello");
    let retry = message(HandshakeType::ServerHello, b"retry");
    for hash in [Hash::Sha256, Hash::Sha384] {
        let mut transcript = Transcript::new(hash);
        transcript.add(&first);
        assert_eq!(transcript.hash()[..], hash.digest(&first.encode())[..]);
        transcript.replace_with_message_hash();
        transcript.add(&retry);
        let replaced = [254, 0, 0, hash.len() as u8];
        let whole = [
            &replaced[..],
            &hash.digest(&first.encode()),
            &retry.encode(),
        ];
        assert_eq!(transcript.hash()[..], hash.digest(&whole.concat())[..]);
    }
}

#[test]
fn suite_params_lookup() {
    assert_eq!(
        suite_params(consts::TLS_AES_128_GCM_SHA256),
        Some((Hash::Sha256, 16))
    );
    assert_eq!(
        suite_params(consts::TLS_AES_256_GCM_SHA384),
        Some((Hash::Sha384, 32))
    );
    assert_eq!(
        suite_params(consts::TLS_CHACHA20_POLY1305_SHA256),
        Some((Hash::Sha256, 32))
    );
    assert_eq!(suite_params(0x0000), None);
}
