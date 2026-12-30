use super::*;

fn round_trip<P: ParameterSet>(public_key_len: usize, signature_len: usize) {
    let key = SigningKey::<P>::from_seed(&[7; 32]);
    assert_eq!(key.public_key().len(), public_key_len);
    let signature = key.sign(b"message");
    assert_eq!(signature.len(), signature_len);
    assert_eq!(
        verify::<P>(key.public_key(), b"message", &signature),
        Ok(())
    );
    assert_eq!(
        verify::<P>(key.public_key(), b"massage", &signature),
        Err(Invalid::Signature)
    );
    assert_ne!(
        key.sign(b"message"),
        signature,
        "the same message must be signed with fresh randomness"
    );

    let loaded = SigningKey::<P>::from_private_key(&key.private_key()[..]).unwrap();
    assert_eq!(loaded.public_key(), key.public_key());
}

#[test]
fn every_parameter_set_signs_verifies_and_saves() {
    round_trip::<MlDsa44>(1312, 2420);
    round_trip::<MlDsa65>(1952, 3309);
    round_trip::<MlDsa87>(2592, 4627);
}

#[test]
fn lengths_are_checked_before_verifying() {
    let key = SigningKey::<MlDsa44>::from_seed(&[8; 32]);
    let signature = key.sign(b"m");
    assert_eq!(
        verify::<MlDsa44>(&key.public_key()[1..], b"m", &signature),
        Err(Invalid::PublicKey)
    );
    assert_eq!(
        verify::<MlDsa44>(key.public_key(), b"m", &signature[1..]),
        Err(Invalid::Signature)
    );
    assert_eq!(
        verify::<MlDsa65>(key.public_key(), b"m", &signature),
        Err(Invalid::PublicKey)
    );
}

/// The seed and the expanded key, as OpenSSL writes them by default.
fn both(seed: &[u8; 32], expanded: &[u8]) -> Vec<u8> {
    [
        &der_header(0x30, 2 + 32 + 4 + expanded.len())[..],
        &[0x04, 0x20],
        seed,
        &der_header(0x04, expanded.len()),
        expanded,
    ]
    .concat()
}

fn expanded<P: ParameterSet>(seed: &[u8; 32]) -> Vec<u8> {
    #[expect(deprecated, reason = "the RFC 9881 form with both halves")]
    let expanded = ExpandedSigningKey::<P>::from_seed(&Seed::from(*seed)).to_expanded();
    expanded.to_vec()
}

fn private_key_forms<P: ParameterSet>() {
    let seed = [9u8; 32];
    let key = SigningKey::<P>::from_seed(&seed);
    let expanded = expanded::<P>(&seed);
    let load = |private_key: &[u8]| {
        SigningKey::<P>::from_private_key(private_key).map(|key| key.public_key().to_vec())
    };
    assert_eq!(
        load(&both(&seed, &expanded)),
        Some(key.public_key().to_vec())
    );
    let mut mismatched = expanded.clone();
    mismatched[expanded.len() - 1] ^= 1;
    assert_eq!(
        load(&both(&seed, &mismatched)),
        None,
        "an expanded key its seed does not expand to"
    );
    let both = both(&seed, &expanded);
    assert_eq!(load(&both[..both.len() - 1]), None, "a truncated key");
    assert_eq!(
        load(&[&der_header(0x04, expanded.len())[..], &expanded].concat()),
        None,
        "the expanded key alone"
    );
    assert_eq!(load(&key.private_key()[..33]), None, "a short seed");
}

#[test]
fn private_keys_load_only_with_a_seed_their_expanded_key_agrees_with() {
    private_key_forms::<MlDsa44>();
    private_key_forms::<MlDsa65>();
    private_key_forms::<MlDsa87>();
}
