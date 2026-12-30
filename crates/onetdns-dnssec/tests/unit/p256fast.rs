use super::*;

/// Plain double-and-add, the reference for the wNAF path.
fn scalar_mul(p: &Jac, k_be: &[u8]) -> Jac {
    let mut acc = INF;
    let mut started = false;
    for &byte in k_be {
        for bit in (0..8).rev() {
            if started {
                acc = acc.double();
            }
            if (byte >> bit) & 1 == 1 {
                acc = if started { acc.add(p) } else { *p };
                started = true;
            }
        }
    }
    acc
}

/// Reference multiplication, independent of the Montgomery path.
fn ref_mulmod(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut wide = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let v = u128::from(wide[i + j]) + u128::from(a[i]) * u128::from(b[j]) + carry;
            wide[i + j] = v as u64;
            carry = v >> 64;
        }
        wide[i + 4] = carry as u64;
    }
    barrett_like_mod(&wide)
}

fn barrett_like_mod(wide: &[u64; 8]) -> [u64; 4] {
    let mut rem = [0u64; 4];
    for bit in (0..512).rev() {
        let mut carry = 0u64;
        for limb in rem.iter_mut() {
            let nc = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = nc;
        }
        let hi = carry;
        let wb = (wide[bit / 64] >> (bit % 64)) & 1;
        rem[0] |= wb;

        if hi == 1 || !fe_lt(&rem, &P) {
            fe_sub_p(&mut rem);
        }
    }
    rem
}

fn p256_scalar_g_x(k_be: &[u8; 32]) -> Option<[u8; 32]> {
    use p256::elliptic_curve::group::GroupEncoding;
    use p256::elliptic_curve::PrimeField;
    let sc = Option::<p256::Scalar>::from(p256::Scalar::from_repr((*k_be).into()))?;
    let pt = p256::ProjectivePoint::GENERATOR * sc;
    let enc = pt.to_affine().to_bytes();
    let mut x = [0u8; 32];
    x.copy_from_slice(&enc[1..33]);
    Some(x)
}

#[test]
#[ignore = "타이밍 측정 전용: cargo test -p onetdns-dnssec --release p256fast::tests::timing -- --ignored --nocapture"]
fn timing() {
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
    use sha2::Digest as _;
    let sk = SigningKey::from_slice(&[7u8; 32]).unwrap();
    let vk = VerifyingKey::from(&sk);
    let pk = vk.to_sec1_point(false);
    let pubkey = pk.as_bytes()[1..].to_vec();
    let digest: [u8; 32] = sha2::Sha256::digest(b"timing").into();
    let sig: Signature = sk.sign_prehash(&digest).unwrap();
    let raw = sig.to_bytes();
    assert!(verify(&pubkey, &digest, &raw).is_ok());
    let n = 3000u32;
    let t = std::time::Instant::now();
    for _ in 0..n {
        let _ = std::hint::black_box(verify(
            std::hint::black_box(&pubkey),
            &digest,
            std::hint::black_box(&raw),
        ));
    }
    let us = t.elapsed().as_micros() as f64 / f64::from(n);
    println!("p256fast::verify: {us:.1} us/op");
}

/// Accepting a tampered signature only here would be a bypass, so both sides must agree on
/// every case, not just on valid signatures.
#[test]
fn verify_differential_against_p256() {
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
    use sha2::Digest as _;
    for round in 0u32..1000 {
        let mut seed = [0u8; 32];
        seed[..4].copy_from_slice(&round.to_le_bytes());
        seed[31] = 3;
        let sk = SigningKey::from_slice(&seed).unwrap();
        let vk = VerifyingKey::from(&sk);
        let pk = vk.to_sec1_point(false);
        let pubkey = &pk.as_bytes()[1..];
        let digest: [u8; 32] = sha2::Sha256::digest(format!("msg {round}")).into();
        let sig: Signature = sk.sign_prehash(&digest).unwrap();
        let raw = sig.to_bytes();

        assert!(
            verify(pubkey, &digest, &raw).is_ok(),
            "accept round {round}"
        );

        let mut bad = raw.to_vec();
        bad[(round as usize) % 64] ^= 1;
        let mine = verify(pubkey, &digest, &bad).is_ok();
        let theirs = Signature::from_slice(&bad)
            .map(|s2| {
                use p256::ecdsa::signature::hazmat::PrehashVerifier;
                vk.verify_prehash(&digest, &s2).is_ok()
            })
            .unwrap_or(false);
        assert_eq!(mine, theirs, "tamper round {round}");

        let mut d2 = digest;
        d2[(round as usize) % 32] ^= 1;
        assert!(verify(pubkey, &d2, &raw).is_err(), "wrong digest {round}");
    }
}

#[test]
fn scalar_g_matches_p256() {
    for round in 1u32..40 {
        let mut kb = [0u8; 32];
        kb[28..].copy_from_slice(&round.to_be_bytes());
        kb[0] = (round as u8).wrapping_mul(13).wrapping_add(1);
        let mine = scalar_mul(&G_JAC, &kb).affine_x().map(|x| fe_to_be(&x));
        let want = p256_scalar_g_x(&kb);
        assert_eq!(mine, want, "round {round}");
    }
}

#[test]
fn field_basic_diagnostics() {
    let a = [0x1234_5678u64, 0xabcd, 0, 0];
    assert_eq!(from_mont(&to_mont(&a)), a, "roundtrip");

    let six = from_mont(&fe_mul(&to_mont(&[2, 0, 0, 0]), &to_mont(&[3, 0, 0, 0])));
    assert_eq!(six, [6, 0, 0, 0], "2*3");

    let r_mod_p = [
        0x0000_0000_0000_0001u64,
        0xffff_ffff_0000_0000,
        0xffff_ffff_ffff_ffff,
        0x0000_0000_ffff_fffe,
    ];
    assert_eq!(to_mont(&[1, 0, 0, 0]), r_mod_p, "to_mont(1)=R mod p");

    let pm1 = super::fe_sub(&P, &[1, 0, 0, 0]);
    let got = from_mont(&fe_mul(&to_mont(&a), &to_mont(&pm1)));
    let want = super::fe_sub(&P, &a);
    assert_eq!(got, want, "a*(p-1)=p-a  got={got:x?} want={want:x?}");
}

#[test]
fn field_mul_matches_reference() {
    let cases: [[u64; 4]; 5] = [
        [1, 0, 0, 0],
        [0xdead_beef, 0x1234, 0, 0],
        [
            0xffff_ffff_ffff_fffe,
            0x0000_0000_ffff_ffff,
            0,
            0xffff_ffff_0000_0001,
        ],
        [0x1111_2222_3333_4444, 0x5555_6666_7777_8888, 0x9999, 0xaaaa],
        P,
    ];
    for a in &cases {
        for b in &cases {
            let am = if fe_lt(a, &P) { *a } else { fe_sub(a, &P) };
            let bm = if fe_lt(b, &P) { *b } else { fe_sub(b, &P) };

            let got = from_mont(&fe_mul(&to_mont(&am), &to_mont(&bm)));
            let want = ref_mulmod(&am, &bm);
            assert_eq!(got, want, "a={am:?} b={bm:?}");
        }
    }
}

#[test]
fn field_inverse_roundtrip() {
    let a = [0x1234_5678_9abc_def0u64, 0x2, 0x3, 0x4];
    let am = to_mont(&a);
    let inv = fe_inv(&am);
    let prod = from_mont(&fe_mul(&am, &inv));
    assert_eq!(prod, [1, 0, 0, 0], "a * a^-1 == 1");
}

#[test]
fn bytes_roundtrip() {
    let be: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
    let f = fe_from_be(&be).unwrap();
    assert_eq!(fe_to_be(&f), be);
}
