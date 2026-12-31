use super::*;

fn encoded(input: &[u8]) -> Vec<u8> {
    let mut out = vec![0x5a];
    encode(&mut out, input);
    assert_eq!(out.remove(0), 0x5a, "앞에 있던 바이트는 그대로 둬야 합니다");
    assert_eq!(out.len(), encoded_len(input));
    out
}

fn decoded(input: &[u8]) -> Option<Vec<u8>> {
    let mut out = vec![0x5a];
    decode(&mut out, input)?;
    assert_eq!(out.remove(0), 0x5a, "앞에 있던 바이트는 그대로 둬야 합니다");
    Some(out)
}

#[test]
fn rfc_c41_www_example_com() {
    let enc = encoded(b"www.example.com");
    assert_eq!(
        enc,
        vec![0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff]
    );
    assert_eq!(decoded(&enc).unwrap(), b"www.example.com");
}

#[test]
fn rfc_c61_values() {
    assert_eq!(encoded(b"302"), vec![0x64, 0x02]);
    assert_eq!(decoded(&[0x64, 0x02]).unwrap(), b"302");
    assert_eq!(encoded(b"private"), vec![0xae, 0xc3, 0x77, 0x1a, 0x4b]);
    assert_eq!(
        decoded(&[0xae, 0xc3, 0x77, 0x1a, 0x4b]).unwrap(),
        b"private"
    );
}

#[test]
fn roundtrip_common_headers() {
    for s in [
        "application/dns-message",
        "/dns-query",
        "dns.example.com",
        "POST",
        "1232",
    ] {
        let e = encoded(s.as_bytes());
        assert_eq!(decoded(&e).unwrap(), s.as_bytes(), "왕복 실패: {s}");
    }
}

fn reference(input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut code, mut len) = (0u32, 0u8);
    for i in 0..input.len() * 8 {
        code = code << 1 | u32::from(input[i / 8] >> (7 - i % 8) & 1);
        len += 1;
        if let Some(symbol) = CODES.iter().position(|&known| known == (code, len)) {
            if symbol == 256 {
                return None;
            }
            out.push(symbol as u8);
            (code, len) = (0, 0);
        }
    }
    (len <= 7 && code == (1 << len) - 1).then_some(out)
}

#[test]
fn decodes_as_the_code_table_does() {
    let mut seed = 0x9e37_79b9u32;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed
    };
    // 'a', then EOS in the data.
    let eos = vec![0x1f, 0xff, 0xff, 0xff, 0xff];
    assert_eq!((decoded(&eos), reference(&eos)), (None, None));
    for round in 0..4000 {
        let text: Vec<u8> = (0..next() % 64).map(|_| next() as u8).collect();
        // Arbitrary bytes often end in a partial code that is not padding.
        let input = if round % 2 == 0 { encoded(&text) } else { text };
        assert_eq!(decoded(&input), reference(&input), "{input:02x?}");
    }
}

#[test]
fn a_number_follows_the_text_coded_before_it() {
    const TEXT: &str = "private, max-age=";
    let texted = Numbered::<{ whole_bytes(TEXT) }>::new(TEXT);
    let plain = Numbered::<0>::new("");
    let unaligned = Numbered::<{ whole_bytes("via") }>::new("via");
    let powers = (0..10).map(|power| 10u32.pow(power));
    let around = powers.flat_map(|power| [power - 1, power, power + 1]);
    for number in around.chain([3_999_999_999, 4_193_999_999, u32::MAX]) {
        for (text, out, most) in [
            (TEXT, written(&texted, number), texted.max_len()),
            ("", written(&plain, number), plain.max_len()),
            ("via", written(&unaligned, number), unaligned.max_len()),
        ] {
            assert!(out.len() <= most, "{number}: {} > {most}", out.len());
            assert_eq!(usize::from(out[0]), 0x80 | (out.len() - 1), "{number}");
            let expected = format!("{text}{number}");
            assert_eq!(decoded(&out[1..]).unwrap(), expected.as_bytes());
            assert_eq!(out[1..], encoded(expected.as_bytes()));
        }
    }
}

fn written<const N: usize>(numbered: &Numbered<N>, number: u32) -> Vec<u8> {
    let mut out = Vec::new();
    numbered.write(&mut out, number);
    out
}

#[test]
fn roundtrip_all_octets_and_rejects_bad_padding() {
    let all: Vec<u8> = (0u16..=255).map(|v| v as u8).collect();
    let all_encoded = encoded(&all);
    assert_eq!(decoded(&all_encoded).unwrap(), all);
    assert!(
        decoded(&[0x00]).is_none(),
        "zero padding is not an EOS prefix"
    );
    assert!(
        decoded(&[0xff, 0xff, 0xff, 0xff]).is_none(),
        "literal EOS is forbidden"
    );
}
