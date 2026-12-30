use super::*;

/// The messages found in `parts`, and what is left of one still arriving.
fn found<'a>(parts: impl IntoIterator<Item = &'a [u8]>) -> (Vec<Vec<u8>>, Vec<u8>) {
    let (mut rest, mut found) = (Vec::new(), Vec::new());
    for part in parts {
        carry(&mut rest, part, |bytes| {
            messages(bytes, |message| {
                found.push(message.to_vec());
                Ok(())
            })
        })
        .unwrap();
    }
    (found, rest)
}

#[test]
fn messages_come_whole_however_the_stream_is_cut() {
    let sent = [&b"first"[..], b"", b"a longer second one", b"3"].map(<[u8]>::to_vec);
    let wire: Vec<u8> = sent.iter().flat_map(|m| framed(m).unwrap()).collect();
    for size in 1..=wire.len() {
        let whole = found(wire.chunks(size));
        assert_eq!(whole, (sent.to_vec(), Vec::new()), "{size}바이트씩");
        let cut = found(wire[..wire.len() - 1].chunks(size));
        assert_eq!(cut, (sent[..3].to_vec(), vec![0, 1]), "{size}바이트씩");
    }
}

#[test]
fn a_message_longer_than_its_length_can_say_is_not_framed() {
    assert_eq!(framed(&[0; 0xffff]).map(|wire| wire.len()), Ok(2 + 0xffff));
    assert_eq!(framed(&[0; 0x1_0000]), Err(ForwardError::BadResponse));
}

#[test]
fn what_a_message_fails_with_ends_the_rest() {
    let wire = [framed(b"one").unwrap(), framed(b"two").unwrap()].concat();
    let mut seen = 0;
    let ended = messages(&wire, |_| {
        seen += 1;
        Err(ForwardError::BadResponse)
    });
    assert_eq!((ended, seen), (Err(ForwardError::BadResponse), 1));
}
