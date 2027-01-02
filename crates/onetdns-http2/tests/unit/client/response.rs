use super::*;

fn after(payload: Payload, fields: &[(&str, &str)]) -> Option<After> {
    let mut head = ResponseHead::new(payload);
    let valid = fields
        .iter()
        .all(|(name, value)| head.field(Line::new(name.as_bytes(), value.as_bytes())));
    head.after().filter(|_| valid)
}

fn body(length: Option<usize>, payload: Payload) -> Option<After> {
    Some(After::Body(Awaited {
        length: length.unwrap_or(payload.max_body()),
        declared: length.is_some(),
        age: 0,
    }))
}

const OK: (&str, &str) = (":status", "200");
const DNS: (&str, &str) = ("content-type", "application/dns-message");

#[test]
fn heads_that_break_a_rule_are_malformed() {
    for fields in [
        &[OK, OK, DNS][..],
        &[DNS, OK],
        &[DNS],
        &[OK, DNS, ("content-length", "3"), ("content-length", "4")],
        &[OK, DNS, ("content-length", "+3")],
        &[OK, DNS, ("content-length", "")],
        &[OK, DNS, ("bad\0name", "value")],
        &[OK, DNS, ("x-test", "bad\rvalue")],
        &[OK, DNS, ("x-test", " leading")],
        &[OK, DNS, ("te", "trailers")],
        &[OK, DNS, ("connection", "close")],
        &[OK, DNS, (":path", "/")],
        &[(":status", "101")],
        &[(":status", "20")],
        &[(":status", "0200")],
        &[(":status", "2x0")],
        &[(":status", "600")],
    ] {
        assert_eq!(after(Payload::Dns, fields), None, "{fields:?}");
    }
}

#[test]
fn a_200_without_the_content_asked_for_brings_nothing() {
    let past = (MAX_DNS_MESSAGE + 1).to_string();
    for fields in [
        &[OK][..],
        &[OK, ("content-type", "text/plain")],
        &[OK, DNS, DNS],
        &[OK, DNS, ("content-length", past.as_str())],
    ] {
        let found = after(Payload::Dns, fields);
        assert_eq!(found, Some(After::Nothing(200)), "{fields:?}");
    }
}

#[test]
fn every_payload_takes_its_own_media_type_alone() {
    let largest = MAX_ODOH_MESSAGE.to_string();
    let odoh = [
        OK,
        ("content-type", ODOH_MEDIA_TYPE),
        ("content-length", largest.as_str()),
    ];
    let expected = body(Some(MAX_ODOH_MESSAGE), Payload::Odoh);
    assert_eq!(after(Payload::Odoh, &odoh), expected);
    let ohttp = [OK, ("content-type", OHTTP_RESPONSE_MEDIA_TYPE)];
    assert_eq!(after(Payload::Ohttp, &ohttp), body(None, Payload::Ohttp));
    let upper = [OK, ("content-type", "Application/DNS-Message")];
    assert_eq!(after(Payload::Dns, &upper), body(None, Payload::Dns));
    for (payload, other) in [
        (Payload::Odoh, DNS),
        (Payload::Dns, ("content-type", ODOH_MEDIA_TYPE)),
        (Payload::Ohttp, ("content-type", OHTTP_REQUEST_MEDIA_TYPE)),
    ] {
        let found = after(payload, &[OK, other]);
        assert_eq!(found, Some(After::Nothing(200)), "{payload:?}");
    }
    for fields in [&[OK][..], &[OK, ("content-type", "application/ohttp-keys")]] {
        let found = after(Payload::KeyConfigs, fields);
        assert_eq!(found, body(None, Payload::KeyConfigs), "{fields:?}");
    }
}

#[test]
fn an_error_status_is_not_judged_as_an_answer() {
    let past = (MAX_DNS_MESSAGE + 1).to_string();
    let html = ("content-type", "text/html");
    for fields in [
        &[(":status", "404"), html][..],
        &[(":status", "404"), html, ("content-length", &past)],
        &[(":status", "404")],
    ] {
        assert_eq!(after(Payload::Dns, fields), Some(After::Nothing(404)));
    }
    for status in ["100", "103"] {
        let found = after(Payload::Dns, &[(":status", status)]);
        assert_eq!(found, Some(After::Head), "{status}");
    }
}

#[test]
fn only_a_declared_length_has_to_be_met() {
    let awaited = |fields: &[(&str, &str)]| match after(Payload::Dns, fields) {
        Some(After::Body(awaited)) => awaited,
        other => panic!("{other:?}"),
    };
    let declared = awaited(&[OK, DNS, ("content-length", "3"), ("age", "7")]);
    assert_eq!(declared.limit(), 3);
    assert_eq!(declared.complete(vec![1; 2]), None);
    let whole = HttpResponse::Body {
        body: vec![1; 3],
        age: 7,
    };
    assert_eq!(declared.complete(vec![1; 3]), Some(whole));
    let open = awaited(&[OK, DNS]);
    assert_eq!(open.limit(), MAX_DNS_MESSAGE);
    let any = HttpResponse::Body {
        body: vec![1; 2],
        age: 0,
    };
    assert_eq!(open.complete(vec![1; 2]), Some(any));
}

#[test]
/// RFC 8484 has a DoH client take the Age off the TTLs.
fn the_age_of_a_cached_response_comes_with_it() {
    let age_of = |values: &[&'static str]| {
        let mut fields = vec![OK, DNS];
        fields.extend(values.iter().map(|value| ("age", *value)));
        match after(Payload::Dns, &fields) {
            Some(After::Body(awaited)) => awaited.age,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(age_of(&[]), 0);
    assert_eq!(age_of(&["250"]), 250);
    assert_eq!(age_of(&["30", "250", "7"]), 250);
    for no_number in ["-5", "", "5/", "5:"] {
        assert_eq!(age_of(&[no_number]), 0, "{no_number}");
    }
    assert_eq!(age_of(&["99999999999"]), u32::MAX);
}

#[test]
fn a_request_says_what_it_carries_and_what_it_takes() {
    let odoh = ODOH_MEDIA_TYPE;
    for (payload, content_type, accept) in [
        (
            Payload::Dns,
            "application/dns-message",
            "application/dns-message",
        ),
        (Payload::Odoh, odoh, odoh),
        (Payload::Ohttp, "message/ohttp-req", "message/ohttp-res"),
    ] {
        let fields = payload.request_fields("relay.test", "/relay", Some("6"));
        let expected = [
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "relay.test"),
            (":path", "/relay"),
            ("accept", accept),
            ("content-type", content_type),
            ("content-length", "6"),
        ];
        assert!(fields.clone().eq(expected), "{payload:?}");
    }
    let fetch = Payload::KeyConfigs.request_fields("gateway.test", "/keys", None);
    let expected = [
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "gateway.test"),
        (":path", "/keys"),
    ];
    assert!(fetch.eq(expected));
}

#[test]
fn only_a_dns_message_loses_its_id() {
    let mut query = [0xab, 0xcd, 1, 2];
    Payload::Dns.clear_id(&mut query);
    assert_eq!(query, [0, 0, 1, 2]);
    Payload::Dns.clear_id(&mut [1]);
    for payload in [Payload::Odoh, Payload::Ohttp, Payload::KeyConfigs] {
        let mut sealed = [0xab, 0xcd, 1, 2];
        payload.clear_id(&mut sealed);
        assert_eq!(sealed, [0xab, 0xcd, 1, 2], "{payload:?}");
    }
}
