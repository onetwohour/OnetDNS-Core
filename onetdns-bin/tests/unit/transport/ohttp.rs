use super::*;
use onetdns_forward::ohttp::KeyConfig;
use onetdns_tls::hpke::PrivateKey;

#[test]
/// A query the resolver leaves unanswered resets the stream; a status it gives, or a request
/// it never sees, still travels encapsulated.
fn the_gateway_keeps_the_resolvers_decisions() {
    use onetdns_http2::bhttp::{Control, Message as Bhttp};

    let key = GatewayKey::new(PrivateKey::generate());
    let name = onetdns_proto::Name::from_str("zone.test").unwrap();
    let query = onetdns_proto::Message::query(7, name, onetdns_proto::RecordType::SOA);
    let mut update = query.clone();
    update.header.opcode = 5;
    let request = |dns: &onetdns_proto::Message| {
        Bhttp {
            control: Control::Request {
                method: b"POST".to_vec(),
                scheme: b"https".to_vec(),
                authority: Vec::new(),
                path: b"/dns-query".to_vec(),
            },
            fields: [(&b"content-type"[..], &b"application/dns-message"[..])]
                .into_iter()
                .collect(),
            content: dns.try_encode().unwrap(),
        }
        .encode(1)
    };
    let answer = |dns: &onetdns_proto::Message, status: Option<&'static str>| {
        let conn = OhttpConn {
            gateway: Some(&key),
            relays: None,
            peer: "192.0.2.9:4000".parse().unwrap(),
            doh_path: "/dns-query",
            resolve: move |_: &[u8]| match status {
                Some(status) => Err(status),
                None => Ok(None),
            },
            admit_relay: || RelayAdmission::Allow,
        };
        let (encapsulated, pending) = KeyConfig::from_keys(key.keys())
            .unwrap()
            .encapsulate(&request(dns))
            .unwrap();
        match conn.answer_with(&key, &encapsulated) {
            GatewayReply::Response(sealed) => {
                Some(Bhttp::decode(&pending.open_response(&sealed).unwrap()).unwrap())
            }
            GatewayReply::Unanswered => None,
            GatewayReply::Status(status) => panic!("unencapsulated {status}"),
        }
    };
    assert!(answer(&query, None).is_none());
    assert_eq!(
        answer(&query, Some("429")).unwrap().control,
        Control::Response(429)
    );
    let refused = answer(&update, None).expect("UPDATE never reaches the resolver");
    assert_eq!(
        onetdns_proto::Message::parse(&refused.content)
            .unwrap()
            .header
            .rcode,
        onetdns_proto::ResponseCode::Refused.0
    );
}
