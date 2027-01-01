use super::*;

use onetdns_core::Transport;
use onetdns_proto::Edns;
use onetdns_resolver::cache::wire::{scan_query, KeyBuffer};
use onetdns_resolver::testing::q;
use onetdns_runtime::Transport as RtTransport;

#[test]
fn encrypted_runtime_transport_is_preserved() {
    use onetdns_control::DnstapProtocol as Tap;
    for (runtime, core, tap) in [
        (RtTransport::DoT, Transport::DoT, Tap::Dot),
        (RtTransport::DoH, Transport::DoH, Tap::Doh),
        (RtTransport::DoH3, Transport::DoH3, Tap::Doh3),
        (RtTransport::DoQ, Transport::DoQ, Tap::Doq),
        (
            RtTransport::DnsCryptUdp,
            Transport::DnsCrypt,
            Tap::DnscryptUdp,
        ),
        (
            RtTransport::DnsCryptTcp,
            Transport::DnsCrypt,
            Tap::DnscryptTcp,
        ),
    ] {
        assert_eq!(
            (Transport::from(runtime), dnstap_proto(runtime)),
            (core, tap),
            "{runtime:?} 의 전송 구분이 바뀌었습니다"
        );
    }
}

#[test]
fn a_query_leaves_the_same_flags_parsed_or_scanned() {
    for bits in 0..12 {
        let mut expected = 0;
        let mut request = q("flags.test");
        request.header.recursion_desired = bits & 1 != 0;
        request.header.checking_disabled = bits & 2 != 0;
        for (sent, flag) in [
            (request.header.recursion_desired, flag::RD),
            (request.header.checking_disabled, flag::CD),
            (bits >= 4, flag::EDNS),
            (bits >= 8, flag::DO),
        ] {
            expected |= if sent { flag } else { 0 };
        }
        request.edns = (bits >= 4).then(|| Edns {
            dnssec_ok: bits >= 8,
            ..Edns::default()
        });
        let wire = request.try_encode().unwrap();
        let mut key = KeyBuffer::default();
        let scanned = scan_query(&wire, &mut key).unwrap();
        let read = (query_flags(&request), scanned_query_flags(&scanned));
        assert_eq!(read, (expected, expected), "{bits:04b}");
    }
}
