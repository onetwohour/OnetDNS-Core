use super::*;

use onetdns_core::Transport;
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
