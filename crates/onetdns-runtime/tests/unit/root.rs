use super::Transport;

#[test]
fn only_multi_message_stream_transports_advertise_zone_transfer() {
    assert!(Transport::Do53Tcp.supports_xfr());
    assert!(Transport::DoT.supports_xfr());
    assert!(!Transport::DoQ.supports_xfr());
    assert!(!Transport::DoH.supports_xfr());
    assert!(!Transport::DoH3.supports_xfr());
}
