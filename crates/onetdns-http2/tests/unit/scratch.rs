use super::*;

#[test]
fn a_buffer_past_a_dns_message_is_not_kept() {
    for (size, kept) in [(MAX_DNS_MESSAGE, MAX_DNS_MESSAGE), (MAX_DNS_MESSAGE + 1, 0)] {
        lend(|bytes| *bytes = Vec::with_capacity(size));
        assert_eq!(lend(|bytes| bytes.capacity()), kept);
    }
}
