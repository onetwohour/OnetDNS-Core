use std::net::SocketAddr;
use std::sync::Arc;

use onetdns_dnscrypt::relay;
use onetdns_dnscrypt::server::{open, Envelope, Packet};
use onetdns_runtime::stream::{Opened, QueryService};
use onetdns_runtime::Transport;

use super::{is_query, Server};

const TRANSPORT: Transport = Transport::DnsCryptUdp;

pub(super) struct DnscryptUdp(pub Arc<Server>);

impl QueryService for DnscryptUdp {
    /// None when the relay's target sealed the answer.
    type Envelope = Option<Envelope>;

    fn transport(&self) -> Transport {
        TRANSPORT
    }

    fn datagram_bytes(&self) -> usize {
        relay::MAX_ANONYMIZED
    }

    fn open<'d>(
        &self,
        datagram: &'d mut [u8],
        client: SocketAddr,
        reply: &mut Vec<u8>,
    ) -> Opened<'d, Self::Envelope> {
        let server = &*self.0;
        if server.handler.drops_source(client.ip()) {
            return Opened::Ignore;
        }
        let allowed = || server.allows(client, TRANSPORT);
        if let Some(relay) = &server.relay {
            if relay::is_anonymized(datagram) {
                let Some(forward) = relay.accept(datagram).filter(|_| allowed()) else {
                    return Opened::Ignore;
                };
                let relay = relay.clone();
                let send = move |promise: onetdns_runtime::stream::Promise| {
                    relay.send(forward, move |answer| promise.keep(answer.to_vec()));
                };
                return Opened::Elsewhere(None, Box::new(send));
            }
        }
        // No answer is longer than its query, so a forged source gains nothing.
        let largest = datagram.len();
        match open(&server.provider, datagram, largest, allowed) {
            Some(Packet::Query(packet, envelope)) if is_query(packet) => Opened::Query {
                packet,
                limit: envelope.longest_answer(),
                envelope: Some(envelope),
            },
            Some(Packet::Certificate(answer)) => {
                reply.extend_from_slice(&answer);
                Opened::Reply
            }
            _ => Opened::Ignore,
        }
    }

    fn seal(&self, envelope: Self::Envelope, answer: &mut Vec<u8>, out: &mut Vec<u8>) -> bool {
        let Some(envelope) = envelope else {
            std::mem::swap(answer, out);
            return true;
        };
        envelope.seal(answer, out)
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/transport/dnscrypt/udp.rs"]
mod tests;
