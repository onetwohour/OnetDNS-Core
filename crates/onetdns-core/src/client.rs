//! Requester identity for policy decisions. Each transport parses its own protocol and passes only
//! what policy needs into the shared pipeline.

use std::fmt;
use std::net::IpAddr;
use std::ops::Deref;

use crate::mac::{parse_mac, MacText};

/// Not onetdns_runtime::Transport: same name, different variants, and neither re-exports the other.
/// Do not swap them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// The only transport the wire fast path serves.
    Do53Udp,
    Do53Tcp,
    DoT,
    DoH,
    DoH3,
    DoQ,
    DnsCrypt,
}

impl Transport {
    /// Length of per-transport stats arrays.
    pub const COUNT: usize = 7;

    /// Decides whether padding applies.
    pub fn is_encrypted(self) -> bool {
        !matches!(self, Transport::Do53Udp | Transport::Do53Tcp)
    }

    /// In 0..COUNT and equal to the position in ALL; a mismatch mixes one transport's stats into
    /// another's.
    pub fn index(self) -> usize {
        match self {
            Transport::Do53Udp => 0,
            Transport::Do53Tcp => 1,
            Transport::DoT => 2,
            Transport::DoH => 3,
            Transport::DoH3 => 4,
            Transport::DoQ => 5,
            Transport::DnsCrypt => 6,
        }
    }

    /// Log and metric label. It is part of metric names, so changing it breaks dashboards.
    pub fn name(self) -> &'static str {
        match self {
            Transport::Do53Udp => "do53-udp",
            Transport::Do53Tcp => "do53-tcp",
            Transport::DoT => "dot",
            Transport::DoH => "doh",
            Transport::DoH3 => "doh3",
            Transport::DoQ => "doq",
            Transport::DnsCrypt => "dnscrypt",
        }
    }

    /// In index() order.
    pub const ALL: [Transport; Self::COUNT] = [
        Transport::Do53Udp,
        Transport::Do53Tcp,
        Transport::DoT,
        Transport::DoH,
        Transport::DoH3,
        Transport::DoQ,
        Transport::DnsCrypt,
    ];
}

/// Inputs to ACL, rate limiting, filtering, and policy decisions. A feature whose response depends
/// on a value here must register with the wire fast path's eligibility gate: the fast path caches
/// only responses that do not vary by client.
#[derive(Debug, Clone, Copy)]
pub struct ClientInfo<'a> {
    /// The original client when the PROXY protocol was used.
    pub source_ip: IpAddr,

    pub client_id: Option<ClientId<'a>>,

    pub transport: Transport,

    /// Verified at the transport by a client certificate or pre-shared credential.
    pub authenticated: bool,
}

impl ClientInfo<'_> {
    /// The same client for keeping past the query; None when its ID is borrowed.
    pub fn detached(&self) -> Option<ClientInfo<'static>> {
        let client_id = match self.client_id {
            None => None,
            Some(ClientId::Mac(mac)) => Some(ClientId::Mac(mac)),
            Some(ClientId::Name(_)) => return None,
        };
        Some(ClientInfo {
            source_ip: self.source_ip,
            client_id,
            transport: self.transport,
            authenticated: self.authenticated,
        })
    }
}

/// A name the transport verified, borrowed from its connection, or the hardware address the
/// neighbor table gives for the source address.
#[derive(Clone, Copy)]
pub enum ClientId<'a> {
    Name(&'a str),
    Mac(MacText),
}

impl Deref for ClientId<'_> {
    type Target = str;

    fn deref(&self) -> &str {
        match self {
            ClientId::Name(name) => name,
            ClientId::Mac(mac) => mac.as_str(),
        }
    }
}

impl<'a> From<&'a str> for ClientId<'a> {
    fn from(name: &'a str) -> Self {
        ClientId::Name(name)
    }
}

impl fmt::Debug for ClientId<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

/// The one spelling client IDs are compared in: a hardware address as `MacText` writes it,
/// anything else in lowercase. A query's `ClientId` is already in it; IDs from configuration or
/// typed by a person are turned into it once, so matching compares bytes.
pub fn canonical_client_id(text: &str) -> String {
    match parse_mac(text) {
        Some(mac) => MacText::new(mac).to_string(),
        None => text.trim().to_ascii_lowercase(),
    }
}

/// Client IDs in `canonical_client_id` spelling, sorted so a query's ID is found by bytes.
#[derive(Clone, Debug, Default)]
pub struct ClientIds(Box<[Box<str>]>);

impl ClientIds {
    pub fn matches(&self, client: &ClientInfo) -> bool {
        client
            .client_id
            .as_deref()
            .is_some_and(|id| self.0.binary_search_by(|key| (**key).cmp(id)).is_ok())
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<S: AsRef<str>> FromIterator<S> for ClientIds {
    fn from_iter<I: IntoIterator<Item = S>>(ids: I) -> Self {
        let mut ids: Vec<Box<str>> = ids
            .into_iter()
            .map(|id| canonical_client_id(id.as_ref()).into_boxed_str())
            .collect();
        ids.sort_unstable();
        ids.dedup();
        Self(ids.into_boxed_slice())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_client_id_has_one_spelling() {
        for (written, canonical) in [
            ("AA-BB-CC-DD-EE-0F", "aa:bb:cc:dd:ee:0f"),
            (" aa:BB:cc:DD:ee:0F ", "aa:bb:cc:dd:ee:0f"),
            ("MTLS:04AB", "mtls:04ab"),
            (" Laptop-1\t", "laptop-1"),
        ] {
            assert_eq!(canonical_client_id(written), canonical, "{written:?}");
        }
        let neighbor = ClientId::Mac(MacText::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f]));
        assert_eq!(
            canonical_client_id(&neighbor),
            &*neighbor,
            "이웃 표가 주는 ID 는 이미 표준 표기여야 합니다"
        );
    }

    #[test]
    fn client_ids_match_a_query_however_the_ids_were_written() {
        // In descending order, so only a sorted set finds them all.
        let ids: ClientIds = ["TV", "mtls:04AB", "Laptop", "laptop", "AA-BB-CC-DD-EE-0F"]
            .into_iter()
            .collect();
        let client = |client_id| ClientInfo {
            source_ip: "192.0.2.1".parse().unwrap(),
            client_id,
            transport: Transport::DoT,
            authenticated: false,
        };
        for id in [
            ClientId::Name("tv"),
            ClientId::Name("mtls:04ab"),
            ClientId::Name("laptop"),
            ClientId::Mac(MacText::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f])),
        ] {
            assert!(ids.matches(&client(Some(id))), "{id:?}");
        }
        for other in [Some(ClientId::Name("kids")), None] {
            assert!(
                !ids.matches(&client(other)),
                "목록에 없는 ID 나 ID 가 없는 질의는 맞지 않아야 합니다: {other:?}"
            );
        }
    }

    #[test]
    fn only_a_client_without_a_borrowed_id_outlives_its_query() {
        let anonymous = ClientInfo {
            source_ip: "192.0.2.1".parse().unwrap(),
            client_id: None,
            transport: Transport::DoT,
            authenticated: true,
        };
        let device = ClientInfo {
            client_id: Some(ClientId::Mac(MacText::new([
                0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f,
            ]))),
            ..anonymous
        };
        for client in [anonymous, device] {
            let kept = client
                .detached()
                .expect("빌린 ID 가 없는 클라이언트는 질의 뒤까지 둘 수 있어야 합니다");
            assert_eq!(
                (
                    kept.source_ip,
                    kept.client_id.as_deref(),
                    kept.transport,
                    kept.authenticated
                ),
                (
                    client.source_ip,
                    client.client_id.as_deref(),
                    client.transport,
                    client.authenticated
                ),
                "질의 뒤까지 둘 클라이언트는 원래 값을 그대로 가져야 합니다"
            );
        }
        let named = ClientInfo {
            client_id: Some(ClientId::Name("laptop")),
            ..anonymous
        };
        assert!(
            named.detached().is_none(),
            "연결에서 빌린 ID 는 질의 뒤까지 둘 수 없어야 합니다"
        );
    }
}
