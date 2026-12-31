use std::fmt;
use std::net::IpAddr;
use std::ops::Deref;

use crate::ipnet::{IpNet, NetIndex};
use crate::mac::{parse_mac, MacText};
use crate::token::TOKEN_PREFIX;

/// Not `onetdns_runtime::Transport`: same name, other variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Do53Udp,
    Do53Tcp,
    DoT,
    DoH,
    DoH3,
    DoQ,
    DnsCrypt,
}

impl Transport {
    pub const COUNT: usize = 7;

    pub fn is_encrypted(self) -> bool {
        !matches!(self, Transport::Do53Udp | Transport::Do53Tcp)
    }

    /// Equals the position in ALL.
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

    /// Dashboards and saved statistics use these names.
    pub const fn name(self) -> &'static str {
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

/// A feature that reads this must also close the wire fast path, which ignores clients.
#[derive(Debug, Clone, Copy)]
pub struct ClientInfo<'a> {
    /// The original client when the PROXY protocol was used.
    pub source_ip: IpAddr,

    pub client_id: Option<ClientId<'a>>,

    pub transport: Transport,

    pub authenticated: bool,
}

impl ClientInfo<'_> {
    pub fn detached(&self) -> Option<ClientInfo<'static>> {
        let client_id = match self.client_id {
            None => None,
            Some(ClientId::Neighbor(mac)) => Some(ClientId::Neighbor(mac)),
            Some(ClientId::Lease(mac)) => Some(ClientId::Lease(mac)),
            Some(ClientId::Relay(mac)) => Some(ClientId::Relay(mac)),
            Some(ClientId::Certificate(_) | ClientId::Token(_)) => return None,
        };
        Some(ClientInfo {
            source_ip: self.source_ip,
            client_id,
            transport: self.transport,
            authenticated: self.authenticated,
        })
    }
}

#[derive(Clone, Copy)]
pub enum ClientId<'a> {
    Certificate(&'a str),
    Token(&'a str),
    Neighbor(MacText),
    Lease(MacText),
    /// From a query of a relay in `edns_mac_trusted`.
    Relay(MacText),
}

impl ClientId<'_> {
    pub fn source(&self) -> ClientSource {
        match self {
            ClientId::Certificate(_) => ClientSource::Certificate,
            ClientId::Token(_) => ClientSource::Token,
            ClientId::Neighbor(_) => ClientSource::Neighbor,
            ClientId::Lease(_) => ClientSource::Lease,
            ClientId::Relay(_) => ClientSource::Relay,
        }
    }

    /// Anyone on the network can send another device's MAC address.
    pub fn is_verified(&self) -> bool {
        matches!(self, ClientId::Certificate(_) | ClientId::Token(_))
    }
}

impl Deref for ClientId<'_> {
    type Target = str;

    fn deref(&self) -> &str {
        match self {
            ClientId::Certificate(name) | ClientId::Token(name) => name,
            ClientId::Neighbor(mac) | ClientId::Lease(mac) | ClientId::Relay(mac) => mac.as_str(),
        }
    }
}

impl<'a> From<&'a str> for ClientId<'a> {
    fn from(name: &'a str) -> Self {
        if name.starts_with(TOKEN_PREFIX) {
            ClientId::Token(name)
        } else {
            ClientId::Certificate(name)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientSource {
    Address,
    Certificate,
    Token,
    Neighbor,
    Lease,
    Relay,
}

impl ClientSource {
    const ALL: [ClientSource; 6] = [
        ClientSource::Address,
        ClientSource::Certificate,
        ClientSource::Token,
        ClientSource::Neighbor,
        ClientSource::Lease,
        ClientSource::Relay,
    ];

    /// The query log stores these.
    pub const fn code(self) -> u8 {
        match self {
            ClientSource::Address => 1,
            ClientSource::Certificate => 2,
            ClientSource::Neighbor => 3,
            ClientSource::Lease => 4,
            ClientSource::Token => 5,
            ClientSource::Relay => 6,
        }
    }

    pub fn from_code(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|source| source.code() == code)
    }

    pub const fn name(self) -> &'static str {
        match self {
            ClientSource::Address => "addr",
            ClientSource::Certificate => "mtls",
            ClientSource::Token => "token",
            ClientSource::Neighbor => "mac",
            ClientSource::Lease => "dhcp",
            ClientSource::Relay => "edns-mac",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|source| source.name() == name)
    }
}

impl fmt::Debug for ClientId<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

pub fn canonical_client_id(text: &str) -> String {
    match parse_mac(text) {
        Some(mac) => MacText::new(mac).to_string(),
        None => text.trim().to_ascii_lowercase(),
    }
}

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

#[derive(Clone, Debug, Default)]
pub struct ClientIndex {
    nets: NetIndex,
    ids: Box<[(Box<str>, usize)]>,
}

impl ClientIndex {
    /// In list order.
    pub fn new<'a, I>(entries: impl IntoIterator<Item = (&'a [IpNet], I)>) -> Self
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        let mut nets = Vec::new();
        let mut ids = Vec::new();
        for (at, (entry_nets, entry_ids)) in entries.into_iter().enumerate() {
            nets.extend(entry_nets.iter().map(|net| (net, at)));
            ids.extend(
                entry_ids
                    .into_iter()
                    .map(|id| (canonical_client_id(id.as_ref()).into_boxed_str(), at)),
            );
        }
        ids.sort_unstable();
        ids.dedup_by(|later, kept| later.0 == kept.0);
        Self {
            nets: NetIndex::with_positions(nets),
            ids: ids.into_boxed_slice(),
        }
    }

    pub fn first(&self, client: &ClientInfo) -> Option<usize> {
        self.matched(client).map(|(at, _)| at)
    }

    /// An entry that both the ID and the address match is credited to the ID.
    pub fn matched(&self, client: &ClientInfo) -> Option<(usize, ClientSource)> {
        let by_id = client.client_id.and_then(|id| {
            let at = self
                .ids
                .binary_search_by(|(key, _)| (**key).cmp(&id))
                .ok()?;
            Some((self.ids[at].1, id.source()))
        });
        let by_address = self.nets.first(&client.source_ip);
        let by_address = by_address.map(|at| (at, ClientSource::Address));
        by_id
            .into_iter()
            .chain(by_address)
            .min_by_key(|(at, _)| *at)
    }

    pub fn lists(&self, id: &str) -> bool {
        self.ids
            .binary_search_by(|(key, _)| (**key).cmp(id))
            .is_ok()
    }
}

#[cfg(test)]
#[path = "../tests/unit/client.rs"]
mod tests;
