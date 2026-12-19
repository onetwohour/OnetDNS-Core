//! Addresses a view gives the clients it serves for the names it lists.

use std::net::{Ipv4Addr, Ipv6Addr};

use onetdns_core::{ClientIds, ClientInfo, IpNet, NetIndex};

use super::GatePresence;

#[derive(Clone, Default)]
/// Names answered differently for chosen clients.
pub struct NativeView {
    pub nets: Vec<IpNet>,
    pub ids: ClientIds,

    pub local_a: Vec<(Vec<u8>, Ipv4Addr)>,
    pub local_aaaa: Vec<(Vec<u8>, Ipv6Addr)>,
}

/// Views indexed by name. A query gets the address of the first view, in configured order, that
/// lists its name and serves its client, so it never scans every view or name.
#[derive(Default)]
pub struct Views {
    /// Who each view serves, by view position.
    serves: Box<[(NetIndex, ClientIds)]>,
    a: Names<Ipv4Addr>,
    aaaa: Names<Ipv6Addr>,
}

impl Views {
    pub fn new(views: Vec<NativeView>) -> Self {
        let mut serves = Vec::with_capacity(views.len());
        let mut a = Vec::new();
        let mut aaaa = Vec::new();
        for (at, view) in views.into_iter().enumerate() {
            serves.push((NetIndex::new(&view.nets), view.ids));
            a.extend(
                view.local_a
                    .into_iter()
                    .map(|(name, ip)| (name.into(), at, ip)),
            );
            aaaa.extend(
                view.local_aaaa
                    .into_iter()
                    .map(|(name, ip)| (name.into(), at, ip)),
            );
        }
        Self {
            serves: serves.into_boxed_slice(),
            a: Names::new(a),
            aaaa: Names::new(aaaa),
        }
    }

    /// `key` is the query name's canonical key.
    pub fn a(&self, key: &[u8], client: &ClientInfo) -> Option<Ipv4Addr> {
        self.a.find(key, |view| self.serves(view, client))
    }

    pub fn aaaa(&self, key: &[u8], client: &ClientInfo) -> Option<Ipv6Addr> {
        self.aaaa.find(key, |view| self.serves(view, client))
    }

    fn serves(&self, view: usize, client: &ClientInfo) -> bool {
        let (nets, ids) = &self.serves[view];
        nets.contains(&client.source_ip) || ids.matches(client)
    }
}

impl GatePresence for Views {
    // A view that lists no names answers nothing.
    fn gate_present(&self) -> bool {
        !(self.a.is_empty() && self.aaaa.is_empty())
    }
}

/// Names with the view that lists each, sorted by name and then view, so a lookup meets the views
/// of one name in configured order.
struct Names<T>(Box<[(Box<[u8]>, usize, T)]>);

impl<T> Default for Names<T> {
    fn default() -> Self {
        Self(Box::default())
    }
}

impl<T: Copy> Names<T> {
    fn new(mut entries: Vec<(Box<[u8]>, usize, T)>) -> Self {
        entries.sort_by(|x, y| (&x.0, x.1).cmp(&(&y.0, y.1)));
        Self(entries.into_boxed_slice())
    }

    fn find(&self, key: &[u8], serves: impl Fn(usize) -> bool) -> Option<T> {
        let start = self.0.partition_point(|(name, ..)| &**name < key);
        self.0[start..]
            .iter()
            .take_while(|(name, ..)| &**name == key)
            .find(|(_, view, _)| serves(*view))
            .map(|&(_, _, address)| address)
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use onetdns_core::{ClientId, Transport};

    fn key(name: &str) -> Vec<u8> {
        onetdns_proto::Name::from_str(name).unwrap().canonical_key()
    }

    fn from(source: &str) -> ClientInfo<'static> {
        ClientInfo {
            source_ip: source.parse().unwrap(),
            client_id: None,
            transport: Transport::Do53Udp,
            authenticated: false,
        }
    }

    #[test]
    fn the_first_view_that_lists_a_name_and_serves_the_client_answers() {
        let views = Views::new(vec![
            NativeView {
                nets: vec!["192.0.2.1/32".parse().unwrap()],
                local_a: vec![(key("printer.lan"), Ipv4Addr::new(192, 168, 1, 5))],
                local_aaaa: vec![(key("nas.lan"), "fd00::5".parse().unwrap())],
                ..NativeView::default()
            },
            NativeView {
                nets: vec!["192.0.2.0/24".parse().unwrap()],
                ids: ["Kids"].into_iter().collect(),
                local_a: vec![
                    (key("scanner.lan"), Ipv4Addr::new(10, 0, 0, 9)),
                    (key("printer.lan"), Ipv4Addr::new(10, 0, 0, 5)),
                ],
                ..NativeView::default()
            },
        ]);
        let near = from("192.0.2.1");
        assert_eq!(
            views.a(&key("printer.lan"), &near),
            Some(Ipv4Addr::new(192, 168, 1, 5)),
            "두 뷰가 답하면 앞 뷰가 이겨야 합니다"
        );
        assert_eq!(
            views.a(&key("scanner.lan"), &near),
            Some(Ipv4Addr::new(10, 0, 0, 9)),
            "앞 뷰에 없는 이름은 뒤 뷰가 답해야 합니다"
        );
        assert_eq!(
            views.a(&key("printer.lan"), &from("192.0.2.2")),
            Some(Ipv4Addr::new(10, 0, 0, 5)),
            "앞 뷰가 맡지 않는 클라이언트는 뒤 뷰의 답을 받아야 합니다"
        );
        let kid = ClientInfo {
            client_id: Some(ClientId::Certificate("kids")),
            ..from("203.0.113.1")
        };
        assert_eq!(
            views.a(&key("printer.lan"), &kid),
            Some(Ipv4Addr::new(10, 0, 0, 5)),
            "ID 로 맡은 클라이언트도 그 뷰의 답을 받아야 합니다"
        );
        assert_eq!(
            views.aaaa(&key("nas.lan"), &near),
            Some("fd00::5".parse().unwrap())
        );
        assert_eq!(
            views.a(&key("nas.lan"), &near),
            None,
            "AAAA 로만 적은 이름은 A 질의에 답하지 않아야 합니다"
        );
        assert_eq!(
            views.a(&key("printer.lan"), &from("198.51.100.1")),
            None,
            "어느 뷰도 맡지 않는 클라이언트는 답을 받지 않아야 합니다"
        );
        assert_eq!(views.a(&key("other.lan"), &near), None);
    }

    #[test]
    fn only_a_view_that_lists_a_name_closes_the_fast_paths() {
        let everyone = |local_aaaa| {
            Views::new(vec![NativeView {
                nets: vec!["0.0.0.0/0".parse().unwrap()],
                local_aaaa,
                ..NativeView::default()
            }])
        };
        assert!(
            !everyone(vec![]).gate_present(),
            "이름이 없는 뷰는 아무것도 답하지 않으므로 빠른 경로를 닫지 않아야 합니다"
        );
        assert!(
            everyone(vec![(key("nas.lan"), "fd00::5".parse().unwrap())]).gate_present(),
            "AAAA 이름만 적은 뷰도 빠른 경로를 닫아야 합니다"
        );
    }
}
