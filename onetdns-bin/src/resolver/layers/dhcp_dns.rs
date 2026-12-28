//! Answers forward and reverse names from the DHCP lease pool.

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use onetdns_proto::{Message, Name, RData, Record, RecordType};

use super::{answer_message, outcome_to_option};
use crate::native::{ResolveOutcome, Resolver};
use onetdns_edge::dhcp::{hostname_key, valid_host_label, LeaseNameIndex, MAX_HOSTNAME};

/// A question lease data can answer.
enum LeaseQuestion<'a> {
    /// A or AAAA for a name one label under the local domain, with no dot in the label; holds that
    /// label.
    Host(&'a [u8]),
    /// PTR for an IPv4 reverse name.
    Reverse(Ipv4Addr),
}

/// The one rule for which questions the lease layer takes. Both names are uncompressed wire in any
/// case.
fn lease_question<'a>(qname: &'a [u8], qtype: u16, domain: &[u8]) -> Option<LeaseQuestion<'a>> {
    match RecordType(qtype) {
        RecordType::A | RecordType::AAAA => {
            let len = usize::from(*qname.first()?);
            let (label, rest) = qname.get(1..)?.split_at_checked(len)?;
            let host = len != 0 && !label.contains(&b'.') && rest.eq_ignore_ascii_case(domain);
            host.then_some(LeaseQuestion::Host(label))
        }
        RecordType::PTR => ipv4_reverse(qname).map(LeaseQuestion::Reverse),
        _ => None,
    }
}

/// `d.c.b.a.in-addr.arpa` with decimal labels and no leading zeros.
fn ipv4_reverse(qname: &[u8]) -> Option<Ipv4Addr> {
    const SUFFIX: &[u8] = b"\x07in-addr\x04arpa\x00";
    let mut octets = [0u8; 4];
    let mut rest = qname;
    for octet in octets.iter_mut().rev() {
        let (&len, tail) = rest.split_first()?;
        let (digits, tail) = tail.split_at_checked(usize::from(len))?;
        let canonical = matches!(digits, [b'0'] | [b'1'..=b'9', ..]);
        if !canonical || digits.len() > 3 || !digits.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let value = digits
            .iter()
            .fold(0u16, |value, digit| value * 10 + u16::from(digit - b'0'));
        *octet = u8::try_from(value).ok()?;
        rest = tail;
    }
    rest.eq_ignore_ascii_case(SUFFIX)
        .then(|| Ipv4Addr::from(octets))
}

fn local_domain(domain: &str) -> Option<Name> {
    Name::from_str(domain.trim().trim_end_matches('.'))
        .ok()
        .filter(|name| !name.is_root())
}

/// The questions the fast paths leave to this layer. Leases only hold addresses in the served
/// subnet, so reverse names outside it stay on the fast paths.
#[derive(Clone)]
pub(crate) struct LeaseNameScope {
    domain: Name,
    network: u32,
    mask: u32,
}

impl LeaseNameScope {
    /// None when the domain is empty or the root.
    pub(crate) fn new(domain: &str, server_ip: Ipv4Addr, mask: Ipv4Addr) -> Option<Self> {
        let mask = u32::from(mask);
        Some(Self {
            domain: local_domain(domain)?,
            network: u32::from(server_ip) & mask,
            mask,
        })
    }

    /// `qname` is uncompressed wire in any case.
    pub(crate) fn takes(&self, qname: &[u8], qtype: u16) -> bool {
        match lease_question(qname, qtype, self.domain.as_uncompressed_wire()) {
            Some(LeaseQuestion::Host(_)) => true,
            Some(LeaseQuestion::Reverse(ip)) => u32::from(ip) & self.mask == self.network,
            None => false,
        }
    }
}

pub struct DhcpDnsLayer {
    inner: Arc<dyn Resolver>,
    names: LeaseNameIndex,
    /// None disables name answers.
    domain: Option<Name>,
    /// Cap on answer TTLs.
    local_ttl: Arc<AtomicU32>,
}

impl DhcpDnsLayer {
    pub fn new(
        inner: Arc<dyn Resolver>,
        names: LeaseNameIndex,
        domain: &str,
        local_ttl: Arc<AtomicU32>,
    ) -> Self {
        DhcpDnsLayer {
            inner,
            names,
            domain: local_domain(domain),
            local_ttl,
        }
    }

    /// Never longer than the lease; None once it expired. Lease times are uptime seconds.
    fn lease_ttl(&self, expiry: u64, now: u64) -> Option<u32> {
        let remaining = expiry.saturating_sub(now).min(u64::from(u32::MAX)) as u32;
        (remaining > 0).then(|| self.local_ttl.load(Ordering::Acquire).min(remaining))
    }

    fn answer(&self, req: &Message, domain: &Name) -> Option<Message> {
        let q = req.questions.first()?;
        let record = match lease_question(
            q.name.as_uncompressed_wire(),
            q.qtype.0,
            domain.as_uncompressed_wire(),
        )? {
            LeaseQuestion::Host(host) => {
                let mut buf = [0u8; MAX_HOSTNAME];
                let key = hostname_key(host, &mut buf)?;
                if !self.names.may_hold_name(key) {
                    return None;
                }
                let now = onetdns_core::uptime().as_secs();
                let (ip, expiry) = self.names.read().address(key, now)?;
                let ttl = self.lease_ttl(expiry, now)?;
                (q.qtype == RecordType::A).then(|| Record::new(q.name.clone(), ttl, RData::A(ip)))
            }
            LeaseQuestion::Reverse(ip) => {
                if !self.names.may_hold_address(ip) {
                    return None;
                }
                let now = onetdns_core::uptime().as_secs();
                let (host, expiry) = {
                    let names = self.names.read();
                    let (host, expiry) = names.hostname(ip)?;
                    if !valid_host_label(host) {
                        return None;
                    }
                    (host.as_bytes().to_vec(), expiry)
                };
                let ttl = self.lease_ttl(expiry, now)?;
                let mut labels = Vec::with_capacity(domain.num_labels() + 1);
                labels.push(host);
                labels.extend(domain.labels().map(<[u8]>::to_vec));
                let target = Name::from_labels(labels).ok()?;
                Some(Record::new(q.name.clone(), ttl, RData::Ptr(target)))
            }
        };
        Some(answer_message(
            req.header.id,
            q.name.clone(),
            q.qtype,
            record.into_iter().collect(),
        ))
    }
}

impl Resolver for DhcpDnsLayer {
    fn resolve(&self, req: &Message) -> Option<Message> {
        outcome_to_option(self.resolve_outcome(req))
    }

    fn resolve_outcome(&self, req: &Message) -> ResolveOutcome {
        if let Some(answer) = self
            .domain
            .as_ref()
            .and_then(|domain| self.answer(req, domain))
        {
            return ResolveOutcome::Response(answer);
        }
        self.inner.resolve_outcome(req)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resolver::layers::test_support::*;
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;

    use onetdns_proto::{Message, Name, RData, RecordType};

    use crate::native::Resolver;
    use onetdns_edge::dhcp::{ClientIdentity, DhcpConfig, LeasePool};

    fn pool() -> LeasePool {
        LeasePool::new(&DhcpConfig {
            server_ip: Ipv4Addr::new(192, 168, 1, 1),
            range_start: Ipv4Addr::new(192, 168, 1, 100),
            range_end: Ipv4Addr::new(192, 168, 1, 200),
            subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
            router: Ipv4Addr::new(192, 168, 1, 1),
            dns: vec![Ipv4Addr::new(192, 168, 1, 1)],
            lease_secs: 3600,
            tftp_server: None,
            boot_file: None,
            domain_name: None,
            dnr: Vec::new(),
            lease_file: None,
            static_file: None,
        })
    }

    #[test]
    #[expect(clippy::too_many_lines)]
    fn dhcp_dns_forward_reverse_and_delegate() {
        let mut pool = pool();
        let first_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        pool.commit(
            &ClientIdentity::Hardware(first_mac),
            first_mac,
            u32::from(Ipv4Addr::new(192, 168, 1, 123)),
            Some("myhost".to_string()),
        );
        let second_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xfe];
        pool.commit(
            &ClientIdentity::Hardware(second_mac),
            second_mac,
            u32::from(Ipv4Addr::new(192, 168, 1, 124)),
            Some("�".to_string()),
        );
        let inner = Mock::new(9, 0);
        let local_ttl = Arc::new(AtomicU32::new(17));
        let layer = DhcpDnsLayer::new(
            inner.clone() as Arc<dyn Resolver>,
            pool.names(),
            "lan",
            local_ttl.clone(),
        );

        let r = layer.resolve(&query("MyHost.LAN", RecordType::A)).unwrap();
        assert_eq!(r.answers.len(), 1);
        assert_eq!(r.answers[0].ttl, 17);
        match &r.answers[0].rdata {
            RData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(192, 168, 1, 123)),
            other => panic!("A 레코드를 예상했지만 실제 값은 {other:?}입니다"),
        }

        let raw_name = Name::from_labels(vec![vec![0xff], b"lan".to_vec()]).unwrap();
        let raw_query = Message::query(2, raw_name, RecordType::A);
        let raw_response = layer.resolve(&raw_query).unwrap();
        assert_eq!(first_a(&raw_response), Ipv4Addr::new(9, 9, 9, 9));

        let before = inner.calls.load(Ordering::SeqCst);
        let r = layer
            .resolve(&query("myhost.lan", RecordType::AAAA))
            .unwrap();
        assert!(r.answers.is_empty());
        assert_eq!(inner.calls.load(Ordering::SeqCst), before, "AAAA 미위임");

        let r = layer
            .resolve(&query("123.1.168.192.in-addr.arpa", RecordType::PTR))
            .unwrap();
        assert_eq!(r.answers.len(), 1);
        match &r.answers[0].rdata {
            RData::Ptr(n) => assert_eq!(n.to_ascii_lower().trim_end_matches('.'), "myhost.lan"),
            other => panic!("PTR 기대, got {other:?}"),
        }
        assert_eq!(r.answers[0].ttl, 17);
        local_ttl.store(23, Ordering::Release);
        assert_eq!(
            layer
                .resolve(&query("myhost.lan", RecordType::A))
                .unwrap()
                .answers[0]
                .ttl,
            23,
            "DHCP DNS도 로컬 TTL 핫 변경을 공유"
        );
        local_ttl.store(u32::MAX, Ordering::Release);
        let lease_bounded = layer
            .resolve(&query("myhost.lan", RecordType::A))
            .unwrap()
            .answers[0]
            .ttl;
        assert!(
            (1..=3_600).contains(&lease_bounded),
            "DNS TTL이 남은 DHCP 임대를 넘으면 안 됨: {lease_bounded}"
        );
        local_ttl.store(0, Ordering::Release);
        assert_eq!(
            layer
                .resolve(&query("myhost.lan", RecordType::A))
                .unwrap()
                .answers[0]
                .ttl,
            0,
            "명시한 TTL 0은 현재 응답 전용으로 보존"
        );

        let before = inner.calls.load(Ordering::SeqCst);
        let _ = layer.resolve(&query("other.lan", RecordType::A));
        let _ = layer.resolve(&query("example.com", RecordType::A));
        let _ = layer.resolve(&query("deep.myhost.lan", RecordType::A));
        let _ = layer.resolve(&query("myhost.lan", RecordType::MX));
        let _ = layer.resolve(&query("123.1.168.192.in-addr.arpa", RecordType::A));
        assert_eq!(
            inner.calls.load(Ordering::SeqCst),
            before + 5,
            "임대가 답하지 않는 이름과 타입은 다음 계층으로 넘깁니다"
        );

        local_ttl.store(60, Ordering::Release);
        let late_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
        pool.commit(
            &ClientIdentity::Hardware(late_mac),
            late_mac,
            u32::from(Ipv4Addr::new(192, 168, 1, 150)),
            Some("Late".to_string()),
        );
        let late = layer.resolve(&query("late.lan", RecordType::A)).unwrap();
        assert_eq!(
            first_a(&late),
            Ipv4Addr::new(192, 168, 1, 150),
            "계층을 만든 뒤에 확정한 임대도 바로 답해야 합니다"
        );
        pool.release(
            &ClientIdentity::Hardware(first_mac),
            u32::from(Ipv4Addr::new(192, 168, 1, 123)),
        );
        let before = inner.calls.load(Ordering::SeqCst);
        let _ = layer.resolve(&query("myhost.lan", RecordType::A));
        let _ = layer.resolve(&query("123.1.168.192.in-addr.arpa", RecordType::PTR));
        assert_eq!(
            inner.calls.load(Ordering::SeqCst),
            before + 2,
            "반납한 임대의 이름과 역방향 이름은 더 답하지 않아야 합니다"
        );
    }

    #[test]
    /// A lease answers to its name, forward and reverse, only when the name is one label.
    fn a_name_that_is_not_one_label_has_no_records() {
        let mut pool = pool();
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let ip = u32::from(Ipv4Addr::new(192, 168, 1, 123));
        let identity = ClientIdentity::Hardware(mac);
        assert!(pool.commit(&identity, mac, ip, Some("my.host".to_string())));
        let inner = Mock::new(9, 0);
        let layer = DhcpDnsLayer::new(
            inner.clone() as Arc<dyn Resolver>,
            pool.names(),
            "lan",
            Arc::new(AtomicU32::new(17)),
        );

        let dotted = Name::from_labels(vec![b"my.host".to_vec(), b"lan".to_vec()]).unwrap();
        let _ = layer.resolve(&Message::query(2, dotted, RecordType::A));
        let _ = layer.resolve(&query("123.1.168.192.in-addr.arpa", RecordType::PTR));
        assert_eq!(
            inner.calls.load(Ordering::SeqCst),
            2,
            "한 레이블이 아닌 이름에 임대가 답했습니다"
        );
    }

    #[test]
    fn fast_paths_leave_exactly_the_lease_questions_to_the_layer() {
        let scope = LeaseNameScope::new(
            "Lan.",
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(255, 255, 255, 0),
        )
        .unwrap();
        let wire = |name: &str| {
            Name::from_str(name)
                .unwrap()
                .as_uncompressed_wire()
                .to_vec()
        };
        let takes = |name: &str, qtype: RecordType| scope.takes(&wire(name), qtype.0);

        assert!(takes("printer.lan", RecordType::A));
        assert!(takes("PRINTER.LAN", RecordType::AAAA));
        assert!(takes("7.1.168.192.in-addr.arpa", RecordType::PTR));
        assert!(takes("0.1.168.192.IN-ADDR.ARPA", RecordType::PTR));

        for (name, qtype, why) in [
            ("printer.lan", RecordType::HTTPS, "임대가 답하지 않는 타입"),
            ("lan", RecordType::A, "도메인 자체"),
            ("a.printer.lan", RecordType::A, "한 단계 아래가 아닌 이름"),
            ("printer.xlan", RecordType::A, "다른 도메인"),
            ("printer.example", RecordType::A, "무관한 이름"),
            ("7.1.168.10.in-addr.arpa", RecordType::PTR, "서브넷 밖 주소"),
            ("07.1.168.192.in-addr.arpa", RecordType::PTR, "앞자리 0"),
            (
                "256.1.168.192.in-addr.arpa",
                RecordType::PTR,
                "255를 넘는 옥텟",
            ),
            (
                "1.168.192.in-addr.arpa",
                RecordType::PTR,
                "옥텟이 모자란 이름",
            ),
            (
                "5.7.1.168.192.in-addr.arpa",
                RecordType::PTR,
                "옥텟이 넘치는 이름",
            ),
            (
                "+7.1.168.192.in-addr.arpa",
                RecordType::PTR,
                "숫자가 아닌 레이블",
            ),
        ] {
            assert!(
                !takes(name, qtype),
                "{why}({name})는 빠른 경로에 남아야 합니다"
            );
        }
        assert!(LeaseNameScope::new(".", Ipv4Addr::LOCALHOST, Ipv4Addr::BROADCAST).is_none());
    }
}
