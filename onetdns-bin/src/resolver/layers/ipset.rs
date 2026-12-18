//! Adds answered addresses to Linux ipsets, so firewall or routing rules can follow names.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use onetdns_proto::{Message, RData};

use super::{configured_name_key, outcome_to_option};
use crate::native::{ResolveOutcome, Resolver};
use onetdns_proto::suffix_map::{SuffixMap, SPREAD};

/// The configured names and every name under them.
pub(crate) struct TrackedDomains(SuffixMap<()>);

impl TrackedDomains {
    pub(crate) fn new(domains: &[String]) -> Result<Self, String> {
        let mut keys = domains
            .iter()
            .map(|domain| {
                configured_name_key(domain)
                    .ok_or_else(|| format!("Invalid DNS name to track in ipset: {domain}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        keys.sort_unstable();
        keys.dedup();
        SuffixMap::new(keys.into_iter().map(|key| (key, ())).collect())
            .map(Self)
            .map_err(|_| "Too many DNS names to track in ipset".to_string())
    }

    /// `qname` is uncompressed wire in any case.
    pub(crate) fn covers(&self, qname: &[u8]) -> bool {
        self.0.any(qname)
    }
}

/// Slots per address family for the addresses already added.
const FRESH_SLOTS: usize = 1 << 13;
const TAG_BITS: u64 = !(u32::MAX as u64);

/// Addresses added recently, each until the answer that added it expires. A slot holds one address:
/// a tag in the high 32 bits (the IPv4 address itself, or the low half of a keyed hash for IPv6)
/// and the expiry in seconds since boot in the low 32. An address landing on a taken slot replaces it, which
/// costs only an extra add later. A check only loads, so an answer repeated on many cores leaves
/// the cache line shared.
struct Fresh {
    slots: Box<[AtomicU64]>,
    hasher: RandomState,
    seed: u64,
}

impl Fresh {
    fn new() -> Self {
        let hasher = RandomState::new();
        Self {
            slots: (0..FRESH_SLOTS).map(|_| AtomicU64::new(0)).collect(),
            seed: hasher.hash_one(0u8),
            hasher,
        }
    }

    /// The address's slot and its tag, already in place in the high bits.
    fn slot(&self, ip: IpAddr) -> (&AtomicU64, u64) {
        let (hash, tag) = match ip {
            // The tag is the whole address, so a seeded mix only has to spread the slots.
            IpAddr::V4(ip) => (
                (u64::from(u32::from(ip)) ^ self.seed).wrapping_mul(SPREAD),
                u32::from(ip),
            ),
            IpAddr::V6(ip) => {
                let hash = self.hasher.hash_one(ip);
                (hash, hash as u32)
            }
        };
        (
            &self.slots[(hash >> (64 - FRESH_SLOTS.trailing_zeros())) as usize],
            u64::from(tag) << 32,
        )
    }
}

/// One set and the addresses recently added to it.
struct Target {
    set: String,
    fresh: Fresh,
}

impl Target {
    fn new(set: Option<String>) -> Option<Self> {
        set.map(|set| Self {
            set,
            fresh: Fresh::new(),
        })
    }
}

/// An address to add, with the slot it claimed if it got one.
struct Due<'a> {
    set: &'a str,
    ip: IpAddr,
    claim: Option<(&'a AtomicU64, u64)>,
}

pub struct IpsetLayer {
    inner: Arc<dyn Resolver>,
    domains: TrackedDomains,
    v4: Option<Target>,
    v6: Option<Target>,
    /// `add_to_sets`; a test puts in one whose adds it can see.
    add: fn(&[Due<'_>]) -> Vec<Result<(), AddError>>,
}

impl IpsetLayer {
    pub fn new(
        inner: Arc<dyn Resolver>,
        set_v4: Option<String>,
        set_v6: Option<String>,
        domains: &[String],
    ) -> Result<Self, String> {
        Ok(IpsetLayer {
            inner,
            domains: TrackedDomains::new(domains)?,
            v4: Target::new(set_v4),
            v6: Target::new(set_v6),
            add: add_to_sets,
        })
    }

    /// Answer addresses not added since their last answer expired. Each claims its slot first, so
    /// an answer on another core meanwhile does not add it again.
    fn due(&self, resp: &Message, now: u32) -> Vec<Due<'_>> {
        let mut due = Vec::new();
        for record in &resp.answers {
            let (ip, target) = match record.rdata {
                RData::A(ip) => (IpAddr::V4(ip), &self.v4),
                RData::Aaaa(ip) => (IpAddr::V6(ip), &self.v6),
                _ => continue,
            };
            let Some(target) = target else {
                continue;
            };
            let (slot, tag) = target.fresh.slot(ip);
            let fresh = |word: u64| word & TAG_BITS == tag && word as u32 > now;
            let seen = slot.load(Ordering::Relaxed);
            if fresh(seen) {
                continue;
            }
            let mark = tag | u64::from(now.saturating_add(record.ttl));
            let claim =
                match slot.compare_exchange(seen, mark, Ordering::Relaxed, Ordering::Relaxed) {
                    Ok(_) => Some((slot, mark)),
                    Err(current) if fresh(current) => continue,
                    Err(_) => None,
                };
            due.push(Due {
                set: &target.set,
                ip,
                claim,
            });
        }
        due
    }

    fn add_answers(&self, resp: &Message) {
        let now = u32::try_from(onetdns_core::uptime().as_secs()).unwrap_or(u32::MAX);
        let due = self.due(resp, now);
        if !due.is_empty() {
            settle(&due, (self.add)(&due));
        }
    }
}

/// Reports failed adds and frees their slots, so the next answer tries again.
fn settle(due: &[Due<'_>], results: Vec<Result<(), AddError>>) {
    for (entry, result) in due.iter().zip(results) {
        if let Err(error) = result {
            onetdns_core::warn!(event = "ipset.update_failed", set = entry.set, ip = %entry.ip, %error, "Could not add an address to ipset");
            if let Some((slot, mark)) = entry.claim {
                // Leaves the slot alone if another address took it since.
                let _ = slot.compare_exchange(mark, 0, Ordering::Relaxed, Ordering::Relaxed);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
enum AddError {
    /// An errno, or an ipset code from 4096 up.
    Refused(i32),
    Socket(i32),
    NoReply,
}

impl std::fmt::Display for AddError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(code) if *code < 4096 => {
                write!(f, "{}", std::io::Error::from_raw_os_error(*code))
            }
            Self::Refused(code) => write!(f, "ipset error {code}"),
            Self::Socket(code) => write!(f, "{}", std::io::Error::from_raw_os_error(*code)),
            Self::NoReply => f.write_str("the kernel did not answer"),
        }
    }
}

#[cfg(target_os = "linux")]
use netlink::add as add_to_sets;

#[cfg(not(target_os = "linux"))]
fn add_to_sets(due: &[Due<'_>]) -> Vec<Result<(), AddError>> {
    vec![Err(AddError::NoReply); due.len()]
}

/// ipset commands over netfilter netlink, in the form the `ipset` tool sends them.
#[cfg(target_os = "linux")]
mod netlink {
    use std::net::IpAddr;

    use super::{AddError, Due};

    // Values from linux/netlink.h and linux/netfilter/ipset/ip_set.h.
    const NLM_F_REQUEST: u16 = 1;
    const NLM_F_ACK: u16 = 4;
    const NLMSG_ERROR: u16 = 2;
    const NLA_F_NESTED: u16 = 1 << 15;
    const NLA_F_NET_BYTEORDER: u16 = 1 << 14;
    const NFNL_SUBSYS_IPSET: u16 = 6;
    const IPSET_CMD_ADD: u16 = 9;
    const IPSET_PROTOCOL: u8 = 6;
    const IPSET_ATTR_PROTOCOL: u16 = 1;
    const IPSET_ATTR_SETNAME: u16 = 2;
    const IPSET_ATTR_DATA: u16 = 7;
    const IPSET_ATTR_IP: u16 = 1;
    const IPSET_ATTR_IPADDR_IPV4: u16 = 1;
    const IPSET_ATTR_IPADDR_IPV6: u16 = 2;
    const NLMSG_HDRLEN: usize = 16;

    fn align(buf: &mut Vec<u8>) {
        buf.resize(buf.len().next_multiple_of(4), 0);
    }

    fn put_attr(buf: &mut Vec<u8>, kind: u16, parts: &[&[u8]]) {
        let len = 4 + parts.iter().map(|part| part.len()).sum::<usize>();
        buf.extend_from_slice(&(len as u16).to_ne_bytes());
        buf.extend_from_slice(&kind.to_ne_bytes());
        for part in parts {
            buf.extend_from_slice(part);
        }
        align(buf);
    }

    fn begin_nested(buf: &mut Vec<u8>, kind: u16) -> usize {
        let at = buf.len();
        buf.extend_from_slice(&[0, 0]);
        buf.extend_from_slice(&(kind | NLA_F_NESTED).to_ne_bytes());
        at
    }

    fn end_nested(buf: &mut [u8], at: usize) {
        let len = (buf.len() - at) as u16;
        buf[at..at + 2].copy_from_slice(&len.to_ne_bytes());
    }

    /// Without `NLM_F_EXCL`, so an address already in the set is not an error and gets the set's
    /// timeout again.
    pub(super) fn encode_add(buf: &mut Vec<u8>, seq: u32, set: &str, ip: IpAddr) {
        let start = buf.len();
        buf.extend_from_slice(&[0; 4]);
        buf.extend_from_slice(&((NFNL_SUBSYS_IPSET << 8) | IPSET_CMD_ADD).to_ne_bytes());
        buf.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
        buf.extend_from_slice(&seq.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes());
        let family = match ip {
            IpAddr::V4(_) => libc::AF_INET as u8,
            IpAddr::V6(_) => libc::AF_INET6 as u8,
        };
        // nfgenmsg: family, NFNETLINK_V0, resource id 0.
        buf.extend_from_slice(&[family, 0, 0, 0]);
        put_attr(buf, IPSET_ATTR_PROTOCOL, &[&[IPSET_PROTOCOL]]);
        put_attr(buf, IPSET_ATTR_SETNAME, &[set.as_bytes(), &[0]]);
        let data = begin_nested(buf, IPSET_ATTR_DATA);
        let address = begin_nested(buf, IPSET_ATTR_IP);
        match ip {
            IpAddr::V4(ip) => put_attr(
                buf,
                IPSET_ATTR_IPADDR_IPV4 | NLA_F_NET_BYTEORDER,
                &[&ip.octets()],
            ),
            IpAddr::V6(ip) => put_attr(
                buf,
                IPSET_ATTR_IPADDR_IPV6 | NLA_F_NET_BYTEORDER,
                &[&ip.octets()],
            ),
        }
        end_nested(buf, address);
        end_nested(buf, data);
        let len = (buf.len() - start) as u32;
        buf[start..start + 4].copy_from_slice(&len.to_ne_bytes());
    }

    /// Fills `results[seq - 1]` from each acknowledgement in `reply`.
    pub(super) fn read_acks(mut reply: &[u8], results: &mut [Result<(), AddError>]) -> usize {
        let mut answered = 0;
        while reply.len() >= NLMSG_HDRLEN {
            let word = |at: usize| {
                u32::from_ne_bytes([reply[at], reply[at + 1], reply[at + 2], reply[at + 3]])
            };
            let len = word(0) as usize;
            if len < NLMSG_HDRLEN || len > reply.len() {
                break;
            }
            let kind = u16::from_ne_bytes([reply[4], reply[5]]);
            let seq = word(8) as usize;
            if kind == NLMSG_ERROR && len >= NLMSG_HDRLEN + 4 {
                let error = word(NLMSG_HDRLEN) as i32;
                if let Some(slot) = seq.checked_sub(1).and_then(|index| results.get_mut(index)) {
                    if *slot == Err(AddError::NoReply) {
                        *slot = if error == 0 {
                            Ok(())
                        } else {
                            Err(AddError::Refused(error.saturating_neg()))
                        };
                        answered += 1;
                    }
                }
            }
            reply = reply.get(len.next_multiple_of(4)..).unwrap_or_default();
        }
        answered
    }

    /// Bounds the acknowledgements queued at once to well under a socket's receive buffer.
    const REQUESTS_PER_SEND: usize = 64;

    /// Requests are sent in groups. The kernel handles them inside the send, so their
    /// acknowledgements are already queued when it returns and reading them never waits.
    pub(super) fn add(due: &[Due<'_>]) -> Vec<Result<(), AddError>> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

        let socket_error = || {
            Err(AddError::Socket(
                std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
            ))
        };
        let mut results = vec![Err(AddError::NoReply); due.len()];
        // SAFETY: socket takes no pointers; the result is checked before use.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_NETFILTER,
            )
        };
        if fd < 0 {
            results.fill(socket_error());
            return results;
        }
        // SAFETY: fd is a descriptor this function just opened and nothing else owns.
        let socket = unsafe { OwnedFd::from_raw_fd(fd) };
        let one: libc::c_int = 1;
        // SAFETY: optval points to a c_int that lives for the call. Kernels without the option
        // echo each request in its acknowledgement, which only makes them longer.
        unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_NETLINK,
                libc::NETLINK_CAP_ACK,
                (&raw const one).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        // SAFETY: all-zero bits are a valid sockaddr_nl; port 0 is the kernel.
        let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let mut request = Vec::with_capacity(REQUESTS_PER_SEND * 64);
        let mut reply = [0u8; 4096];
        for (group, chunk) in due.chunks(REQUESTS_PER_SEND).enumerate() {
            let first = group * REQUESTS_PER_SEND;
            request.clear();
            for (offset, entry) in chunk.iter().enumerate() {
                encode_add(
                    &mut request,
                    (first + offset + 1) as u32,
                    entry.set,
                    entry.ip,
                );
            }
            // SAFETY: request and kernel outlive the call and their lengths are passed with them.
            let sent = unsafe {
                libc::sendto(
                    socket.as_raw_fd(),
                    request.as_ptr().cast(),
                    request.len(),
                    0,
                    (&raw const kernel).cast(),
                    std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if sent < 0 {
                results[first..].fill(socket_error());
                return results;
            }
            let mut pending = chunk.len();
            while pending > 0 {
                // SAFETY: reply outlives the call and its length is passed with it.
                let received = unsafe {
                    libc::recv(
                        socket.as_raw_fd(),
                        reply.as_mut_ptr().cast(),
                        reply.len(),
                        libc::MSG_DONTWAIT,
                    )
                };
                let Ok(received) = usize::try_from(received) else {
                    break;
                };
                if received == 0 {
                    break;
                }
                pending = pending.saturating_sub(read_acks(&reply[..received], &mut results));
            }
        }
        results
    }
}

impl Resolver for IpsetLayer {
    fn resolve(&self, req: &Message) -> Option<Message> {
        outcome_to_option(self.resolve_outcome(req))
    }

    fn resolve_outcome(&self, req: &Message) -> ResolveOutcome {
        let resp = match self.inner.resolve_outcome(req) {
            ResolveOutcome::Response(resp) => resp,
            // The sets serve every client, and the rule withholds these addresses from the clients
            // it applies to.
            outcome @ (ResolveOutcome::NsRule(..) | ResolveOutcome::Failure(_)) => return outcome,
        };
        if req
            .questions
            .first()
            .is_some_and(|q| self.domains.covers(q.name.as_uncompressed_wire()))
        {
            self.add_answers(&resp);
        }
        ResolveOutcome::Response(resp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resolver::layers::test_support::*;

    use onetdns_proto::{Name, Record, RecordType};

    use crate::native::Resolver;

    fn wire(name: &str) -> Vec<u8> {
        Name::from_str(name)
            .unwrap()
            .as_uncompressed_wire()
            .to_vec()
    }

    #[test]
    fn tracked_domains_cover_names_under_them_and_tolerate_repeats() {
        let domains = TrackedDomains::new(&[
            "ads.example".to_string(),
            "Video.Test.".to_string(),
            "ADS.example".to_string(),
        ])
        .unwrap();
        let covers = |name: &str| domains.covers(&wire(name));
        assert!(covers("x.y.ADS.example"));
        assert!(covers("cdn.video.test"));
        assert!(!covers("notads.example"));
        assert!(!covers("example"));
        assert!(TrackedDomains::new(&["bad..name".to_string()]).is_err());
        assert!(
            TrackedDomains::new(&[".".to_string()])
                .unwrap()
                .covers(&wire("any.example")),
            "루트를 추적하면 모든 이름이 대상입니다"
        );
    }

    fn v4_layer() -> IpsetLayer {
        IpsetLayer::new(
            Mock::new(1, 0),
            Some("onetdns-test-absent".into()),
            None,
            &["ads.example".to_string()],
        )
        .unwrap()
    }

    fn answer() -> Message {
        let name = Name::from_str("ads.example").unwrap();
        let mut answer = Message::query(1, name.clone(), RecordType::A);
        answer.answers = vec![
            Record::new(name.clone(), 60, RData::A("192.0.2.1".parse().unwrap())),
            Record::new(name.clone(), 0, RData::A("192.0.2.2".parse().unwrap())),
            Record::new(name, 60, RData::Aaaa("2001:db8::1".parse().unwrap())),
        ];
        answer
    }

    fn v4(last: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, last])
    }

    #[test]
    fn an_address_goes_in_again_only_after_the_answer_that_added_it_expires() {
        let layer = v4_layer();
        let answer = answer();
        let due = |now: u32| -> Vec<IpAddr> {
            layer
                .due(&answer, now)
                .into_iter()
                .map(|due| due.ip)
                .collect()
        };
        assert_eq!(
            due(100),
            [v4(1), v4(2)],
            "IPv6 세트가 없으면 AAAA는 넣지 않습니다"
        );
        assert_eq!(due(100), [v4(2)], "TTL 0 주소만 매번 다시 넣습니다");
        assert_eq!(
            due(161),
            [v4(1), v4(2)],
            "응답 TTL이 지나면 커널에서 빠졌을 수 있으므로 다시 넣습니다"
        );
    }

    #[test]
    fn a_failed_add_leaves_the_address_due() {
        let layer = v4_layer();
        let answer = answer();
        let due = layer.due(&answer, 100);
        settle(&due, vec![Ok(()), Err(AddError::NoReply)]);
        assert_eq!(
            layer
                .due(&answer, 100)
                .into_iter()
                .map(|due| due.ip)
                .collect::<Vec<_>>(),
            [v4(2)],
            "넣지 못한 주소를 넣은 것으로 기억하면 다음 응답에서도 빠집니다"
        );
        settle(&layer.due(&answer, 100), vec![Err(AddError::NoReply)]);
        let due = layer.due(&answer, 161);
        settle(&due, vec![Err(AddError::NoReply); 2]);
        assert_eq!(layer.due(&answer, 161).len(), 2);
    }

    /// Takes every add, so the test sees which addresses the layer added.
    fn watched(layer: IpsetLayer) -> IpsetLayer {
        IpsetLayer {
            add: |due| vec![Ok(()); due.len()],
            ..layer
        }
    }

    fn added(layer: &IpsetLayer) -> usize {
        let fresh = &layer.v4.as_ref().unwrap().fresh;
        fresh
            .slots
            .iter()
            .filter(|slot| slot.load(Ordering::Relaxed) != 0)
            .count()
    }

    #[test]
    fn untracked_answers_pass_through_untouched() {
        let layer = watched(v4_layer());
        let r = layer
            .resolve(&query("other.example", RecordType::A))
            .unwrap();
        assert!(!r.answers.is_empty());
        assert_eq!(
            added(&layer),
            0,
            "추적하지 않는 이름의 주소는 넣지 않습니다"
        );
        layer.resolve(&query("ads.example", RecordType::A)).unwrap();
        assert_eq!(added(&layer), 1, "추적하는 이름의 주소는 넣어야 합니다");
    }

    #[test]
    /// The sets serve every client, and the rule withholds these addresses from the clients it
    /// applies to.
    fn addresses_that_came_with_a_nameserver_rule_are_not_added() {
        struct Ruled;
        impl Resolver for Ruled {
            fn resolve(&self, _req: &Message) -> Option<Message> {
                None
            }

            fn resolve_outcome(&self, req: &Message) -> ResolveOutcome {
                let answer = Mock::new(1, 0).resolve(req).unwrap();
                ResolveOutcome::NsRule(answer, onetdns_core::FilterVerdict::Drop)
            }
        }
        let layer = IpsetLayer {
            inner: Arc::new(Ruled),
            ..watched(v4_layer())
        };
        assert!(matches!(
            layer.resolve_outcome(&query("ads.example", RecordType::A)),
            ResolveOutcome::NsRule(..)
        ));
        assert_eq!(added(&layer), 0, "규칙이 붙은 답의 주소를 넣으면 안 됩니다");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn netlink_add_matches_the_ipset_wire_format() {
        let mut buf = Vec::new();
        netlink::encode_add(&mut buf, 7, "t4", "192.0.2.1".parse().unwrap());
        let mut want = Vec::new();
        let u16s = |want: &mut Vec<u8>, values: &[u16]| {
            for value in values {
                want.extend_from_slice(&value.to_ne_bytes());
            }
        };
        want.extend_from_slice(&52u32.to_ne_bytes());
        u16s(&mut want, &[0x0609, 1 | 4]);
        want.extend_from_slice(&7u32.to_ne_bytes());
        want.extend_from_slice(&0u32.to_ne_bytes());
        want.extend_from_slice(&[2, 0, 0, 0]);
        u16s(&mut want, &[5, 1]);
        want.extend_from_slice(&[6, 0, 0, 0]);
        u16s(&mut want, &[7, 2]);
        want.extend_from_slice(b"t4\0\0");
        u16s(&mut want, &[16, 0x8007, 12, 0x8001, 8, 0x4001]);
        want.extend_from_slice(&[192, 0, 2, 1]);
        assert_eq!(buf, want);

        let mut v6 = Vec::new();
        netlink::encode_add(&mut v6, 1, "t6", "2001:db8::1".parse().unwrap());
        assert_eq!(v6.len(), 64);
        assert_eq!(v6[16], 10, "nfgenmsg 주소 계열은 AF_INET6입니다");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn netlink_acks_fill_results_by_sequence() {
        let ack = |seq: u32, error: i32| {
            let mut out = Vec::new();
            out.extend_from_slice(&36u32.to_ne_bytes());
            out.extend_from_slice(&2u16.to_ne_bytes());
            out.extend_from_slice(&0u16.to_ne_bytes());
            out.extend_from_slice(&seq.to_ne_bytes());
            out.extend_from_slice(&0u32.to_ne_bytes());
            out.extend_from_slice(&error.to_ne_bytes());
            out.extend_from_slice(&[0; 16]);
            out
        };
        let mut results = vec![Err(AddError::NoReply); 3];
        let mut reply = ack(2, -2);
        reply.extend(ack(1, 0));
        reply.extend(ack(9, 0));
        assert_eq!(netlink::read_acks(&reply, &mut results), 2);
        assert_eq!(
            results,
            [Ok(()), Err(AddError::Refused(2)), Err(AddError::NoReply)],
            "범위 밖 순번은 무시하고 답이 없는 요청은 실패로 남깁니다"
        );
    }

    /// Needs CAP_NET_ADMIN and a hash:ip set named `onetdns-test4`, e.g. in `unshare -rn`.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore]
    fn netlink_add_reaches_a_real_set() {
        let due: Vec<Due<'_>> = (0..200u8)
            .map(|last| ("onetdns-test4", IpAddr::from([198, 51, 100, last])))
            .chain([("onetdns-missing", IpAddr::from([198, 51, 100, 1]))])
            .map(|(set, ip)| Due {
                set,
                ip,
                claim: None,
            })
            .collect();
        let results = add_to_sets(&due);
        assert!(results[..200].iter().all(Result::is_ok), "{results:?}");
        assert!(
            matches!(results[200], Err(AddError::Refused(_))),
            "없는 세트는 커널이 거절해야 합니다: {:?}",
            results[200]
        );
    }
}
