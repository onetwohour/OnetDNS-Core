//! A binary of its own, as this test takes every extra worker place in the process.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::workers::Extra;
use onetdns_forward::{ForwardError, Forwarder, Upstream};
use onetdns_proto::{Message, Name, RecordType};

const PATIENCE: Duration = Duration::from_secs(30);

#[test]
fn a_query_whose_key_no_worker_can_fetch_fails_at_once() {
    let _held: Vec<Extra> = std::iter::from_fn(Extra::try_new).collect();
    let silent = onetdns_core::udp::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = silent.local_addr().unwrap();
    let upstream = Upstream::dnscrypt(addr, "2.dnscrypt-cert.test", [0; 32], None);
    let forwarder = Arc::new(Forwarder::with_upstreams(vec![upstream], PATIENCE));
    let request = Message::query(7, Name::from_str("sealed.test.").unwrap(), RecordType::A);
    let asked = Instant::now();
    assert_eq!(forwarder.resolve(&request).err(), Some(ForwardError::Busy));
    assert!(asked.elapsed() < PATIENCE / 2);
}
