use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use onetdns_core::MutexExt;
use onetdns_proto::Message;
use onetdns_tls::TrustStore;

use super::{answer_for, wait_until};
use crate::sealed::{Fetched, KeyWait, Sealing};
use crate::trust::TlsCacheScope;
use crate::ForwardError;

pub(crate) const ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 7);

pub(crate) fn landed(wait: &KeyWait) -> Result<(), ForwardError> {
    assert!(wait_until(Duration::from_secs(10), || wait
        .landed()
        .is_some()));
    wait.landed().unwrap()
}

pub(crate) struct KeyServer {
    pub(crate) addr: SocketAddr,
    pub(crate) fetches: AtomicU8,
    pub(crate) refuses: AtomicBool,
    pub(crate) renew_in: Duration,
    pub(crate) fetching: Mutex<()>,
    pub(crate) deadline: OnceLock<Instant>,
}

impl KeyServer {
    pub(crate) fn renewed_in(renew_in: Duration) -> Arc<Self> {
        let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        let addr = socket.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut packet = [0; 512];
            while let Ok((len, from)) = socket.recv_from(&mut packet) {
                let query = Message::parse(&packet[1..len]).unwrap();
                let answer = answer_for(&query, ANSWER).try_encode().unwrap();
                let sealed = [&packet[..1], &answer].concat();
                socket.send_to(&sealed, from).unwrap();
            }
        });
        Arc::new(Self {
            addr,
            fetches: AtomicU8::new(0),
            refuses: AtomicBool::new(false),
            renew_in,
            fetching: Mutex::new(()),
            deadline: OnceLock::new(),
        })
    }

    pub(crate) fn fetched(&self) -> u8 {
        self.fetches.load(Ordering::SeqCst)
    }
}

impl Sealing for Arc<KeyServer> {
    type Key = u8;
    type Pending = ();

    const PROTOCOL: &'static str = "dnscrypt";
    const SENDS_ID: bool = true;

    fn server(&self) -> (SocketAddr, &str) {
        (self.addr, "keys.test")
    }

    fn fetch(
        &self,
        _: &Arc<TrustStore>,
        _: TlsCacheScope,
        deadline: Instant,
    ) -> Result<Fetched<u8>, ForwardError> {
        self.deadline.get_or_init(|| deadline);
        drop(self.fetching.lock_recover());
        let key = self.fetches.fetch_add(1, Ordering::SeqCst) + 1;
        if self.refuses.load(Ordering::SeqCst) {
            return Err(ForwardError::Io("no key today".into()));
        }
        Ok(Fetched::expiring(key, Duration::MAX, self.renew_in))
    }

    fn seal(&self, key: &u8, query: &[u8], _: bool) -> Result<(Vec<u8>, ()), ForwardError> {
        Ok(([&[*key], query].concat(), ()))
    }

    fn open(&self, key: &u8, (): &(), answer: &[u8]) -> Result<Vec<u8>, ForwardError> {
        let answer = answer
            .strip_prefix(&[*key])
            .ok_or(ForwardError::BadResponse)?;
        Ok(answer.to_vec())
    }

    fn shows_another_key(status: u16) -> bool {
        status == 401
    }
}
