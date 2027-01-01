use super::*;

use std::sync::atomic::{AtomicUsize, Ordering};

use onetdns_core::poll::Poller;
use onetdns_runtime::{Handler, Lane};

use crate::transport::listeners::ListenerSet;

impl ListenerSet {
    pub(in crate::transport) fn loops(&self) -> [Option<usize>; 2] {
        let loops = [&self.sockets.udp_streams, &self.sockets.streams];
        loops.map(|loops| loops.lock_recover().as_ref().map(|(count, _)| *count))
    }

    /// With a loop of each kind that has nothing to do; the function tells whether both ran.
    pub(crate) fn idle() -> (Arc<Self>, impl Fn() -> bool) {
        let set = Self::default();
        let rounds = [Arc::<Rounds>::default(), Arc::default()];
        let config = StreamConfig {
            loops: 1,
            pin_cores: false,
            ..StreamConfig::default()
        };
        for (streams, rounds) in [&set.sockets.udp_streams, &set.sockets.streams]
            .into_iter()
            .zip(&rounds)
        {
            let started = Streams::start(rounds.clone(), &config).unwrap();
            *streams.lock_recover() = Some((1, started));
        }
        let ran = move || {
            rounds
                .iter()
                .all(|rounds| rounds.0.load(Ordering::Relaxed) > 0)
        };
        (Arc::new(set), ran)
    }
}

#[derive(Default)]
struct Rounds(AtomicUsize);

struct Counting<'a>(&'a Rounds);

impl Lane for Counting<'_> {
    fn begin_round(&mut self) {
        self.0 .0.fetch_add(1, Ordering::Relaxed);
    }
}

impl Handler for Rounds {
    fn lane<'a>(&'a self, _: &'a Poller) -> Box<dyn Lane + 'a> {
        Box::new(Counting(self))
    }
}

#[test]
fn an_occupied_listen_address_says_how_to_find_what_holds_it() {
    let busy = std::io::Error::new(std::io::ErrorKind::AddrInUse, "이미 쓰는 중");
    let wildcard = listener_open_error(SocketRole::Do53, "0.0.0.0:53".parse().unwrap(), &busy);
    assert!(
        wildcard.contains(":53"),
        "찾는 명령에 포트가 들어가야 합니다: {wildcard}"
    );
    assert!(
        wildcard.contains("wildcard"),
        "와일드카드에는 우회 방법을 알려야 합니다: {wildcard}"
    );

    let specific = listener_open_error(SocketRole::Dot, "127.0.0.1:853".parse().unwrap(), &busy);
    assert!(
        specific.contains(":853"),
        "찾는 명령에 포트가 들어가야 합니다: {specific}"
    );
    assert!(
        !specific.contains("wildcard"),
        "이미 구체 주소인데 우회하라고 하면 안 됩니다: {specific}"
    );

    let other = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "권한 없음");
    let denied = listener_open_error(SocketRole::Do53, "0.0.0.0:53".parse().unwrap(), &other);
    assert!(
        !denied.contains("netstat") && !denied.contains("ss -lnup"),
        "점유 문제가 아닐 때 엉뚱한 명령을 알리면 안 됩니다: {denied}"
    );
}

#[test]
fn an_address_this_machine_lacks_points_to_the_wildcard() {
    // 192.0.2.1 is reserved for documentation, so no machine has it.
    let addr: SocketAddr = "192.0.2.1:5443".parse().unwrap();
    let error = onetdns_core::udp::bind(addr).expect_err("문서용 주소에 바인드됐습니다");
    assert_eq!(error.kind(), std::io::ErrorKind::AddrNotAvailable);
    let text = listener_open_error(SocketRole::Dnscrypt, addr, &error);
    assert!(
        text.contains("listen on 0.0.0.0"),
        "수신할 주소를 알려야 합니다: {text}"
    );
}

#[test]
fn an_address_nobody_claims_is_free_again() {
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = socket.local_addr().unwrap();
    let mut pool = SocketPool::default();
    pool.put_udp(SocketRole::Do53, addr, vec![socket]);
    let sockets = Sockets::default();
    sockets.adopt(pool);
    assert!(onetdns_core::udp::bind(addr).is_err());
    sockets.drop_unclaimed();
    assert!(onetdns_core::udp::bind(addr).is_ok());
}

#[test]
fn only_an_address_still_in_use_is_tried_again() {
    let tried = |kind: io::ErrorKind| {
        let mut errors = vec![io::Error::from(kind)];
        let opened = open_when_free(|| errors.pop().map_or(Ok(()), Err));
        opened.map_err(|error| error.kind())
    };
    assert_eq!(tried(io::ErrorKind::AddrInUse), Ok(()));
    let denied = io::ErrorKind::PermissionDenied;
    assert_eq!(tried(denied), Err(denied));
}
