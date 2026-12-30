use super::*;
use crate::resolver::layers::testing::query;
use onetdns_proto::{RData, Record, ResponseCode};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{mpsc, Mutex};

/// Holds the first query until released, and answers every query with an upstream PTR.
struct HeldUpstream {
    entered: Mutex<Option<mpsc::Sender<()>>>,
    release: Mutex<mpsc::Receiver<()>>,
    calls: AtomicUsize,
}

impl Resolver for HeldUpstream {
    fn resolve(&self, req: &Message) -> Option<Message> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let entered = self.entered.lock().unwrap().take();
        if let Some(entered) = entered {
            entered.send(()).unwrap();
            self.release.lock().unwrap().recv().unwrap();
        }
        let q = req.questions.first()?;
        let mut response =
            crate::resolver::layers::answer_message(req.header.id, q.name.clone(), q.qtype, vec![]);
        response.answers.push(Record::new(
            q.name.clone(),
            300,
            RData::Ptr(Name::from_str("printer.lan").unwrap()),
        ));
        Some(response)
    }
}

#[test]
/// An answer from a query sent before bogus_priv was turned on must not re-enter the cache
/// after the flush; private reverse lookups would get that upstream answer for its TTL.
fn a_local_only_flush_is_not_undone_by_an_in_flight_answer() {
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let upstream = Arc::new(HeldUpstream {
        entered: Mutex::new(Some(entered_tx)),
        release: Mutex::new(release_rx),
        calls: AtomicUsize::new(0),
    });
    let names = Arc::new(LocalOnlyNames::new(false, false, false));
    let cache = crate::cache::CacheLayer::new(
        Arc::new(LocalOnlyLayer::new(
            upstream.clone(),
            names.clone(),
            Arc::new(AtomicU32::new(10)),
        )),
        64,
        1,
        0,
        86_400,
        0,
        86_400,
    );
    let handle = cache.handle();
    let chain: Arc<dyn Resolver> = Arc::new(cache);
    let request = query("1.0.168.192.in-addr.arpa", RecordType::PTR);
    let in_flight = {
        let chain = chain.clone();
        let request = request.clone();
        std::thread::spawn(move || chain.resolve(&request))
    };

    entered_rx.recv().unwrap();
    names.set(false, true, false);
    handle.clear();
    release_tx.send(()).unwrap();
    in_flight
        .join()
        .unwrap()
        .expect("붙잡혔던 질의도 답은 받아야 합니다");

    let after = chain.resolve(&request).expect("답");
    assert_eq!(
        after.header.rcode,
        ResponseCode::NXDomain.0,
        "비운 뒤에 도착한 이전 설정의 답이 캐시에 남았습니다"
    );
    assert_eq!(
        upstream.calls.load(Ordering::SeqCst),
        1,
        "켜진 범주의 이름이 업스트림으로 나갔습니다"
    );
}
