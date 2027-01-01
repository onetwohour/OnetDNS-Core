use super::*;
use std::sync::mpsc;
use std::time::Duration;

fn blocking() -> Arc<Pool<Closures>> {
    Pool::new("test-blocking", Closures, usize::MAX)
}

#[test]
fn each_answer_comes_as_soon_as_it_is_ready() {
    let (poller, blocking) = (Poller::new().unwrap(), blocking());
    let net = Rc::new(LaneNet::new(&poller, &blocking));
    let mut asked = Alone::new(&net);
    let (go, wait) = mpsc::channel::<()>();
    asked.ask(async { net.offload(move || wait.recv().map(|()| 1)).await });
    asked.ask(async { net.offload(|| Ok(2)).await });
    asked.ask(async { Some(Ok(3)) });

    let mut first = [(); 2].map(|()| asked.next(None).unwrap().unwrap().unwrap());
    first.sort_unstable();
    assert_eq!(first, [2, 3]);
    let soon = Instant::now() + Duration::from_millis(50);
    assert!(asked.next(Some(soon)).is_none());
    assert!(Instant::now() >= soon);

    go.send(()).unwrap();
    assert_eq!(asked.next(None), Some(Some(Ok(1))));
    assert_eq!(asked.next(None), None);
}

#[test]
fn a_query_that_panics_is_the_only_one_lost() {
    let (poller, blocking) = (Poller::new().unwrap(), blocking());
    let net = Rc::new(LaneNet::new(&poller, &blocking));
    let mut asked = Alone::new(&net);
    asked.ask(async { net.offload(|| 7).await });
    asked.ask(async { panic!("lost") });
    assert_eq!(asked.next(None), Some(Some(7)));
    assert_eq!(asked.next(None), None);

    let lost = alone(&blocking, async |_| -> u8 { panic!("lost") });
    assert!(lost.is_err());
    let lost = async |net: &Rc<LaneNet<'_>>| net.offload(|| -> u8 { panic!("lost") }).await;
    assert_eq!(alone(&blocking, lost).unwrap(), None);
    assert_eq!(alone(&blocking, async |_| 7).unwrap(), 7);
}
