use super::*;
use crate::testing::EchoA;

#[test]
fn a_burst_of_events_leaves_little_room_behind() {
    let handler: Arc<dyn Handler> = Arc::new(EchoA::default());
    let inbox = Arc::new(Inbox::new().unwrap());
    let setup = Setup {
        at: 0,
        inboxes: Arc::new([inbox.clone()]),
        handler: handler.clone(),
        connections: Arc::new(ConnectionLimiter::new(1, || usize::MAX)),
    };
    let poller = Poller::new().unwrap();
    let resolve = Resolve {
        handler: handler.clone(),
        inbox: inbox.clone(),
    };
    let fallbacks = Pool::taking_turns("test-spare", resolve, usize::MAX);
    let mut engine = Engine {
        lane: handler.lane(&poller),
        writer: Writer::new(),
    };
    let context = Context {
        poller: &poller,
        fallbacks: &fallbacks,
        connections: &setup.connections,
        out: Vec::new(),
        now: Now::read(),
        idle: None,
    };
    let mut serving = Loop::new(&setup, context);
    // The loop and its inbox take turns with two queues.
    for events in [10_000, 1, 1] {
        for _ in 0..events {
            inbox.post(Event::End);
        }
        serving.take_events(&mut engine);
    }
    assert!(serving.events.capacity() < 100);
}
