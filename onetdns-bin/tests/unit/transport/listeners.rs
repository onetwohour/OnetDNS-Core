use super::*;

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};

use onetdns_core::poll::Poller;
use onetdns_runtime::{Handler, Lane};

impl<L> Listeners<L> {
    pub(in crate::transport) fn keys(&self) -> Vec<Key> {
        let open = self.0.lock_recover();
        open.iter().map(|(key, _)| key.clone()).collect()
    }
}

impl<L: Listener> Listeners<L> {
    pub(in crate::transport) fn have_ended(&self) -> bool {
        Group::drained(self)
    }
}

impl ListenerSet {
    pub(in crate::transport) fn loops(&self) -> [Option<usize>; 2] {
        let loops = [&self.udp_streams, &self.streams];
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
        for (streams, rounds) in [&set.udp_streams, &set.streams].into_iter().zip(&rounds) {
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

type Events = Rc<RefCell<Vec<String>>>;

struct Logged {
    listeners: std::rc::Weak<Listeners<Logged>>,
    port: u16,
    events: Events,
}

impl Logged {
    fn note(listeners: &std::rc::Weak<Listeners<Logged>>, events: &Events, what: &str, port: u16) {
        if let Some(listeners) = listeners.upgrade() {
            let free = listeners.0.try_lock().is_ok();
            assert!(free, "{what} {port}: 목록을 잠근 채 열거나 닫습니다");
        }
        events.borrow_mut().push(format!("{what} {port}"));
    }
}

impl Drop for Logged {
    fn drop(&mut self) {
        Self::note(&self.listeners, &self.events, "close", self.port);
    }
}

struct Told {
    name: u8,
    drained: bool,
    calls: Arc<Mutex<Vec<String>>>,
}

impl Told {
    fn note(&self, call: &str) {
        let call = format!("{call} {}", self.name);
        self.calls.lock().unwrap().push(call);
    }
}

impl Listener for Told {
    fn signal_stop(&mut self) {
        self.note("signal");
    }

    fn stop_reading(&mut self) {
        self.note("stop");
    }

    fn drained(&self) -> bool {
        self.drained
    }

    fn drain(&mut self) {
        self.note("drain");
    }
}

fn at(port: u16) -> SocketAddr {
    ([127, 0, 0, 1], port).into()
}

fn wanted(settings: &str, ports: &[u16]) -> Vec<Key> {
    let addresses: Vec<_> = ports.iter().copied().map(at).collect();
    Key::each(&addresses, settings)
}

fn synced(
    listeners: &Rc<Listeners<Logged>>,
    events: &Events,
    wanted: &[Key],
) -> Result<(), String> {
    listeners.sync(wanted, |addr| {
        let listeners = Rc::downgrade(listeners);
        if addr.port() == 9 {
            return Err("쓰이는 주소".into());
        }
        Logged::note(&listeners, events, "open", addr.port());
        Ok(Logged {
            listeners,
            port: addr.port(),
            events: events.clone(),
        })
    })
}

#[test]
fn a_change_opens_what_is_new_before_it_closes_what_is_left_out() {
    let (listeners, events) = (Rc::<Listeners<Logged>>::default(), Events::default());
    let steps: [(&str, &[u16], &[&str], &[u16]); 6] = [
        ("one", &[1, 2], &["open 1", "open 2"], &[1, 2]),
        ("one", &[2, 3], &["open 3", "close 1"], &[2, 3]),
        ("one", &[3, 2], &[], &[2, 3]),
        ("one", &[4, 9], &["open 4", "close 4"], &[2, 3]),
        ("two", &[2], &["close 2", "open 2", "close 3"], &[2]),
        ("two", &[], &["close 2"], &[]),
    ];
    for (settings, ports, expected, open) in steps {
        let wanted = wanted(settings, ports);
        let done = synced(&listeners, &events, &wanted);
        assert_eq!(done.is_err(), ports.contains(&9), "{ports:?}");
        assert_eq!(events.take(), expected, "{ports:?}");
        let held: Vec<_> = listeners.keys().iter().map(|key| key.addr).collect();
        let open: Vec<_> = open.iter().copied().map(at).collect();
        assert_eq!(held, open, "{ports:?}");
        assert_eq!(listeners.hold(&wanted), done.is_ok(), "{ports:?}");
    }
}

#[test]
fn every_listener_is_told_before_any_is_waited_for() {
    let calls = Arc::<Mutex<Vec<String>>>::default();
    let group = |told: &[(u8, bool)]| {
        let listeners = told.iter().map(|&(name, drained)| {
            let key = wanted("", &[u16::from(name)]).remove(0);
            let calls = calls.clone();
            (
                key,
                Told {
                    name,
                    drained,
                    calls,
                },
            )
        });
        Listeners(Mutex::new(listeners.collect()))
    };
    for drained in [[true, true], [true, false], [false, true]] {
        let group = group(&[(1, drained[0]), (2, drained[1])]);
        assert_eq!(group.drained(), drained == [true, true]);
    }

    let groups = [group(&[(1, true), (2, true)]), group(&[(3, true)])];
    stop_together(&[&groups[0], &groups[1]]);
    let taken = groups.iter().flat_map(Group::take_all);
    drop(Closed(taken.collect()));
    assert!(groups.iter().all(Group::is_empty));
    let told = ["signal", "stop", "drain"];
    let told = told.map(|call| [1, 2, 3].map(|name| format!("{call} {name}")));
    assert_eq!(*calls.lock().unwrap(), told.concat());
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
