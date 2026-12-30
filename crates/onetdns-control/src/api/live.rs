//! The dashboards that follow the statistics and the query log over a WebSocket. One thread makes
//! what they show and sends it, however many there are.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use onetdns_core::isolation::catch_request;
use onetdns_core::memory::Share;
use onetdns_core::{json, unix_now, unix_now_ms, MutexExt};
use onetdns_runtime::stream::Promise;

use super::audit::audit_actor;
use super::auth::Role;
use super::caller::Caller;
use super::failures::record_control_error;
use super::http::{Outcome, Response};
use super::serve::ControlServer;
use super::stats::{metrics_only_json, stats_history_json, top_json};
use super::websocket::{
    close_frame, write_text, Handshake, CLOSE_GOING_AWAY, CLOSE_INTERNAL_ERROR, CLOSE_NORMAL,
    CLOSE_POLICY_VIOLATION,
};
use super::AppState;
use crate::metrics::{CopiedRecords, EventCount, GraphRange, LastRead, QuerySubscription};

/// A graph with wider bins is sent this often, as its last bin fills.
const HISTORY_SECS: u64 = 5;

/// A dashboard whose handshake was accepted.
pub(super) struct Subscriber {
    switching: Vec<u8>,
    credentials: Credentials,
    subscription: QuerySubscription,
}

/// What it signed in with, checked again before every message.
struct Credentials {
    token: String,
    session: String,
    /// For the head of the request, where they come from.
    _paid: Share,
}

/// Answers the WebSocket handshake of a dashboard. `paid` is what the request's head takes.
pub(super) fn subscribe(
    auth: &str,
    session: &str,
    handshake: &Handshake,
    caller: &Caller,
    paid: Share,
    st: &AppState,
) -> Outcome {
    let refuse = |status, extra, reason: &'static str| {
        Outcome::Response(Response::new(
            status,
            "text/plain",
            extra,
            reason.as_bytes(),
        ))
    };
    let Some(offered) = handshake.accepted_protocols() else {
        return refuse(
            "400 Bad Request",
            "Sec-WebSocket-Version: 13\r\n",
            "WebSocket handshake failed",
        );
    };
    if offered.iter().any(|value| value.starts_with("bearer64.")) {
        return refuse(
            "400 Bad Request",
            "",
            "WebSocket subprotocol cannot carry credentials",
        );
    }
    let token = auth.strip_prefix("Bearer ").unwrap_or("");
    let resume = offered
        .iter()
        .find_map(|value| value.strip_prefix("resume."))
        .and_then(|value| {
            let (id, ts_ms) = value.split_once('.')?;
            Some(LastRead {
                id: id.parse().ok()?,
                ts_ms: ts_ms.parse().ok()?,
            })
        });
    let audit = |role: Option<Role>, status: u16| {
        let actor = audit_actor(&st.auth, token, session);
        let (path, peer) = ("/v1/dashboard/ws", caller.label());
        st.audit
            .record_actor(role, &actor, "GET", path, &peer, status);
    };
    let Some(role) = st.auth.resolve(token, session) else {
        audit(None, 401);
        return refuse("401 Unauthorized", "", "Authentication required");
    };
    audit(Some(role), 101);
    Outcome::Dashboard(Subscriber {
        switching: handshake.switch_protocols(),
        credentials: Credentials {
            token: token.to_string(),
            session: session.to_string(),
            _paid: paid,
        },
        subscription: st.stats.subscribe_after(resume),
    })
}

/// A dashboard's connection, closed once the last handle goes.
pub(super) struct Viewer {
    promise: Promise,
    credentials: Credentials,
    /// Its last message has left, so the next may go.
    ready: AtomicBool,
    /// The graph it asked for since its publisher last looked.
    asked: Mutex<Option<Option<GraphRange>>>,
    publisher: Arc<EventCount>,
}

impl Viewer {
    pub(super) fn show_graph(&self, graph: Option<GraphRange>) {
        *self.asked.lock_recover() = Some(graph);
        self.publisher.advance();
    }

    fn send(self: &Arc<Self>, message: Vec<u8>) {
        self.ready.store(false, Ordering::Relaxed);
        let viewer = Arc::downgrade(self);
        self.promise.send(message, move || {
            if let Some(viewer) = viewer.upgrade() {
                viewer.ready.store(true, Ordering::Release);
                viewer.publisher.advance();
            }
        });
    }
}

/// The dashboards the publisher is yet to take up. None while no publisher runs.
#[derive(Default)]
pub(super) struct Dashboards(Mutex<Option<Vec<Follower>>>);

impl Dashboards {
    /// Switches protocols on the connection that waits on `promise`, which `tell` hands its viewer
    /// to first, and follows the statistics for it from then on.
    pub(super) fn join(
        server: &Arc<ControlServer>,
        subscriber: Subscriber,
        promise: Promise,
        tell: impl FnOnce(Arc<Viewer>),
    ) {
        let events = &server.state.stats.arrived;
        let viewer = Arc::new(Viewer {
            promise,
            credentials: subscriber.credentials,
            ready: AtomicBool::new(false),
            asked: Mutex::new(None),
            publisher: events.clone(),
        });
        tell(viewer.clone());
        viewer.send(subscriber.switching);
        let follower = Follower {
            viewer: Arc::downgrade(&viewer),
            subscription: subscriber.subscription,
            greeted: false,
            shown: [None; 3],
            graph: Graph::default(),
        };
        let mut new = server.dashboards.0.lock_recover();
        if let Some(new) = new.as_mut() {
            new.push(follower);
        } else {
            let publisher = server.clone();
            let spawned = std::thread::Builder::new()
                .name("onetdns-dashboards".to_string())
                .spawn(move || publish(&publisher));
            if let Err(error) = spawned {
                record_control_error("thread_spawn", None, error);
                viewer.send(close_frame(CLOSE_INTERNAL_ERROR));
                return;
            }
            *new = Some(vec![follower]);
        }
        drop(new);
        events.advance();
    }

    /// False, with none running from then on, when `followers` are none and no more came.
    fn take_up(&self, followers: &mut Vec<Follower>) -> bool {
        let mut new = self.0.lock_recover();
        if let Some(new) = new.as_mut() {
            followers.append(new);
        }
        if followers.is_empty() {
            *new = None;
        }
        !followers.is_empty()
    }
}

/// Runs until the last dashboard has gone.
fn publish(server: &ControlServer) {
    let mut publisher = Publisher::default();
    let mut seen = 0;
    while server.dashboards.take_up(&mut publisher.followers) {
        if catch_request(|| publisher.round(server)).is_err() {
            for follower in publisher.followers.drain(..) {
                follower.close(CLOSE_INTERNAL_ERROR);
            }
        }
        if !publisher.followers.is_empty() {
            let left = 1000 - unix_now_ms() % 1000;
            let next_second = Instant::now() + Duration::from_millis(left);
            server.state.stats.arrived.wait(&mut seen, next_second);
        }
    }
}

struct Publisher {
    followers: Vec<Follower>,
    topics: [Topic; 3],
    copied: CopiedRecords,
}

impl Default for Publisher {
    fn default() -> Self {
        Self {
            followers: Vec::new(),
            topics: [
                Topic::new("snapshot", 1, metrics_only_json),
                Topic::new("top", 5, top_json),
                Topic::new("jobs", 2, |st| (st.controls.jobs_list)()),
            ],
            copied: CopiedRecords::default(),
        }
    }
}

impl Publisher {
    fn round(&mut self, server: &ControlServer) {
        let (st, now_sec) = (&server.state, unix_now());
        for topic in &mut self.topics {
            topic.renew(st, now_sec);
        }
        let retired = server.is_retired();
        let (topics, copied) = (&self.topics, &mut self.copied);
        self.followers.retain_mut(|follower| {
            let Some(viewer) = follower.viewer.upgrade() else {
                return false;
            };
            if !viewer.ready.load(Ordering::Acquire) {
                return true;
            }
            let mut message = Vec::new();
            let Credentials { token, session, .. } = &viewer.credentials;
            let written = if retired {
                Err(CLOSE_GOING_AWAY)
            } else if st.auth.resolve(token, session).is_none() {
                Err(CLOSE_POLICY_VIOLATION)
            } else {
                if let Some(graph) = viewer.asked.lock_recover().take() {
                    follower.graph.show(graph);
                }
                follower.write(&mut message, topics, now_sec, copied, st)
            };
            match written {
                Ok(()) if message.is_empty() => {}
                Ok(()) => viewer.send(message),
                Err(code) => viewer.send(close_frame(code)),
            }
            written.is_ok()
        });
    }
}

/// What every dashboard shows the same, made once in each period of the wall clock.
struct Topic {
    name: &'static str,
    secs: u64,
    make: fn(&AppState) -> String,
    /// The period it was made in.
    period: Option<u64>,
    frame: Vec<u8>,
}

impl Topic {
    fn new(name: &'static str, secs: u64, make: fn(&AppState) -> String) -> Self {
        Self {
            name,
            secs,
            make,
            period: None,
            frame: Vec::new(),
        }
    }

    fn renew(&mut self, st: &AppState, now_sec: u64) {
        let period = Some(now_sec / self.secs);
        if self.period != period {
            let data = (self.make)(st);
            self.frame.clear();
            write_text(
                &mut self.frame,
                &format!("{{\"type\":\"{}\",\"data\":{data}}}", self.name),
            );
            self.period = period;
        }
    }
}

/// What the publisher keeps for a dashboard.
struct Follower {
    viewer: Weak<Viewer>,
    subscription: QuerySubscription,
    greeted: bool,
    /// The periods the topics it was sent were made in.
    shown: [Option<u64>; 3],
    graph: Graph,
}

impl Follower {
    fn close(&self, code: u16) {
        if let Some(viewer) = self.viewer.upgrade() {
            viewer.send(close_frame(code));
        }
    }

    /// Writes what it has not been sent, the queries it missed before all else. Fails with the code
    /// to close it with.
    fn write(
        &mut self,
        out: &mut Vec<u8>,
        topics: &[Topic; 3],
        now_sec: u64,
        copied: &mut CopiedRecords,
        st: &AppState,
    ) -> Result<(), u16> {
        if !std::mem::replace(&mut self.greeted, true) {
            let hello = format!(
                "{{\"type\":\"hello\",\"replay_gap\":{},\"version\":\"{}\"}}",
                self.subscription.replay_gap,
                env!("CARGO_PKG_VERSION")
            );
            write_text(out, &hello);
        }
        if self.subscription.replaying() {
            self.write_queries(out, "\"replay\":true,", copied)?;
            if self.subscription.replaying() {
                return Ok(());
            }
        }
        for (topic, shown) in topics.iter().zip(&mut self.shown) {
            if *shown != topic.period {
                out.extend_from_slice(&topic.frame);
                *shown = topic.period;
            }
        }
        if let Some(graph) = self.graph.due(now_sec) {
            let history = stats_history_json(st, graph);
            write_text(out, &format!("{{\"type\":\"history\",\"data\":{history}}}"));
        }
        self.write_queries(out, "", copied)
    }

    fn write_queries(
        &mut self,
        out: &mut Vec<u8>,
        mark: &str,
        copied: &mut CopiedRecords,
    ) -> Result<(), u16> {
        let events = self.subscription.read(copied).ok_or(CLOSE_NORMAL)?;
        for event in events {
            let event = event.to_json();
            write_text(
                out,
                &format!("{{\"type\":\"query\",{mark}\"event\":{event}}}"),
            );
        }
        Ok(())
    }
}

/// The graph a dashboard shows, if any.
#[derive(Default)]
struct Graph {
    range: Option<GraphRange>,
    /// Which period of the wall clock its history was last sent in.
    period: Option<u64>,
}

impl Graph {
    /// The history goes out at once, then in every period.
    fn show(&mut self, range: Option<GraphRange>) {
        *self = Self {
            range,
            period: None,
        };
    }

    /// The graph whose history is due. Periods start with the bins, so that every bin goes out
    /// once it is whole.
    fn due(&mut self, now_sec: u64) -> Option<GraphRange> {
        let range = self.range?;
        let period = Some(now_sec / range.bin_secs.min(HISTORY_SECS));
        (std::mem::replace(&mut self.period, period) != period).then_some(range)
    }
}

/// The graph a `history` request asks for. One without a range the dashboard offers asks for none.
pub(super) fn requested_graph(message: &[u8]) -> Option<Option<GraphRange>> {
    let request = json::parse(std::str::from_utf8(message).ok()?).ok()?;
    let history = request.get("type")?.as_str()? == "history";
    let range = request.get("range").and_then(|range| range.as_u64());
    history.then(|| range.and_then(GraphRange::of))
}

#[cfg(test)]
#[path = "../../tests/unit/api/live.rs"]
mod tests;
