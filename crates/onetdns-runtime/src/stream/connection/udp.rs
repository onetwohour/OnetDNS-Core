//! A connection over the socket of its endpoint.

use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Instant;

use super::queries::Turn;
use super::{Common, Context, Engine};
use crate::stream::datagram::{DatagramSession, Ending, Route};
use crate::stream::inbox::Then;
use crate::stream::source::Endpoint;
use crate::stream::Next;

pub(in crate::stream) struct Udp {
    pub session: Box<dyn DatagramSession>,
    pub endpoint: Rc<Endpoint>,
    pub client: SocketAddr,
    pub route: Route,
}

impl Udp {
    /// What the session wants to send waits for `settle`, so what a round brings is answered
    /// together.
    pub(super) fn take(
        &mut self,
        common: &mut Common,
        datagram: &mut [u8],
        engine: &mut Engine<'_>,
        cx: &Context<'_>,
    ) {
        let mut turn = Turn::ORDINARY;
        if common.next == Next::Room {
            // Others wait for room, too, and the query that waits came first.
            turn.queries = 0;
        } else {
            common.received = cx.now.instant;
        }
        let mut queries = common.queries(turn, engine, cx);
        common.next = self.session.receive(datagram, &mut queries);
    }

    pub(super) fn resume(
        &mut self,
        common: &mut Common,
        turn: Turn,
        engine: &mut Engine<'_>,
        cx: &Context<'_>,
    ) {
        common.next = self.session.resume(&mut common.queries(turn, engine, cx));
    }

    pub(super) fn answer(&mut self, common: &mut Common, stream: u32, wire: &[u8], then: Then) {
        // No transport over UDP carries more than one message for a query.
        let Then::Done { paid, .. } = then else {
            return;
        };
        common.in_flight.end(paid);
        self.session.answer(stream, wire);
    }

    fn transmit(&mut self, cx: &mut Context<'_>) {
        let now = cx.now.instant;
        while self.session.transmit(now, cx.outgoing.next(&self.endpoint)) {
            cx.outgoing.push(self.client);
        }
    }

    /// False once the connection is over.
    pub(super) fn settle(&mut self, common: &mut Common, cx: &mut Context<'_>) -> bool {
        // Until its turn for the handshake comes there is only the client's hello to acknowledge,
        // which goes with the answer to it.
        if common.next != Next::Handshake {
            self.session.allow(common.room_for(self.session.held()));
            self.transmit(cx);
        }
        if !common.pay(self.session.held(), cx) {
            self.close(common, cx);
            common.pay(self.session.held(), cx);
        }
        let idle = common.in_flight.count == 0 && self.session.is_delivered();
        let stopped = idle && common.listener.is_stopped();
        !stopped && self.session.due().is_some()
    }

    pub(super) fn close(&mut self, common: &Common, cx: &mut Context<'_>) {
        let why = if common.listener.is_stopped() {
            Ending::Stopped
        } else {
            Ending::Overload
        };
        self.session.close(why, cx.now.instant);
        self.transmit(cx);
    }

    /// None while it waits for its handshake.
    pub(super) fn due(&self, common: &Common) -> Option<Instant> {
        let waits = common.next == Next::Handshake;
        self.session.due().filter(|_| !waits)
    }
}
