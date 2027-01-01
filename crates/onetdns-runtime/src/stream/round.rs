use std::sync::Arc;
use std::time::Duration;

use onetdns_core::admission::ConnectionLimiter;
use onetdns_core::poll::Poller;
use onetdns_proto::Writer;

use super::batch::Outgoing;
use super::spare::Spares;
use crate::{Lane, Now};

pub(super) struct Engine<'a> {
    pub lane: Box<dyn Lane + 'a>,
    pub writer: Writer,
}

pub(super) struct Context<'a> {
    pub poller: &'a Poller,
    pub spares: &'a Arc<Spares>,
    pub connections: &'a Arc<ConnectionLimiter>,
    pub out: Vec<u8>,
    pub landed: Vec<u8>,
    pub outgoing: Outgoing,
    pub now: Now,
    pub idle: Option<Duration>,
}
