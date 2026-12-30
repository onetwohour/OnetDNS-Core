use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::server::{Handler, Local};

/// Leaves every query to `resolve`, which `answer` answers.
pub(crate) struct Answering<F> {
    pub(crate) answer: F,
    pub(crate) allow: Arc<AtomicBool>,
    pub(crate) drop: bool,
}

impl<F: Fn(&[u8]) -> Option<Vec<u8>>> Answering<F> {
    /// Gating nothing.
    pub(crate) fn new(answer: F) -> Self {
        Answering {
            answer,
            allow: Arc::new(AtomicBool::new(true)),
            drop: false,
        }
    }
}

impl<F: Fn(&[u8]) -> Option<Vec<u8>>> Handler for Answering<F> {
    fn local(&self, _query: &[u8], _src: SocketAddr, _budget: usize) -> Local {
        Local::Resolve
    }

    fn resolve(&self, query: &[u8], _src: SocketAddr, _budget: usize) -> Option<Vec<u8>> {
        (self.answer)(query)
    }

    fn allowed(&self, _src: SocketAddr) -> bool {
        self.allow.load(Ordering::Relaxed)
    }

    fn drops(&self, _src: SocketAddr) -> bool {
        self.drop
    }
}
