use std::sync::Arc;

use crate::Tag;

pub(super) trait Answers: Send + Sync {
    fn put(&self, tag: Tag, wire: Vec<u8>, then: Then);
}

pub(super) type Left = Box<dyn FnOnce() + Send>;

pub(super) enum Then {
    More(Left),
    Done { paid: usize, close: bool },
}

/// The connection closes when it is dropped without an answer.
pub struct Promise {
    answers: Arc<dyn Answers>,
    tag: Tag,
    paid: usize,
    wire: Option<Vec<u8>>,
}

impl Promise {
    pub(super) fn new(answers: Arc<dyn Answers>, tag: Tag, paid: usize) -> Self {
        Self {
            answers,
            tag,
            paid,
            wire: None,
        }
    }

    pub fn send(&self, wire: Vec<u8>, left: impl FnOnce() + Send + 'static) {
        self.answers.put(self.tag, wire, Then::More(Box::new(left)));
    }

    pub fn keep(mut self, wire: Vec<u8>) {
        self.wire = Some(wire);
    }
}

impl Drop for Promise {
    fn drop(&mut self) {
        let then = Then::Done {
            paid: self.paid,
            close: self.wire.is_none(),
        };
        let wire = self.wire.take().unwrap_or_default();
        self.answers.put(self.tag, wire, then);
    }
}
