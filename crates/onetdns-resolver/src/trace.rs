use std::cell::Cell;
use std::fmt::Write;
use std::net::SocketAddr;

#[derive(Default)]
pub struct Trace {
    kept: bool,
    lookups: Cell<(u64, u64)>,
    answered_by: Cell<Option<AnsweredBy>>,
}

impl Trace {
    pub fn new(kept: bool) -> Self {
        Self {
            kept,
            ..Self::default()
        }
    }

    pub fn cache_lookup(&self, hit: bool) {
        if self.kept {
            let (lookups, hits) = self.lookups.get();
            self.lookups.set((lookups + 1, hits + u64::from(hit)));
            if hit {
                self.answered_by.set(Some(AnsweredBy::Cache));
            }
        }
    }

    pub(crate) fn answered_by(&self, server: impl FnOnce() -> AnsweredBy) {
        if self.kept {
            self.answered_by.set(Some(server()));
        }
    }

    pub fn take_lookups(&self) -> (u64, u64) {
        self.lookups.take()
    }

    pub fn take_answered_by(&self) -> Option<AnsweredBy> {
        self.answered_by.take()
    }
}

pub enum AnsweredBy {
    Cache,
    Upstream(Label),
    Server(SocketAddr),
}

impl AnsweredBy {
    pub(crate) fn upstream(label: &str) -> Self {
        AnsweredBy::Upstream(Label::of(label))
    }
}

thread_local! {
    static SPARE_LABEL: Cell<String> = const { Cell::new(String::new()) };
}

pub struct Label(String);

impl Label {
    pub fn of(shown: impl std::fmt::Display) -> Self {
        let mut buffer = SPARE_LABEL.take();
        buffer.clear();
        let _ = write!(buffer, "{shown}");
        Self(buffer)
    }
}

impl std::ops::Deref for Label {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl Drop for Label {
    fn drop(&mut self) {
        let buffer = std::mem::take(&mut self.0);
        // Fails only while the thread exits; the buffer is then freed.
        let _ = SPARE_LABEL.try_with(|spare| spare.set(buffer));
    }
}
