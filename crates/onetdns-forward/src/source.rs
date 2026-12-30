//! Which upstream answered the query this thread is handling, for the query log.

use std::fmt::Write;
use std::net::SocketAddr;

/// Where the last response came from, for the query log.
pub enum ResponseSource {
    Cache,
    Label(SourceLabel),
    /// Made a label only for a query that is logged.
    Addr(SocketAddr),
}

/// Dropping it gives the buffer back to the thread, so making the next label does not allocate.
pub struct SourceLabel(String);

impl SourceLabel {
    fn empty() -> Self {
        let mut buffer = SPARE_LABEL.take();
        buffer.clear();
        Self(buffer)
    }
}

impl From<SocketAddr> for SourceLabel {
    fn from(server: SocketAddr) -> Self {
        let mut label = Self::empty();
        let _ = write!(label.0, "{server}");
        label
    }
}

impl std::ops::Deref for SourceLabel {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl Drop for SourceLabel {
    fn drop(&mut self) {
        let buffer = std::mem::take(&mut self.0);
        // Fails only while the thread exits; the buffer is then freed.
        let _ = SPARE_LABEL.try_with(|spare| spare.set(buffer));
    }
}

thread_local! {
    static LAST_SOURCE: std::cell::RefCell<Option<ResponseSource>> =
        const { std::cell::RefCell::new(None) };
    static SPARE_LABEL: std::cell::Cell<String> = const { std::cell::Cell::new(String::new()) };
}

/// The query log takes it after handling.
pub fn note_response_source(label: &str) {
    let mut noted = SourceLabel::empty();
    noted.0.push_str(label);
    LAST_SOURCE.set(Some(ResponseSource::Label(noted)));
}

pub fn note_cache_hit() {
    LAST_SOURCE.set(Some(ResponseSource::Cache));
}

pub fn note_response_addr(addr: SocketAddr) {
    LAST_SOURCE.set(Some(ResponseSource::Addr(addr)));
}

/// Takes and clears it.
pub fn take_response_source() -> Option<ResponseSource> {
    LAST_SOURCE.take()
}

/// So a previous query's source does not leak into the next log.
pub fn clear_response_source() {
    LAST_SOURCE.set(None);
}

#[cfg(test)]
#[path = "../tests/unit/source.rs"]
mod tests;
