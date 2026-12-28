//! Which upstream answered the query this thread is handling, for the query log.

use std::net::SocketAddr;

/// Where the last response came from, for the query log.
pub enum ResponseSource {
    Cache,
    Label(SourceLabel),
    /// Defers building the string.
    Addr(SocketAddr),
}

impl std::fmt::Display for ResponseSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ResponseSource::Cache => f.write_str("cache"),
            ResponseSource::Label(label) => f.write_str(label),
            ResponseSource::Addr(addr) => addr.fmt(f),
        }
    }
}

/// Dropping it gives the buffer back to the thread, so noting the next label does not allocate.
pub struct SourceLabel(String);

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
    let mut buffer = SPARE_LABEL.take();
    buffer.clear();
    buffer.push_str(label);
    LAST_SOURCE.set(Some(ResponseSource::Label(SourceLabel(buffer))));
}

pub fn note_cache_hit() {
    LAST_SOURCE.set(Some(ResponseSource::Cache));
}

pub(crate) fn note_response_addr(addr: SocketAddr) {
    LAST_SOURCE.set(Some(ResponseSource::Addr(addr)));
}

/// Takes and clears it.
pub fn take_response_source() -> Option<ResponseSource> {
    LAST_SOURCE.take()
}

/// Puts back a source taken on the thread that resolved the query.
pub fn restore_response_source(source: Option<ResponseSource>) {
    LAST_SOURCE.set(source);
}

/// So a previous query's source does not leak into the next log.
pub fn clear_response_source() {
    LAST_SOURCE.set(None);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noting_a_label_reuses_the_thread_buffer() {
        note_response_source("tls://dns.example");
        let first = take_response_source();
        let Some(ResponseSource::Label(label)) = &first else {
            panic!("레이블이 기록되지 않았다");
        };
        let buffer = label.as_ptr();
        drop(first);
        note_response_source("udp");
        let Some(ResponseSource::Label(label)) = take_response_source() else {
            panic!("레이블이 기록되지 않았다");
        };
        assert_eq!(&*label, "udp");
        assert_eq!(
            label.as_ptr(),
            buffer,
            "두 번째 기록이 버퍼를 새로 할당했다"
        );
    }
}
