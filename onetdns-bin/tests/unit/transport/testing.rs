//! The error counts that the tests of several transports read.

use super::observe;

pub(super) fn error_count(transport: &str, stage: &str) -> u64 {
    let counts = observe::snapshot();
    let found = counts
        .iter()
        .find(|count| (count.0, count.1) == (transport, stage));
    found.map_or(0, |count| count.2)
}
