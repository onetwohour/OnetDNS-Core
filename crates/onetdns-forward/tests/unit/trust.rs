use super::*;

thread_local! {
    /// One policy a thread, so that one a test installs does not reach the tests running beside it.
    pub(super) static POLICY: onetdns_core::SnapshotCell<Policy> =
        onetdns_core::SnapshotCell::from_pointee(UNSET);
}
