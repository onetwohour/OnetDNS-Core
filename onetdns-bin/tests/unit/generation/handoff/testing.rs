//! Links and streams with both ends in this process.

use super::*;

pub(crate) fn stream_pair() -> (wire::Stream, wire::Stream) {
    let (a, b) = wire::pair().unwrap();
    #[cfg(windows)]
    for end in [&a, &b] {
        end.set_peer(std::process::id());
    }
    (a, b)
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) fn link() -> (SuccessorLink, PredecessorLink) {
    let (predecessor, successor) = stream_pair();
    (Link::over(predecessor), Link::over(successor))
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub(crate) fn link() -> (SuccessorLink, PredecessorLink) {
    let (to_successor, from_predecessor) = mpsc::channel();
    let (to_predecessor, from_successor) = mpsc::channel();
    (
        Link {
            tx: to_successor,
            rx: from_successor,
        },
        Link {
            tx: to_predecessor,
            rx: from_predecessor,
        },
    )
}
