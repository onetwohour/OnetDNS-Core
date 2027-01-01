use std::net::SocketAddr;

use super::failures::record_control_error;
use super::response::Response;

pub(super) enum Halt {
    Refused(&'static str, &'static str),
    Overloaded,
}

impl Halt {
    pub(super) fn parts(self) -> (&'static str, &'static str) {
        match self {
            Self::Refused(status, reason) => (status, reason),
            Self::Overloaded => (
                "503 Service Unavailable",
                "Management request buffer limit reached",
            ),
        }
    }

    pub(super) fn response(self) -> Response {
        let (status, reason) = self.parts();
        Response::text(status, reason)
    }
}

pub(super) fn overloaded(peer: Option<SocketAddr>) -> Halt {
    record_control_error(
        "request_budget",
        peer,
        "Management requests hold all the memory they may use",
    );
    Halt::Overloaded
}

pub(super) fn too_large(peer: Option<SocketAddr>, bytes: usize) -> Halt {
    record_control_error("body_too_large", peer, bytes);
    Halt::Refused("413 Payload Too Large", "Request body is too large")
}

pub(super) fn bad_request<T>(reason: &'static str) -> Result<T, Halt> {
    Err(Halt::Refused("400 Bad Request", reason))
}

pub(super) fn unpayable(bytes: usize, limit: usize, peer: Option<SocketAddr>) -> Halt {
    if bytes <= limit {
        return overloaded(peer);
    }
    record_control_error("response_too_large", peer, bytes);
    Halt::Refused("500 Internal Server Error", "Response is too large to send")
}
