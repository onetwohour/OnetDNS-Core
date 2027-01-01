use std::net::SocketAddr;
use std::sync::Arc;

use onetdns_core::memory::{Budget, Buffer, Holder, Share};

use super::auth::Auth;
use super::caller::{control_caller, Caller, HostRejection};
use super::controls::FilterApply;
use super::failures::record_control_error;
use super::head::{session_cookies, Head};
use super::precondition::IfMatch;
use super::AppState;
use crate::api::caller::ConnInfo;
use crate::api::halt::{bad_request, overloaded, too_large, Halt};

pub fn request_budget() -> Arc<Budget> {
    Holder::ControlRequests.budget().clone()
}

pub(super) struct Arriving {
    received: Buffer,
    searched: usize,
}

impl Arriving {
    pub(super) fn new(connection: Share) -> Self {
        Self {
            received: Buffer::new(connection),
            searched: 0,
        }
    }

    pub(super) fn take(&mut self, more: &[u8], peer: SocketAddr) -> Result<Option<usize>, Halt> {
        const END: &[u8] = b"\r\n\r\n";
        if !self.received.append(more) {
            return Err(unpayable_head(self.received.share(), more.len(), peer));
        }
        let end = self.received[self.searched..]
            .windows(END.len())
            .position(|window| window == END)
            .map(|at| self.searched + at + END.len());
        // The end may straddle the next read.
        self.searched = self.received.len().saturating_sub(END.len() - 1);
        Ok(end)
    }

    pub(super) fn begun(&self) -> bool {
        !self.received.is_empty()
    }

    pub(super) fn paid(&self) -> usize {
        self.received.share().held()
    }

    pub(super) fn admit(
        self,
        head_len: usize,
        conn: ConnInfo,
        st: &AppState,
    ) -> Result<Incoming, Halt> {
        let mut received = self.received;
        let fields = field_bytes(head_len);
        if !received.share().resize(0, fields) {
            return Err(unpayable_head(received.share(), fields, conn.peer));
        }
        let head = Head::parse(&received[..head_len])?;
        received.consume(head_len);
        received.truncate(head.content_length.unwrap_or(0));
        Incoming::admit(head, fields, received, conn, st)
    }
}

/// Joining a list field at most doubles it, and the session is copied out of the cookie.
pub(super) fn field_bytes(head_len: usize) -> usize {
    3 * head_len
}

fn unpayable_head(share: &Share, more: usize, peer: SocketAddr) -> Halt {
    let bytes = share.held().saturating_add(more);
    if bytes <= share.budget().limit() {
        return overloaded(Some(peer));
    }
    record_control_error("head_too_large", Some(peer), bytes);
    Halt::Refused(
        "431 Request Header Fields Too Large",
        "Request head is too large",
    )
}

pub(super) struct Incoming {
    pub(super) head: Head,
    pub(super) caller: Caller,
    pub(super) session: String,
    pub(super) signed_in: bool,
    pub(super) fields: usize,
    pub(super) body: Buffer,
    came: usize,
}

impl Incoming {
    pub(super) fn of_http2<'h>(
        lines: impl Iterator<Item = (&'h [u8], &'h [u8])> + Clone,
        connection: Share,
        conn: ConnInfo,
        st: &AppState,
    ) -> Result<Self, Halt> {
        let lengths = lines.clone().map(|(name, value)| name.len() + value.len());
        let fields = field_bytes(lengths.sum());
        if !connection.resize(0, fields) {
            return Err(unpayable_head(&connection, fields, conn.peer));
        }
        let head = Head::of_http2(lines)?;
        Self::admit(head, fields, Buffer::new(connection), conn, st)
    }

    fn admit(
        head: Head,
        fields: usize,
        mut body: Buffer,
        conn: ConnInfo,
        st: &AppState,
    ) -> Result<Self, Halt> {
        // The CA sends the domain as Host. The values are public, so rebinding gains nothing.
        let (caller, session) =
            if head.method == "GET" && head.path().starts_with("/.well-known/acme-challenge/") {
                (Caller::direct(Some(conn.peer)), String::new())
            } else {
                identify(&head, conn, st)?
            };
        let signed_in = st.auth.resolve(head.bearer(), &session).is_some();
        let length = head.content_length.unwrap_or(0);
        let budget = if signed_in {
            &st.requests
        } else {
            body.share().budget()
        };
        if fields.saturating_add(length) > budget.limit() {
            return Err(too_large(caller.peer, length));
        }
        let came = body.len();
        if !head.keeps_body(signed_in) {
            body.truncate(0);
        }
        if body.is_empty() {
            body.shrink();
        }
        if signed_in {
            let (bytes, _) = body.into_parts();
            let requests = Share::new(st.requests.clone());
            if !requests.resize(0, fields) {
                return Err(overloaded(caller.peer));
            }
            body = Buffer::adopt(requests, bytes).map_err(|_| overloaded(caller.peer))?;
        }
        Ok(Self {
            head,
            caller,
            session,
            signed_in,
            fields,
            body,
            came,
        })
    }

    pub(super) fn missing(&self) -> usize {
        let length = self.head.content_length;
        length.map_or(0, |length| length - self.came)
    }

    pub(super) fn paid(&self) -> usize {
        if self.signed_in {
            0
        } else {
            self.body.share().held()
        }
    }

    pub(super) fn take(&mut self, more: &[u8]) -> Result<(), Halt> {
        self.came += more.len();
        let length = self.head.content_length;
        if length.is_some_and(|length| self.came > length) {
            return bad_request("Request body is longer than its Content-Length");
        }
        if !self.head.keeps_body(self.signed_in) {
            return Ok(());
        }
        let limit = self.body.share().budget().limit();
        if self.body.share().fits() && self.body.extend(more, length.unwrap_or(limit)) {
            return Ok(());
        }
        Err(if self.fields.saturating_add(self.came) > limit {
            too_large(self.caller.peer, self.came)
        } else {
            overloaded(self.caller.peer)
        })
    }
}

fn identify(head: &Head, conn: ConnInfo, st: &AppState) -> Result<(Caller, String), Halt> {
    let peer = Some(conn.peer);
    let mut caller = control_caller(
        &st.proxy.load(),
        peer,
        conn.local_port,
        head.host.as_deref().unwrap_or_default(),
        head.origin.as_deref(),
        &head.forwarded_for,
        conn.https,
    )
    .map_err(|rejection| host_refusal(rejection, peer))?;
    if head.respond_async {
        caller.filter_apply = FilterApply::Background;
    }
    if let Some(field) = &head.if_match {
        let Some(condition) = IfMatch::parse(field) else {
            return bad_request("Malformed If-Match header");
        };
        caller.if_match = Some(condition);
    }
    caller.create_only = head.create_only;
    if head.transfer_encoding {
        return bad_request("Transfer-Encoding requests are not supported");
    }
    let session = select_session_cookie(
        session_cookies(&head.cookie, caller.cookie_name()),
        &st.auth,
    );
    let by_cookie = !session.is_empty() && head.bearer().is_empty();
    if by_cookie
        && head.mutates()
        && head.path() != "/v1/login"
        && head.csrf.as_deref() != Some("1")
    {
        record_control_error(
            "csrf_check",
            peer,
            "Cookie-authenticated write request has no CSRF token",
        );
        return Err(Halt::Refused("403 Forbidden", "CSRF check failed"));
    }
    // Counted as activity, these would keep an unattended screen signed in.
    if by_cookie && !head.background && head.path() != "/v1/dashboard/ws" {
        st.auth.note_activity(session);
    }
    Ok((caller, session.to_string()))
}

fn host_refusal(rejection: HostRejection, peer: Option<SocketAddr>) -> Halt {
    let (stage, detail, status, reason) = match rejection {
        HostRejection::Misdirected => (
            "host_not_loopback",
            "Management API called with a Host that is neither loopback nor a configured public address. This may be a DNS rebinding attempt",
            "421 Misdirected Request",
            "Management API Host must be localhost or a loopback address, or an address in control_public_origins reached over HTTPS or through control_trusted_proxies",
        ),
        HostRejection::CrossOrigin => (
            "cross_origin",
            "Cross-origin management request",
            "403 Forbidden",
            "Cross-origin management requests are not allowed",
        ),
        HostRejection::NotAllowed => (
            "client_not_allowed",
            "Management request from a client outside control_allow",
            "403 Forbidden",
            "This address may not use the management server",
        ),
    };
    record_control_error(stage, peer, detail);
    Halt::Refused(status, reason)
}

/// Browsers send same-named cookies of other paths too, so the first may be stale.
fn select_session_cookie<'a>(
    mut candidates: impl Iterator<Item = &'a str> + Clone,
    auth: &Auth,
) -> &'a str {
    let first = candidates.clone().next().unwrap_or_default();
    candidates
        .find(|token| auth.role_for_session(token).is_some())
        .unwrap_or(first)
}

#[cfg(test)]
#[path = "../../tests/unit/api/admission.rs"]
mod tests;
