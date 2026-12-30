//! What an encrypted upstream sent back for a query, and what the query makes of it.

use onetdns_proto::Message;

use crate::{age_answer, validate_response, ForwardError, Lost};

/// What a server sent back for one query.
pub(crate) enum Reply {
    /// A DNS message, not yet checked against the query, and the seconds an HTTP cache held it;
    /// 0 off HTTP.
    Dns { message: Vec<u8>, age: u32 },
    /// An HTTP status and no DNS message.
    Status(u16),
    /// The server reset the stream.
    Reset,
    /// This side had no room for the answer.
    NoRoom,
    /// The server left the query unprocessed, for another connection to take: it refused the
    /// stream, or is going away.
    Refused,
}

impl Reply {
    /// What the reply is to `request`, sent over `protocol` with the ID `id` unless a DNS message
    /// was matched to it by ID already. An outer Err means the request is lost and another
    /// connection may answer it, an inner one that it failed. An inner BadResponse means the server
    /// broke the protocol, so nothing else on its connection can be trusted.
    pub(crate) fn read(
        self,
        request: &Message,
        id: Option<u16>,
        protocol: &str,
    ) -> Result<Result<Message, ForwardError>, Lost> {
        let failure = match self {
            Reply::Dns { message, age } => return Ok(read_answer(&message, request, id, age)),
            // RFC 8484 has a 200 response carry a DNS message.
            Reply::Status(200) => ForwardError::BadResponse,
            Reply::Status(status) => {
                ForwardError::Io(format!("{protocol} non-200 status: {status}"))
            }
            Reply::Reset => ForwardError::Io(format!("{protocol} server reset the request stream")),
            Reply::NoRoom => ForwardError::Busy,
            Reply::Refused => {
                let error = format!("{protocol} server left the request unprocessed");
                return Err(Lost::unprocessed(ForwardError::Io(error)));
            }
        };
        Ok(Err(failure))
    }
}

/// The answer in `body`, its TTLs short of the `age` an HTTP cache gave it.
fn read_answer(
    body: &[u8],
    request: &Message,
    id: Option<u16>,
    age: u32,
) -> Result<Message, ForwardError> {
    let mut answer = Message::parse(body).map_err(|_| ForwardError::BadResponse)?;
    validate_response(request, &answer, id)?;
    age_answer(&mut answer, age);
    Ok(answer)
}

#[cfg(test)]
#[path = "../tests/unit/reply.rs"]
mod tests;
