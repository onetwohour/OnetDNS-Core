use onetdns_http2::HttpResponse;
use onetdns_proto::Message;

use crate::{age_answer, ForwardError, Lost};

pub(crate) enum Reply {
    Dns { message: Vec<u8>, age: u32 },
    Status(u16),
    Reset,
    NoRoom,
    Refused,
}

impl From<HttpResponse> for Reply {
    fn from(response: HttpResponse) -> Self {
        match response {
            HttpResponse::Body { body, age } => Reply::Dns { message: body, age },
            HttpResponse::Status(status) => Reply::Status(status),
            HttpResponse::NoRoom => Reply::NoRoom,
            HttpResponse::Reset => Reply::Reset,
            HttpResponse::Refused => Reply::Refused,
        }
    }
}

impl Reply {
    /// An outer Err means that another connection may answer, an inner one that it failed.
    pub(crate) fn read(
        self,
        protocol: &str,
        own: impl FnOnce(&Message) -> bool,
    ) -> Result<Result<Message, ForwardError>, Lost> {
        let failure = match self {
            Reply::Dns { message, age } => return Ok(read_answer(&message, age, own)),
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

fn read_answer(
    body: &[u8],
    age: u32,
    own: impl FnOnce(&Message) -> bool,
) -> Result<Message, ForwardError> {
    let answer = Message::parse(body).ok().filter(own);
    let mut answer = answer.ok_or(ForwardError::BadResponse)?;
    age_answer(&mut answer, age);
    Ok(answer)
}

#[cfg(test)]
#[path = "../tests/unit/reply.rs"]
mod tests;
