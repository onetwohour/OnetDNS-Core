use onetdns_proto::Message;

use crate::{age_answer, validate_response, ForwardError, Lost};

pub(crate) enum Reply {
    Dns { message: Vec<u8>, age: u32 },
    Status(u16),
    Reset,
    NoRoom,
    Refused,
}

impl Reply {
    /// An outer Err means that another connection may answer, an inner one that it failed.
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
