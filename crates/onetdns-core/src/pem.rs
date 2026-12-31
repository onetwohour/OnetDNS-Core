//! RFC 7468.

use zeroize::Zeroizing;

use crate::{from_base64, push_base64, read_base64};

const LINE_BYTES: usize = 64 / 4 * 3;

/// `None` for a block that is not base64 or never ends.
pub fn certificates(pem: &[u8]) -> impl Iterator<Item = Option<Vec<u8>>> + '_ {
    bodies(pem, "CERTIFICATE").map(|body| from_base64(body?))
}

pub fn private_key(pem: &[u8], label: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut der = Zeroizing::new(Vec::new());
    read_base64(&[bodies(pem, label).next()??], &mut der)?;
    Some(der)
}

pub fn encode(label: &str, der: &[u8]) -> String {
    let markers = "-----BEGIN -----\n-----END -----\n".len() + 2 * label.len();
    let text = der.len().div_ceil(3) * 4 + der.len().div_ceil(LINE_BYTES);
    // Sized up front: growing would leave a copy of a key in freed memory.
    let mut out = String::with_capacity(markers + text);
    out.extend(["-----BEGIN ", label, "-----\n"]);
    for line in der.chunks(LINE_BYTES) {
        push_base64(&mut out, line);
        out.push('\n');
    }
    out.extend(["-----END ", label, "-----\n"]);
    out
}

fn bodies<'a>(pem: &'a [u8], label: &'a str) -> impl Iterator<Item = Option<&'a [u8]>> {
    let mut rest = pem;
    std::iter::from_fn(move || loop {
        rest = &rest[rest.iter().position(|&byte| byte == b'-')?..];
        let Some(text) = past_marker(rest, "BEGIN ", label) else {
            rest = &rest[1..];
            continue;
        };
        let end = text.iter().position(|&byte| byte == b'-');
        let (body, after) = text.split_at(end.unwrap_or(text.len()));
        rest = after;
        return Some(past_marker(after, "END ", label).map(|_| body));
    })
}

fn past_marker<'a>(text: &'a [u8], edge: &str, label: &str) -> Option<&'a [u8]> {
    ["-----", edge, label, "-----"]
        .into_iter()
        .try_fold(text, |text, part| text.strip_prefix(part.as_bytes()))
}

#[cfg(test)]
#[path = "../tests/unit/pem.rs"]
mod tests;
