use std::fmt;
use std::sync::Arc;

use onetdns_core::memory::{Body, Budget, Buffer, Share};

pub(super) struct Writing {
    kept: Option<Buffer>,
    len: usize,
    limit: usize,
}

impl Writing {
    pub(super) fn new(requests: &Arc<Budget>) -> Self {
        Self {
            kept: Some(Buffer::new(Share::new(requests.clone()))),
            len: 0,
            limit: requests.limit(),
        }
    }

    pub(super) fn finish(self) -> Result<Body<'static>, usize> {
        let mut kept = self.kept.ok_or(self.len)?;
        kept.shrink();
        Ok(Body::Paid(kept))
    }
}

impl fmt::Write for Writing {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.len += text.len();
        self.kept = self.kept.take().and_then(|mut kept| {
            let fits = kept.append(text.as_bytes());
            fits.then_some(kept)
        });
        if self.len > self.limit {
            return Err(fmt::Error);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "../../tests/unit/api/body.rs"]
mod tests;
