use super::Connection;

const AMPLIFICATION_LIMIT: usize = 3;

#[derive(Default)]
pub(super) struct AmplificationCredit(usize);

impl AmplificationCredit {
    pub(super) fn earn(&mut self, received: usize) {
        self.0 = self.0.saturating_add(AMPLIFICATION_LIMIT * received);
    }

    pub(super) fn covers(&self, len: usize) -> bool {
        len <= self.0
    }

    pub(super) fn spend(&mut self, len: usize) {
        self.0 = self.0.saturating_sub(len);
    }
}

impl Connection {
    pub fn is_address_validated(&self) -> bool {
        let opening = self.opening.as_ref();
        opening.is_none_or(|opening| opening.amplification_credit.is_none())
    }

    pub(super) fn validate_address(&mut self) {
        if let Some(opening) = &mut self.opening {
            opening.amplification_credit = None;
        }
    }

    pub(super) fn amplification_credit(&mut self) -> Option<&mut AmplificationCredit> {
        self.opening.as_mut()?.amplification_credit.as_mut()
    }

    pub(super) fn may_send(&self, len: usize) -> bool {
        let opening = self.opening.as_ref();
        let credit = opening.and_then(|opening| opening.amplification_credit.as_ref());
        credit.is_none_or(|credit| credit.covers(len))
    }
}

#[cfg(test)]
#[path = "../../tests/unit/conn/amplification.rs"]
mod tests;
