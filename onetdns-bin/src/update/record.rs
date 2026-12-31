//! Versions on both sides of an update read this format, so it is part of the contract.

use onetdns_core::to_hex;

use super::{decode_sha256, version::Version, CONTRACT};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    Pending,
    Trial,
    Committed,
    Reverted,
}

impl State {
    pub(crate) fn name(self) -> &'static str {
        match self {
            State::Pending => "pending",
            State::Trial => "trial",
            State::Committed => "committed",
            State::Reverted => "reverted",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        [
            State::Pending,
            State::Trial,
            State::Committed,
            State::Reverted,
        ]
        .into_iter()
        .find(|state| state.name() == name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Record {
    pub(crate) state: State,
    pub(crate) from: String,
    pub(crate) to: String,
    pub(crate) from_sha256: [u8; 32],
    pub(crate) to_sha256: [u8; 32],
    /// Only on reverted records; one line.
    pub(crate) reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StartupAction {
    StartTrial,
    /// Swapped; only the start remains.
    AwaitActivation,
    Revert,
    Keep,
    ReportReverted,
    Discard,
}

fn version_field(value: &str) -> Option<String> {
    Version::parse(value).map(|_| value.to_string())
}

impl Record {
    /// None outside the contract format; the caller removes such records.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let mut format = None;
        let mut state = None;
        let mut from = None;
        let mut to = None;
        let mut from_sha256 = None;
        let mut to_sha256 = None;
        let mut reason = None;
        for line in text.lines() {
            let (key, value) = line.split_once('=')?;
            let slot_filled = match key {
                "format" => format.replace(value.parse::<u32>().ok()?).is_some(),
                "state" => state.replace(State::from_name(value)?).is_some(),
                "from" => from.replace(version_field(value)?).is_some(),
                "to" => to.replace(version_field(value)?).is_some(),
                "from_sha256" => from_sha256.replace(decode_sha256(value)?).is_some(),
                "to_sha256" => to_sha256.replace(decode_sha256(value)?).is_some(),
                "reason" if !value.is_empty() => reason.replace(value.to_string()).is_some(),
                "reason" => return None,
                _ => false,
            };
            if slot_filled {
                return None;
            }
        }
        if format? != CONTRACT {
            return None;
        }
        let state = state?;
        if (state == State::Reverted) != reason.is_some() {
            return None;
        }
        Some(Self {
            state,
            from: from?,
            to: to?,
            from_sha256: from_sha256?,
            to_sha256: to_sha256?,
            reason,
        })
    }

    pub(crate) fn encode(&self) -> String {
        let mut text = format!(
            "format={CONTRACT}\nstate={}\nfrom={}\nto={}\nfrom_sha256={}\nto_sha256={}\n",
            self.state.name(),
            self.from,
            self.to,
            to_hex(&self.from_sha256),
            to_hex(&self.to_sha256)
        );
        if let Some(reason) = &self.reason {
            text.push_str("reason=");
            text.push_str(&reason.replace(['\r', '\n'], " "));
            text.push('\n');
        }
        text
    }

    /// The hash counts too: after a crash before the swap the version alone could match.
    pub(crate) fn startup_action(&self, own_version: &str, installed: &[u8; 32]) -> StartupAction {
        let runs_to = own_version == self.to && *installed == self.to_sha256;
        let runs_from_with_to_installed = own_version == self.from && *installed == self.to_sha256;
        let runs_from = own_version == self.from && *installed == self.from_sha256;
        match self.state {
            State::Pending if runs_to => StartupAction::StartTrial,
            State::Pending if runs_from_with_to_installed => StartupAction::AwaitActivation,
            State::Trial if runs_to => StartupAction::Revert,
            State::Committed if runs_to => StartupAction::Keep,
            State::Reverted if runs_from => StartupAction::ReportReverted,
            _ => StartupAction::Discard,
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/update/record.rs"]
mod tests;
