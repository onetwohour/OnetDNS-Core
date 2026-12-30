//! Update records and the startup decision. The record is the only state saying how far this node's
//! update has come: one key=value per line. Versions on both sides of an update read each other's
//! records, so the format is part of the update contract. Keys this version does not know are
//! skipped; a record that breaks the format otherwise is stale and removed.

use onetdns_core::to_hex;

use super::{decode_sha256, version::Version, CONTRACT};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    /// Record written; swapping, or swapped and waiting to start.
    Pending,
    /// The new version is on trial.
    Trial,
    /// The new version got ready and was committed.
    Committed,
    /// The trial failed and the previous version was restored.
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
    /// Mark the record trial and start a trial run.
    StartTrial,
    /// Swapped; only the start remains. The record is left alone.
    AwaitActivation,
    /// An earlier trial ended with neither commit nor revert; revert it.
    Revert,
    /// A committed update, kept for rollback.
    Keep,
    /// A reverted update; report the reason and keep it.
    ReportReverted,
    /// A stale record that does not match the current executable; remove it.
    Discard,
}

fn version_field(value: &str) -> Option<String> {
    Version::parse(value).map(|_| value.to_string())
}

impl Record {
    /// None outside the contract format: a repeated or missing key, a malformed value, another
    /// contract number, or a reason on a record that is not reverted. The caller removes such
    /// records.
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

    /// Newlines in the reason become spaces.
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

    /// `own_version` is the starting binary's version, `installed` the SHA-256 of the executable at
    /// the install path. The hash is compared too because the record and the file can diverge:
    /// after a crash before the swap, or a file replaced by hand, the version can match while the
    /// record is stale.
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
