//! The memory zones take, paid for before it is allocated.

use std::ops::Deref;
use std::sync::{Arc, OnceLock};

use onetdns_core::memory::{self, Budget, Share};
use onetdns_proto::Record;

pub fn budget() -> &'static Arc<Budget> {
    static BUDGET: OnceLock<Arc<Budget>> = OnceLock::new();
    BUDGET.get_or_init(|| Arc::new(Budget::new(memory::configured())))
}

pub fn share() -> Share {
    Share::new(budget().clone())
}

pub fn no_room() -> String {
    format!(
        "Not enough memory is left for zones, which may take {} MiB together",
        budget().limit() >> 20
    )
}

pub fn pay(share: &Share, bytes: usize) -> Result<(), String> {
    share.resize(0, bytes).then_some(()).ok_or_else(no_room)
}

#[derive(Debug)]
pub struct Records {
    pub(crate) records: Vec<Record>,
    pub(crate) share: Share,
}

impl Default for Records {
    fn default() -> Self {
        Self::new(share())
    }
}

impl Records {
    pub fn new(share: Share) -> Self {
        Self {
            records: Vec::new(),
            share,
        }
    }

    pub fn push(&mut self, record: Record) -> Result<(), String> {
        if !self.share.reserve(&mut self.records, 1, usize::MAX) {
            return Err(no_room());
        }
        pay(&self.share, record.footprint() - size_of::<Record>())?;
        self.records.push(record);
        Ok(())
    }

    pub fn extend(&mut self, records: impl IntoIterator<Item = Record>) -> Result<(), String> {
        records.into_iter().try_for_each(|record| self.push(record))
    }

    pub fn into_records(self) -> Vec<Record> {
        self.records
    }

    pub(crate) fn shrink_to_fit(&mut self) {
        let taken = |records: &Vec<Record>| records.capacity() * size_of::<Record>();
        let before = taken(&self.records);
        self.records.shrink_to_fit();
        self.share.resize(before, taken(&self.records));
    }
}

impl TryFrom<Vec<Record>> for Records {
    type Error = String;

    fn try_from(records: Vec<Record>) -> Result<Self, String> {
        let share = share();
        let held = records.iter().map(Record::footprint).sum::<usize>();
        let spare = records.capacity() - records.len();
        pay(&share, held + spare * size_of::<Record>())?;
        Ok(Self { records, share })
    }
}

impl Deref for Records {
    type Target = [Record];

    fn deref(&self) -> &[Record] {
        &self.records
    }
}

#[cfg(test)]
#[path = "../tests/unit/budget.rs"]
mod tests;
