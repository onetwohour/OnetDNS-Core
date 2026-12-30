//! From sorted names to a map, with the table handed back when compaction is abandoned.

use std::mem::size_of;

use super::dawg::DawgBuilder;
use super::layout::blocks_fit;
use super::prefilter::Prefilter;
use super::source::{SourceTable, SourceTableBuilder};
use super::{reverse_cmp, CompactDomainMap};
use crate::table::{DomainTable, SortedDomains};

fn rebuild_input_table(domains: &str, offsets: &[u32], sources: &SourceTable) -> DomainTable {
    let mut table = DomainTable::default();
    table.reserve(offsets.len().saturating_sub(1));
    for (index, window) in offsets.windows(2).enumerate() {
        let (start, end) = (window[0] as usize, window[1] as usize);
        let Some(key) = domains.get(start..end) else {
            continue;
        };
        if let Some(source) = sources.get(index) {
            table.insert_if_absent(key, source);
        }
    }
    table
}

fn collect_sources(sorted: &SortedDomains) -> SourceTable {
    let mut sources = SourceTableBuilder::with_capacity(sorted.len());
    for (_, source) in sorted.iter() {
        sources.push(source);
    }
    sources.finish()
}

/// Picks from a sample whether going through a small contiguous input beats overlapping the large
/// builder with the sorted table. Random or DGA lists build large automata, so dropping the 16-byte
/// sorted entries first is better; lists whose suffixes overlap well build small automata, so
/// building straight from the source has a lower peak.
fn staging_reduces_peak(sorted: &SortedDomains, total_bytes: usize) -> bool {
    const SAMPLE_ENTRIES: usize = 32 * 1024;
    if sorted.len() <= SAMPLE_ENTRIES {
        return false;
    }

    let mut sample = DawgBuilder::new();
    for (domain, _) in sorted.iter().take(SAMPLE_ENTRIES) {
        sample.insert_reversed(domain.as_bytes());
    }
    sample.complete();
    let sample_bytes = sample.footprint();
    staging_beats_direct(
        sample_bytes as u64,
        SAMPLE_ENTRIES as u64,
        sorted.len() as u64,
        total_bytes as u64,
    )
}

/// Whether the builder estimate scaled up from the sample exceeds the contiguous input. Counted in
/// u64, not usize: sample bytes times entries easily passes 4 GiB, and on 32-bit platforms a
/// saturated value becomes smaller after dividing by the sample count. That flips the decision, so
/// the platform with the least memory would pick the higher peak. `sample_entries` must not be 0.
fn staging_beats_direct(
    sample_bytes: u64,
    sample_entries: u64,
    entries: u64,
    total_bytes: u64,
) -> bool {
    let estimated_builder = sample_bytes
        .saturating_mul(entries)
        .div_ceil(sample_entries.max(1));
    let staged_input = total_bytes.saturating_add(
        entries
            .saturating_add(1)
            .saturating_mul(size_of::<u32>() as u64),
    );
    estimated_builder > staged_input
}

impl CompactDomainMap {
    /// After building, checks that the automaton accepts every entry. If one is missing,
    /// compaction is abandoned and the table is returned as is: using more memory beats silently
    /// using a wrong set.
    pub(crate) fn try_from_table(table: DomainTable) -> Result<Self, DomainTable> {
        if table.is_empty() {
            return Ok(Self::default());
        }
        if table.len() > u32::MAX as usize {
            return Err(table);
        }
        Self::try_from_sorted(table.into_sorted(reverse_cmp))
    }

    /// Takes names sorted with [`reverse_cmp`], each once.
    pub(crate) fn try_from_sorted(sorted: SortedDomains) -> Result<Self, DomainTable> {
        let entry_count = sorted.len();
        let fallback = |sorted: &SortedDomains| {
            let mut table = DomainTable::default();
            table.reserve(entry_count);
            for (domain, source) in sorted.iter() {
                table.insert_if_absent(domain, source);
            }
            table
        };
        if entry_count == 0 {
            return Ok(Self::default());
        }
        let total_bytes = sorted
            .iter()
            .try_fold(0usize, |total, (key, _)| total.checked_add(key.len()))
            .filter(|total| blocks_fit(*total));
        let Some(total_bytes) = total_bytes else {
            return Err(fallback(&sorted));
        };

        let sources = collect_sources(&sorted);
        if staging_reduces_peak(&sorted, total_bytes) {
            let (domains, offsets) = sorted.into_staged(total_bytes);
            return Self::try_from_staged(domains, offsets, sources);
        }
        let mut builder = DawgBuilder::new();
        for (domain, _) in sorted.iter() {
            builder.insert_reversed(domain.as_bytes());
        }
        builder.complete();
        if !sorted
            .iter()
            .all(|(domain, _)| builder.contains_reversed(domain.as_bytes()))
        {
            return Err(fallback(&sorted));
        }
        drop(sorted);
        Ok(Self::from_builder(builder, sources))
    }

    /// Takes names back to back, sorted with [`reverse_cmp`] and each once, with `offsets` holding
    /// where each starts followed by the total length, and one source per name.
    pub(crate) fn try_from_staged(
        domains: String,
        offsets: Vec<u32>,
        sources: SourceTable,
    ) -> Result<Self, DomainTable> {
        if offsets.len() < 2 {
            return Ok(Self::default());
        }
        if !offsets
            .last()
            .is_some_and(|total| blocks_fit(*total as usize))
        {
            return Err(rebuild_input_table(&domains, &offsets, &sources));
        }
        let mut builder = DawgBuilder::new();
        for window in offsets.windows(2) {
            let (start, end) = (window[0] as usize, window[1] as usize);
            builder.insert_reversed(&domains.as_bytes()[start..end]);
        }
        builder.complete();
        if !offsets.windows(2).all(|window| {
            let (start, end) = (window[0] as usize, window[1] as usize);
            builder.contains_reversed(&domains.as_bytes()[start..end])
        }) {
            return Err(rebuild_input_table(&domains, &offsets, &sources));
        }
        drop(domains);
        drop(offsets);
        Ok(Self::from_builder(builder, sources))
    }

    fn from_builder(builder: DawgBuilder, sources: SourceTable) -> Self {
        let packed = builder.pack();
        assert_eq!(
            packed.counts.first().copied().unwrap_or(0),
            sources.len() as u32,
            "Validated compact filter item count changed while packing"
        );
        let (blocks, tail_bytes) = Self::lay_out(packed);
        Self {
            states: blocks,
            tail_bytes,
            prefilter: Prefilter::default(),
            sources,
        }
        .with_prefilter()
    }

    fn with_prefilter(mut self) -> Self {
        if let Some(mut prefilter) = Prefilter::for_names(self.len()) {
            if self
                .for_each_entry(|_, key, _| prefilter.insert(key.as_bytes()))
                .is_ok()
            {
                self.prefilter = prefilter;
            }
        }
        self
    }
}

#[cfg(test)]
#[path = "../../tests/unit/compact/build.rs"]
mod tests;
