use super::key_sort::KeySort;
use super::{reversed, MapBuilder, NameMap, Run};
use crate::engine::KEY_MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Edit {
    Add(u32),
    Remove,
}

#[derive(Default)]
pub(crate) struct NameEdits(KeySort<Edit, 0>);

impl NameEdits {
    pub(crate) fn of_runs(runs: impl IntoIterator<Item = Run>, edit: Edit) -> Self {
        Self(KeySort::of_runs(runs, edit))
    }

    /// No query has a name longer than its key.
    pub(crate) fn push(&mut self, edit: Edit, name: &str) {
        if name.len() <= KEY_MAX {
            self.0.push(edit, reversed(name), []);
        }
    }

    pub(crate) fn into_runs(self) -> Vec<Run> {
        self.0.into_runs()
    }

    pub(crate) fn numbered(self, number: u32) -> KeySort<(u32, Edit), 0> {
        self.0.marked(|edit| (number, edit))
    }

    pub(crate) fn append(&mut self, later: Self) {
        self.0.append(later.0);
    }

    pub(crate) fn held(&self) -> usize {
        self.0.held()
    }

    /// `None` when the names and what is left of the edits take more than `room`.
    pub(crate) fn build(self, room: usize) -> Option<NameMap> {
        let mut edits = self.0.merge();
        let mut map = MapBuilder::default();
        loop {
            let mut source = None;
            let name = edits.next(|edit, []| {
                source = match edit {
                    Edit::Add(added) => source.or(Some(added)),
                    Edit::Remove => None,
                };
            });
            let Some(name) = name else {
                break;
            };
            if let Some(source) = source {
                map.push(name, source);
            }
            if edits.unread() + map.held() > room {
                return None;
            }
        }
        let map = map.finish();
        (map.storage_bytes() <= room).then_some(map)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/names/edits.rs"]
mod tests;
