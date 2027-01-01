use super::event::QueryEvent;
use super::record::RecordView;

/// Copied out so conversion runs without the ring's lock.
#[derive(Default)]
pub(crate) struct CopiedRecords {
    pub ids: Vec<u64>,
    pub bytes: Vec<u8>,
}

impl CopiedRecords {
    pub(crate) fn of<'a>(picked: impl IntoIterator<Item = (u64, RecordView<'a>)>) -> Self {
        let mut copied = CopiedRecords::default();
        for (id, record) in picked {
            copied.push(id, &record);
        }
        copied
    }

    pub(crate) fn push(&mut self, id: u64, record: &RecordView<'_>) {
        self.ids.push(id);
        self.bytes.extend_from_slice(record.bytes());
    }

    pub(crate) fn clear(&mut self) {
        self.ids.clear();
        self.bytes.clear();
    }

    pub(crate) fn len(&self) -> usize {
        self.ids.len()
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (u64, RecordView<'_>)> + Clone {
        self.ids.iter().copied().zip(records(&self.bytes))
    }

    pub(crate) fn events(&self) -> impl Iterator<Item = QueryEvent> + Clone + '_ {
        self.iter()
            .map(|(id, record)| QueryEvent::from_record(id, &record))
    }
}

pub(crate) fn records(bytes: &[u8]) -> impl Iterator<Item = RecordView<'_>> + Clone {
    let mut at = 0;
    std::iter::from_fn(move || {
        let record = RecordView::parse(bytes.get(at..)?)?;
        at += record.bytes().len();
        Some(record)
    })
}
