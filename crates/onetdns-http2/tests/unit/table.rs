use super::*;

impl Table {
    pub(crate) fn size(&self) -> usize {
        self.size
    }
}

#[test]
/// Entries of every size churn through the table and past the end of its buffer, and it keeps
/// matching a list of separate entries.
fn the_table_matches_a_list_of_separate_entries() {
    let limit = 256;
    let mut table = Table::new(limit as u16);
    let mut model: VecDeque<(Vec<u8>, Vec<u8>)> = VecDeque::new();
    let model_size = |model: &VecDeque<(Vec<u8>, Vec<u8>)>| -> usize {
        model
            .iter()
            .map(|(n, v)| entry_size(n.len() + v.len()))
            .sum()
    };
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    for step in 0..20_000u64 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let name = vec![b'n' + (step % 7) as u8; (seed >> 8) as usize % 40];
        let value = vec![(step % 3) as u8; (seed >> 16) as usize % 190];
        let size = entry_size(name.len() + value.len());
        let room = (seed >> 32) as usize % (limit + 1);
        if size <= room {
            table.evict_to(room - size);
            while model_size(&model) > room - size {
                model.pop_front();
            }
            table.push(&name, &value);
            model.push_back((name, value));
        } else {
            table.evict_to(room);
            while model_size(&model) > room {
                model.pop_front();
            }
        }

        assert_eq!(table.size(), model_size(&model));
        assert_eq!(table.len(), model.len());
        for (index, (name, value)) in model.iter().enumerate() {
            assert_eq!(table.get(index), Some((name.as_slice(), value.as_slice())));
        }
        assert_eq!(table.get(model.len()), None);
        assert!(
            table.bytes.capacity() <= limit,
            "테이블 버퍼가 한도보다 커졌습니다"
        );
    }
}
