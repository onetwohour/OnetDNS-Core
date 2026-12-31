use onetdns_core::fuzz::Rng;

use super::*;

fn table(sources: &[u32]) -> SourceTable {
    let mut table = SourceTable::default();
    sources.iter().for_each(|source| table.push(*source));
    table
}

fn listed(table: &SourceTable) -> Vec<u32> {
    (0..table.len())
        .map_while(|index| table.get(index))
        .collect()
}

#[test]
fn sources_take_the_width_of_the_largest() {
    for (sources, width) in [
        (&[][..], 0),
        (&[17, 17, 17], 0),
        (&[u32::MAX, u32::MAX], 0),
        (&[70_000, 70_000], 0),
        (&[1, 2, u32::MAX], 1),
        (&[0xfe, 0], 1),
        (&[0xff, 0], 2),
        (&[0, 0xfffe, u32::MAX], 2),
        (&[0, 0xffff, u32::MAX], 4),
        (&[u32::MAX - 1, u32::MAX], 4),
    ] {
        let table = table(sources);
        assert_eq!(listed(&table), sources);
        assert_eq!(table.get(sources.len()), None);
        assert_eq!(
            (table.width(), table.bytes().len()),
            (width, width * sources.len()),
            "{sources:?}"
        );
        let read = SourceTable::from_bytes(width, table.bytes().to_vec());
        assert_eq!(
            read.map(|read| listed(&read)),
            (width != 0).then(|| sources.to_vec())
        );
    }
}

#[test]
fn sources_stay_as_the_table_widens() {
    let mut rng = Rng::new(41);
    for _ in 0..300 {
        let widest = [1, 3, 0xff, 0x100, 0xffff, 0x1_0000, usize::MAX][rng.below(7)];
        let next = |rng: &mut Rng| match rng.below(9) {
            0 => u32::MAX,
            _ => rng.below(widest) as u32,
        };
        let sources: Vec<u32> = (0..rng.below(40)).map(|_| next(&mut rng)).collect();
        assert_eq!(listed(&table(&sources)), sources);
    }
}

#[test]
fn bytes_that_no_table_has_are_refused() {
    for (width, bytes) in [(0, 0), (3, 3), (8, 8), (2, 3), (4, 6)] {
        let table = SourceTable::from_bytes(width, vec![0; bytes]);
        assert!(table.is_none(), "{width} {bytes}");
    }
}
