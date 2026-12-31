use super::*;

fn run_of(names: &[Vec<u8>]) -> Run {
    Run::of(names.iter().map(Vec::as_slice))
}

fn read(run: Run) -> Vec<Vec<u8>> {
    let mut cursor = run.into_cursor();
    let names = std::iter::from_fn(|| {
        cursor.advance()?;
        Some(cursor.name.clone())
    });
    names.collect()
}

fn numbered(count: usize) -> Vec<Vec<u8>> {
    let names = (0..count).map(|n| format!("moc.elpmaxe.{n:07}").into_bytes());
    names.collect()
}

/// Of lengths on both sides of what one byte counts.
fn long(count: usize) -> Vec<u8> {
    vec![b'a'; count]
}

#[test]
fn a_run_reads_back_as_its_names() {
    let edges = [0, 1, 127, 128, 129, 255, 256, KEY_MAX - 1, KEY_MAX].map(long);
    let mut parted: Vec<_> = [127, 128, 300].map(long).to_vec();
    parted.push([long(300), b"b".to_vec()].concat());
    parted.push([long(2), long(200).to_ascii_uppercase()].concat());
    parted.sort();
    for names in [
        vec![],
        vec![vec![]],
        edges.to_vec(),
        parted,
        numbered(40_000),
    ] {
        let run = run_of(&names);
        let text: usize = run.pieces().iter().map(|piece| piece.len()).sum();
        let table = run.pieces.capacity() * size_of::<Box<[u8]>>();
        assert_eq!(run.held(), text + table);
        assert_eq!(run.pieces().len(), text.div_ceil(PIECE_BYTES + 1));
        let stored = Run::checked(run.pieces().to_vec()).unwrap();
        assert_eq!(read(run), names);
        assert_eq!(read(stored), names);
    }
}

#[test]
fn a_piece_is_freed_once_it_is_read() {
    let run = run_of(&numbered(120_000));
    let sizes: Vec<usize> = run.pieces().iter().map(|piece| piece.len()).collect();
    assert!(sizes.len() > 2);
    let table = run.pieces.capacity() * size_of::<Box<[u8]>>();
    let mut cursor = run.into_cursor();
    let mut left = Vec::new();
    while cursor.advance().is_some() {
        let in_memory = cursor.piece.len()
            + cursor
                .later
                .as_slice()
                .iter()
                .map(|p| p.len())
                .sum::<usize>();
        assert_eq!(cursor.held, in_memory + table);
        if left.last() != Some(&in_memory) {
            left.push(in_memory);
        }
    }
    let expected: Vec<usize> = (0..sizes.len())
        .map(|at| sizes[at..].iter().sum())
        .collect();
    assert_eq!(left, expected);
    assert_eq!(cursor.held, table);
}

#[test]
fn a_run_that_names_no_order_of_names_is_refused() {
    let checked = |pieces: &[&[u8]]| {
        let pieces = pieces.iter().map(|&piece| piece.into()).collect();
        Run::checked(pieces).map(read)
    };
    let names = |names: &[&str]| Some(names.iter().map(|name| name.as_bytes().to_vec()).collect());
    assert_eq!(checked(&[&[0, 1, b'a', 0, 1, b'b']]), names(&["a", "b"]));
    assert_eq!(
        checked(&[&[0, 1, b'a'], &[1, 1, b'b']]),
        names(&["a", "ab"])
    );
    assert_eq!(checked(&[&[0, 0]]), names(&[""]));
    for (why, pieces) in [
        ("out of order", &[&[0, 1, b'b', 0, 1, b'a'][..]][..]),
        ("twice", &[&[0, 1, b'a', 1, 0]]),
        ("twice, in two pieces", &[&[0, 1, b'a'], &[0, 1, b'a']]),
        ("an empty name later", &[&[0, 1, b'a', 0, 0]]),
        ("a prefix later", &[&[0, 2, b'a', b'b', 1, 0]]),
        ("shares with nothing", &[&[1, 1, b'a']]),
        ("shares more than there is", &[&[0, 1, b'a', 2, 1, b'b']]),
        ("an empty piece", &[&[], &[0, 0]]),
        ("no added length", &[&[0]]),
        ("half a length", &[&[0, 0x80]]),
        ("cut short", &[&[0, 2, b'a']]),
        ("cut between pieces", &[&[0, 2, b'a'], b"b"]),
    ] {
        assert_eq!(checked(pieces), None, "{why}");
    }
}

#[test]
fn a_name_longer_than_a_key_is_refused() {
    for (first, added) in [(KEY_MAX + 1, None), (KEY_MAX, Some(1)), (1, Some(KEY_MAX))] {
        let mut names = vec![long(first)];
        names.extend(added.map(|added| long(first + added)));
        assert!(Run::checked(run_of(&names).pieces().to_vec()).is_none());
    }
}

#[test]
fn a_damaged_run_never_panics() {
    let mut names = numbered(50);
    names.push(b"net".to_vec());
    let run = run_of(&names);
    let whole = &run.pieces()[0];
    for at in 0..whole.len() {
        assert!(Run::checked(vec![whole[..at].into()]).is_none_or(|run| read(run).len() < 51));
        for bit in 0..8 {
            let mut damaged = whole.clone();
            damaged[at] ^= 1 << bit;
            if let Some(run) = Run::checked(vec![damaged]) {
                assert!(read(run).windows(2).all(|pair| pair[0] < pair[1]));
            }
        }
    }
}
