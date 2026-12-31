use std::collections::BTreeSet;

use onetdns_core::fuzz::Rng;

use super::*;

type Bytes = Vec<u8>;

/// Of names in the order they are read, so each is taken from its last byte.
fn trie(names: &BTreeSet<Bytes>) -> Trie {
    let mut trie = TrieBuilder::default();
    names.iter().for_each(|name| trie.push(name));
    trie.finish()
}

fn set<const N: usize>(names: [&[u8]; N]) -> BTreeSet<Bytes> {
    names.map(<[u8]>::to_vec).into()
}

fn listed(trie: &Trie) -> Vec<Bytes> {
    let names = (0..trie.len()).map_while(|rank| trie.name(rank));
    names.map(|name| name.into_iter().rev().collect()).collect()
}

fn agree(trie: &Trie, names: &BTreeSet<Bytes>, asked: &[u8]) {
    let name: Bytes = asked.iter().rev().copied().collect();
    let below = |known: &[u8]| names.range(..known.to_vec()).count();
    let rank = |known: &[u8]| names.contains(known).then(|| below(known));
    assert_eq!(trie.find(&name), rank(asked), "{asked:?}");
    for whole in [|_| true, |start: usize| start % 2 == 0] {
        let ends = (1..=asked.len()).rev().map(|len| (len, asked.len() - len));
        let mut ends = ends.filter(|&(_, start)| whole(start));
        let longest = ends.find_map(|(len, start)| Some((rank(&asked[..len])?, start)));
        let taken = std::cell::RefCell::new(Vec::new());
        let takes = |rank, start| {
            taken.borrow_mut().push((rank, start));
            whole(start)
        };
        assert_eq!(trie.find_end(&name, takes), longest, "{asked:?}");
        let ends = (1..=asked.len()).map(|len| (&asked[..len], asked.len() - len));
        let named = ends.filter_map(|(known, start)| Some((rank(known)?, start)));
        assert_eq!(taken.into_inner(), named.collect::<Vec<_>>(), "{asked:?}");
    }
}

fn holds(names: &BTreeSet<Bytes>) {
    let built = trie(names);
    let read = Trie::checked(built.bytes().to_vec(), names.len()).unwrap();
    for trie in [&built, &read] {
        assert_eq!(trie.len(), names.len());
        assert!(listed(trie).iter().eq(names));
        assert_eq!(trie.name(names.len()), None);
        for name in names {
            agree(trie, names, name);
            agree(trie, names, &[name, &b"x"[..]].concat());
            agree(trie, names, &name[..name.len().saturating_sub(1)]);
        }
    }
}

#[test]
fn a_tree_of_one_name_or_none_has_no_blocks_to_spare() {
    holds(&set([]));
    holds(&set([b""]));
    holds(&set([b"a"]));
    holds(&set([b"", b"a"]));
    assert_eq!(trie(&set([b""])).bytes().len(), 0);
    assert_eq!(trie(&set([])).root, None);
}

#[test]
fn an_edge_takes_a_text_of_any_length() {
    for len in [1, 2, 7, 8, 9, 255, 256, 257, 258, 511, 512, 513, 762] {
        let long = vec![b'a'; len];
        let branched = |at: usize| [&long[..at], b"b"].concat();
        holds(&[long.clone()].into());
        holds(&[long.clone(), branched(len / 2), branched(len - 1)].into());
        holds(&[long.clone(), long[..len - 1].to_vec(), b"z".to_vec()].into());
    }
}

#[test]
fn a_block_takes_an_edge_for_every_byte() {
    for count in [1, 7, 8, 9, 10, 255, 256] {
        let labels = (0..count).map(|label| label as u8);
        let single: BTreeSet<Bytes> = labels.map(|label| vec![label]).collect();
        holds(&single);
        let deep = single.iter().map(|label| [label, &[7; 255][..]].concat());
        holds(&deep.clone().collect());
        holds(&deep.chain(single.clone()).chain([vec![]]).collect());
    }
}

fn built(names: &BTreeSet<Bytes>) -> Trie {
    let built = trie(names);
    let read = Trie::checked(built.bytes().to_vec(), names.len()).unwrap();
    assert!(listed(&read).iter().eq(names));
    for name in names.iter().rev().step_by(names.len().div_ceil(5)) {
        agree(&read, names, name);
    }
    read
}

#[test]
fn fields_are_as_wide_as_the_largest_needs() {
    let widths = |count: usize, padding: usize| {
        let numbered = |prefix: &str, count: usize| -> Vec<Bytes> {
            let text = |n: usize| format!("{prefix}{n:06}{:0padding$}", n * 7919 % 9973);
            (0..count).map(|n| text(n).into_bytes()).collect()
        };
        let mut names: BTreeSet<Bytes> = numbered("a", count).into_iter().collect();
        names.extend(numbered("b", count));
        built(&names).root().unwrap().widths()
    };
    assert_eq!(widths(1, 0), [0, 0, 1]);
    assert_eq!(widths(200, 0), [2, 1, 1]);
    assert_eq!(widths(9000, 9), [3, 2, 1]);
    assert_eq!(widths(66_000, 0), [3, 6, 1]);
}

#[test]
fn a_block_of_the_most_and_longest_texts_can_be_read() {
    let long = |label: u8| [&[label][..], &[7; 256]].concat();
    let below_the_first = (0..66_000).map(|n| [&long(0)[..], n.to_string().as_bytes()].concat());
    built(&below_the_first.chain((1..=255).map(long)).collect());
}

#[test]
fn lookups_agree_with_a_search_of_every_name() {
    let mut rng = Rng::new(0x7421);
    for round in 0..400 {
        let letters = 1 + rng.below(4);
        let name = |rng: &mut Rng, most: usize| -> Bytes {
            let bytes = (0..rng.below(most)).map(|_| b'a' + rng.below(letters) as u8);
            bytes.collect()
        };
        let most = [4, 9, 40][round % 3];
        let names: BTreeSet<Bytes> = (0..rng.below(60)).map(|_| name(&mut rng, most)).collect();
        holds(&names);
        let built = trie(&names);
        for _ in 0..50 {
            agree(&built, &names, &name(&mut rng, most + 2));
        }
    }
}

fn sample() -> BTreeSet<Bytes> {
    let mut names = set([
        b"",
        b"moc",
        b"moc.a",
        b"moc.ab",
        b"moc.sda.x",
        b"ten.long-enough",
    ]);
    names.extend((0..12u8).map(|n| [b"gro.", &[b'a' + n][..]].concat()));
    names
}

#[test]
fn blocks_that_are_not_one_whole_tree_are_refused() {
    let names = sample();
    let whole = trie(&names).bytes().to_vec();
    let last = whole.len() - PADDING;
    let checked = |bytes: &[u8], names| Trie::checked(bytes.to_vec(), names).is_ok();
    assert!(checked(&whole, names.len()));
    for count in [0, names.len() - 1, names.len() + 1, usize::MAX] {
        assert!(!checked(&whole, count), "{count}");
    }
    for end in 0..whole.len() {
        assert!(!checked(&whole[..end], names.len()), "{end}");
    }
    let twice = [&whole[..last], &whole].concat();
    assert!(!checked(&twice, names.len()));
    assert!(!checked(&twice, 2 * names.len()));
    let longer = [&whole[..], &[0]].concat();
    assert!(!checked(&longer, names.len()));
    assert!(!checked(&[0; PADDING], 0) && !checked(&[0; PADDING - 1], 1));
    assert!(checked(&[], 0) && checked(&[], 1) && !checked(&[], 2));
}

#[test]
fn a_block_whose_labels_are_out_of_order_is_refused() {
    let names = set([b"a", b"b"]);
    let whole = trie(&names).bytes().to_vec();
    let labels = HEADER..HEADER + 2;
    assert_eq!(whole[labels.clone()], *b"ab");
    for (pair, whether) in [(b"ab", true), (b"ac", true), (b"ba", false), (b"aa", false)] {
        let mut bytes = whole.clone();
        bytes[labels.clone()].copy_from_slice(pair);
        assert_eq!(Trie::checked(bytes, 2).is_ok(), whether, "{pair:?}");
    }
}

#[test]
fn damaged_blocks_are_refused_or_still_a_tree() {
    let names = sample();
    let whole = trie(&names).bytes().to_vec();
    let mut accepted = 0;
    for at in 0..whole.len() {
        for value in 0..=u8::MAX {
            let mut bytes = whole.clone();
            bytes[at] = value;
            let Ok(trie) = Trie::checked(bytes, names.len()) else {
                continue;
            };
            accepted += 1;
            let read: BTreeSet<Bytes> = listed(&trie).into_iter().collect();
            assert_eq!(read.len(), names.len(), "{at} {value}");
            for (rank, name) in read.iter().enumerate() {
                let name: Bytes = name.iter().rev().copied().collect();
                assert_eq!(trie.find(&name), Some(rank), "{at} {value}");
            }
        }
    }
    assert!(accepted > whole.len());
}
