//! The sorted tree a zone keeps its NSEC or NSEC3 proofs in.

use std::cmp::Ordering;
use std::sync::Arc;

use onetdns_core::Uptime;

use super::proof::Proof;

/// A node splits in two past twice this many entries.
const FANOUT: usize = 32;

/// Proofs in sorted order. Versions of a zone share every node a write leaves alone: a write copies
/// only the path from the root to one leaf. Removal frees empty nodes but merges none, and a branch
/// left with one child gives way to it, so leaves may sit at different depths.
#[derive(Clone, Default)]
pub(super) struct ProofTree {
    root: Option<Subtree>,
}

/// A node with what a search, a purge, or an eviction needs to know about it without going in.
#[derive(Clone)]
struct Subtree {
    node: Node,
    /// The last proof in it; searches are routed by it.
    last: Arc<Proof>,
    /// Records and signatures in it, expired ones included until they are dropped.
    records: usize,
    /// No proof in it expires before this.
    next_expiry: Uptime,
}

#[derive(Clone)]
enum Node {
    Leaf(Arc<[Arc<Proof>]>),
    Branch(Arc<[Subtree]>),
}

impl ProofTree {
    pub(super) fn records(&self) -> usize {
        self.root.as_ref().map_or(0, |root| root.records)
    }

    /// No proof held expires before this.
    pub(super) fn next_expiry(&self) -> Option<Uptime> {
        self.root.as_ref().map(|root| root.next_expiry)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.root.is_none()
    }

    /// The proof equal to the target; `order` compares a proof with it.
    pub(super) fn exact(&self, order: impl Fn(&Proof) -> Ordering) -> Option<&Proof> {
        let mut node = &self.root.as_ref()?.node;
        loop {
            match node {
                Node::Branch(children) => node = &children[route(children, &order)].node,
                Node::Leaf(proofs) => {
                    let place = proofs.partition_point(|proof| order(proof) == Ordering::Less);
                    let proof = proofs.get(place)?;
                    return (order(proof) == Ordering::Equal).then_some(&**proof);
                }
            }
        }
    }

    /// The last proof before the target, or the last of all when none is: denial chains wrap.
    pub(super) fn before(&self, order: impl Fn(&Proof) -> Ordering) -> Option<&Proof> {
        let root = self.root.as_ref()?;
        // The last proof left of the path so far, or the last of all while none is.
        let mut before: &Proof = &root.last;
        let mut node = &root.node;
        loop {
            match node {
                Node::Branch(children) => {
                    let index = route(children, &order);
                    if let Some(left) = index.checked_sub(1) {
                        before = &*children[left].last;
                    }
                    node = &children[index].node;
                }
                Node::Leaf(proofs) => {
                    let place = proofs.partition_point(|proof| order(proof) == Ordering::Less);
                    return Some(place.checked_sub(1).map_or(before, |place| &*proofs[place]));
                }
            }
        }
    }

    #[cfg(test)]
    pub(super) fn iter(&self) -> impl Iterator<Item = &Proof> {
        fn walk<'a>(node: &'a Node, proofs: &mut Vec<&'a Proof>) {
            match node {
                Node::Leaf(leaf) => proofs.extend(leaf.iter().map(|proof| &**proof)),
                Node::Branch(children) => {
                    children.iter().for_each(|child| walk(&child.node, proofs))
                }
            }
        }
        let mut proofs = Vec::new();
        if let Some(root) = &self.root {
            walk(&root.node, &mut proofs);
        }
        proofs.into_iter()
    }

    /// Puts `proof` in order, in place of an equal one; `order` compares a proof with it. Expired
    /// proofs in the leaf it lands in go as well.
    pub(super) fn put(
        &mut self,
        proof: Arc<Proof>,
        order: impl Fn(&Proof) -> Ordering,
        now: Uptime,
    ) {
        let parts = match &self.root {
            Some(root) => root.put(proof, &order, now),
            None => [Subtree::leaf(vec![proof]), None],
        };
        self.root = match parts {
            [Some(lower), Some(upper)] => Subtree::branch(vec![lower, upper]),
            [one, None] | [None, one] => one,
        };
    }

    /// Drops every proof that expires by `deadline`.
    pub(super) fn drop_expiring(&mut self, deadline: Uptime) {
        if self.next_expiry().is_some_and(|next| next <= deadline) {
            self.root = self
                .root
                .as_ref()
                .and_then(|root| root.without_expiring(deadline));
        }
    }

    /// Drops the proof that expires first.
    pub(super) fn drop_next_expiring(&mut self) {
        self.root = self.root.as_ref().and_then(Subtree::without_next_expiring);
    }
}

impl Subtree {
    /// None for no proofs.
    fn leaf(proofs: Vec<Arc<Proof>>) -> Option<Self> {
        Some(Subtree {
            last: proofs.last()?.clone(),
            records: proofs.iter().map(|proof| proof.len()).sum(),
            next_expiry: proofs.iter().map(|proof| proof.expiry).min()?,
            node: Node::Leaf(proofs.into()),
        })
    }

    /// None for no children; a lone child stands in for its branch.
    fn branch(mut children: Vec<Subtree>) -> Option<Self> {
        if children.len() == 1 {
            return children.pop();
        }
        Some(Subtree {
            last: children.last()?.last.clone(),
            records: children.iter().map(|child| child.records).sum(),
            next_expiry: children.iter().map(|child| child.next_expiry).min()?,
            node: Node::Branch(children.into()),
        })
    }

    /// This subtree with `proof` in place of an equal one: one subtree, or two once it outgrows a
    /// node. Expired proofs in the leaf it lands in go as well.
    fn put(
        &self,
        proof: Arc<Proof>,
        order: &impl Fn(&Proof) -> Ordering,
        now: Uptime,
    ) -> [Option<Self>; 2] {
        match &self.node {
            Node::Leaf(proofs) => {
                let mut kept = Vec::with_capacity(proofs.len() + 1);
                kept.extend(proofs.iter().filter(|kept| !kept.expired(now)).cloned());
                match kept.binary_search_by(|kept| order(kept)) {
                    Ok(place) => kept[place] = proof,
                    Err(place) => kept.insert(place, proof),
                }
                halves(kept, Self::leaf)
            }
            Node::Branch(children) => {
                let index = route(children, order);
                let parts = children[index].put(proof, order, now);
                let mut children = children.to_vec();
                children.splice(index..=index, parts.into_iter().flatten());
                halves(children, Self::branch)
            }
        }
    }

    /// This subtree without the proofs that expire by `deadline`; None once none is left.
    fn without_expiring(&self, deadline: Uptime) -> Option<Self> {
        if self.next_expiry > deadline {
            return Some(self.clone());
        }
        match &self.node {
            Node::Leaf(proofs) => Self::leaf(
                proofs
                    .iter()
                    .filter(|proof| proof.expiry > deadline)
                    .cloned()
                    .collect(),
            ),
            Node::Branch(children) => Self::branch(
                children
                    .iter()
                    .filter_map(|child| child.without_expiring(deadline))
                    .collect(),
            ),
        }
    }

    /// This subtree without the proof that expires first; None once none is left.
    fn without_next_expiring(&self) -> Option<Self> {
        match &self.node {
            Node::Leaf(proofs) => {
                let (at, _) = proofs
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, proof)| proof.expiry)?;
                Self::leaf(
                    proofs[..at]
                        .iter()
                        .chain(&proofs[at + 1..])
                        .cloned()
                        .collect(),
                )
            }
            Node::Branch(children) => {
                let (at, child) = children
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, child)| child.next_expiry)?;
                let rest = child.without_next_expiring();
                let mut children = children.to_vec();
                children.splice(at..=at, rest);
                Self::branch(children)
            }
        }
    }
}

/// The child that holds the target if any does: the first not wholly before it, else the last.
fn route(children: &[Subtree], order: &impl Fn(&Proof) -> Ordering) -> usize {
    children
        .partition_point(|child| order(&child.last) == Ordering::Less)
        .min(children.len() - 1)
}

/// `entries` as one node, or as two halves once they are more than a node holds.
fn halves<T>(mut entries: Vec<T>, node: fn(Vec<T>) -> Option<Subtree>) -> [Option<Subtree>; 2] {
    let upper = (entries.len() > 2 * FANOUT).then(|| entries.split_off(entries.len() / 2));
    [node(entries), upper.and_then(node)]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, HashSet};
    use std::time::Duration;

    use onetdns_proto::{Name, RData, Record, RecordType};

    fn proof(key: u16, records: usize, expiry: Uptime) -> Arc<Proof> {
        let owner = Name::from_labels(Vec::new()).unwrap();
        let record = Record::new(owner.clone(), 60, RData::Unknown(1, Vec::new()));
        Arc::new(Proof {
            owner,
            rtype: RecordType::NSEC3,
            hash: key.to_be_bytes().into(),
            records: vec![(record, expiry); records],
            signatures: Vec::new(),
            expiry,
        })
    }

    fn by_key(key: u16) -> impl Fn(&Proof) -> Ordering {
        move |kept| kept.hash.as_ref().cmp(&key.to_be_bytes()[..])
    }

    fn key_of(kept: &Proof) -> u16 {
        u16::from_be_bytes([kept.hash[0], kept.hash[1]])
    }

    /// The proofs in order and the depth of the deepest leaf, after checking that every node holds
    /// what it says it does.
    fn checked(tree: &ProofTree) -> (Vec<&Proof>, usize) {
        fn walk<'a>(subtree: &'a Subtree, proofs: &mut Vec<&'a Proof>) -> usize {
            let start = proofs.len();
            let (entries, depth) = match &subtree.node {
                Node::Leaf(leaf) => {
                    proofs.extend(leaf.iter().map(|proof| &**proof));
                    (leaf.len(), 1)
                }
                Node::Branch(children) => {
                    assert!(
                        children.len() >= 2,
                        "자식이 하나만 남은 내부 노드는 그 자식으로 바뀌어야 합니다"
                    );
                    let depth = children
                        .iter()
                        .map(|child| walk(child, proofs))
                        .fold(0, usize::max);
                    (children.len(), depth + 1)
                }
            };
            assert!(
                (1..=2 * FANOUT).contains(&entries),
                "노드는 비지도 넘치지도 않아야 합니다: {entries}"
            );
            let held = &proofs[start..];
            assert!(
                std::ptr::eq(*held.last().unwrap(), &*subtree.last),
                "노드가 기억한 마지막 증명은 실제로 그 노드의 마지막 증명이어야 합니다"
            );
            assert_eq!(
                subtree.records,
                held.iter().map(|proof| proof.len()).sum::<usize>()
            );
            assert_eq!(
                Some(subtree.next_expiry),
                held.iter().map(|proof| proof.expiry).min()
            );
            depth
        }
        let mut proofs = Vec::new();
        let depth = tree.root.as_ref().map_or(0, |root| walk(root, &mut proofs));
        (proofs, depth)
    }

    /// Checks that the tree holds exactly the proofs of `model` that outlive `after`, and that it
    /// finds for each target what the sorted list of them would.
    fn assert_holds(
        tree: &ProofTree,
        model: &BTreeMap<u16, (usize, Uptime)>,
        after: Uptime,
        targets: &[u16],
    ) {
        let expected: Vec<(u16, usize)> = model
            .iter()
            .filter(|(_, (_, expiry))| *expiry > after)
            .map(|(key, (records, _))| (*key, *records))
            .collect();
        let (stored, _) = checked(tree);
        let held: Vec<(u16, usize)> = stored
            .iter()
            .map(|kept| (key_of(kept), kept.len()))
            .collect();
        assert_eq!(held, expected, "남은 증명은 정렬 맵과 같아야 합니다");
        assert_eq!(
            tree.records(),
            expected.iter().map(|(_, records)| records).sum::<usize>()
        );

        let keys: Vec<u16> = expected.iter().map(|(key, _)| *key).collect();
        let edges = [0, u16::MAX]
            .into_iter()
            .chain(keys.first().copied())
            .chain(keys.last().copied());
        for target in edges.chain(targets.iter().copied()) {
            let expected_before = keys
                .iter()
                .rev()
                .find(|key| **key < target)
                .or(keys.last())
                .copied();
            assert_eq!(
                tree.before(by_key(target)).map(key_of),
                expected_before,
                "키 {target} 앞의 증명은 정렬 목록에서 찾은 것과 같아야 합니다"
            );
            assert_eq!(
                tree.exact(by_key(target)).map(key_of),
                keys.binary_search(&target).ok().map(|_| target),
                "키 {target} 의 증명은 정렬 목록에 있을 때만 찾아야 합니다"
            );
        }
    }

    #[test]
    fn proofs_match_a_sorted_map_through_writes_and_removals() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut random = move |below: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % below
        };
        let now = Uptime::now();
        let gone = now.checked_sub(Duration::from_secs(1)).unwrap_or(now);
        let [soon, later, last] = [60, 120, 180].map(|secs| now + Duration::from_secs(secs));

        let mut tree = ProofTree::default();
        let mut model = BTreeMap::new();
        for _ in 0..30_000 {
            let key = random(20_000) as u16;
            let records = 1 + random(3) as usize;
            // A few outlive the rest, so the last removal leaves them scattered over the tree.
            let expiry = match random(1_000) {
                0 => last,
                n => [gone, soon, later][n as usize % 3],
            };
            tree.put(proof(key, records, expiry), by_key(key), now);
            model.insert(key, (records, expiry));
        }
        let (stored, depth) = checked(&tree);
        assert!(
            depth >= 3,
            "내부 노드가 여러 층인 트리로 시험해야 합니다: {depth}"
        );
        let keys: Vec<u16> = stored.iter().map(|kept| key_of(kept)).collect();
        assert!(
            keys.windows(2).all(|pair| pair[0] < pair[1]),
            "트리를 차례로 읽으면 키가 정렬된 순서로 나와야 합니다"
        );

        let targets: Vec<u16> = (0..2_000).map(|_| random(21_000) as u16).collect();
        tree.drop_expiring(now);
        assert_holds(&tree, &model, now, &targets);

        for _ in model.values().filter(|(_, expiry)| *expiry == soon) {
            tree.drop_next_expiring();
        }
        assert_holds(&tree, &model, soon, &targets);

        tree.drop_expiring(later);
        assert_holds(&tree, &model, later, &targets);
        assert!(
            (2..100).contains(&checked(&tree).0.len()),
            "드문드문 남은 증명으로 시험해야 합니다"
        );

        tree.drop_expiring(last);
        assert!(tree.is_empty() && tree.records() == 0 && tree.next_expiry().is_none());
    }

    #[test]
    fn a_write_drops_the_expired_proofs_of_the_leaf_it_lands_in() {
        let now = Uptime::now();
        let gone = now.checked_sub(Duration::from_secs(1)).unwrap_or(now);
        let mut tree = ProofTree::default();
        tree.put(proof(1, 1, gone), by_key(1), now);
        tree.put(proof(2, 1, now + Duration::from_secs(60)), by_key(2), now);
        assert_eq!(
            checked(&tree).0.into_iter().map(key_of).collect::<Vec<_>>(),
            [2],
            "쓰기가 내려앉은 리프의 만료된 증명은 함께 지워야 합니다"
        );
        assert_eq!(tree.records(), 1);
    }

    /// The address of every node.
    fn nodes(tree: &ProofTree) -> Vec<*const ()> {
        fn walk(subtree: &Subtree, nodes: &mut Vec<*const ()>) {
            match &subtree.node {
                Node::Leaf(proofs) => nodes.push(Arc::as_ptr(proofs).cast()),
                Node::Branch(children) => {
                    nodes.push(Arc::as_ptr(children).cast());
                    children.iter().for_each(|child| walk(child, nodes));
                }
            }
        }
        let mut nodes = Vec::new();
        if let Some(root) = &tree.root {
            walk(root, &mut nodes);
        }
        nodes
    }

    #[test]
    fn a_write_copies_one_path_and_shares_every_other_node() {
        let now = Uptime::now();
        let expiry = now + Duration::from_secs(60);
        let mut tree = ProofTree::default();
        for key in 0..10_000 {
            tree.put(proof(key, 1, expiry), by_key(key), now);
        }
        let (_, depth) = checked(&tree);
        let shared: HashSet<*const ()> = nodes(&tree).into_iter().collect();

        let mut next = tree.clone();
        next.put(proof(5_000, 2, expiry), by_key(5_000), now);
        let copied = nodes(&next)
            .into_iter()
            .filter(|node| !shared.contains(node))
            .count();
        assert_eq!(
            copied, depth,
            "쓰기 한 번은 루트에서 리프까지 한 경로만 복사해야 합니다"
        );
        assert_eq!(next.records(), tree.records() + 1);
    }
}
