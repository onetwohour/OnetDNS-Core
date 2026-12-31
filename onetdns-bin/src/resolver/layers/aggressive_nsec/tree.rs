use std::cmp::Ordering;
use std::sync::Arc;

use onetdns_core::Uptime;
use onetdns_proto::arc_block;

use super::proof::Proof;

/// A node splits in two past twice this many entries.
const FANOUT: usize = 32;

/// A write copies only the path from the root to one leaf.
#[derive(Clone, Default)]
pub(super) struct ProofTree {
    root: Option<Subtree>,
}

#[derive(Clone)]
struct Subtree {
    node: Node,
    last: Arc<Proof>,
    held: usize,
    next_expiry: Uptime,
}

#[derive(Clone)]
enum Node {
    Leaf(Arc<[Arc<Proof>]>),
    Branch(Arc<[Subtree]>),
}

impl ProofTree {
    pub(super) fn held(&self) -> usize {
        self.root.as_ref().map_or(0, |root| root.held)
    }

    pub(super) fn next_expiry(&self) -> Option<Uptime> {
        self.root.as_ref().map(|root| root.next_expiry)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.root.is_none()
    }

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

    /// Denial chains wrap, so the last of all when none is before.
    pub(super) fn before(&self, order: impl Fn(&Proof) -> Ordering) -> Option<&Proof> {
        let root = self.root.as_ref()?;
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

    pub(super) fn drop_expiring(&mut self, deadline: Uptime) {
        if self.next_expiry().is_some_and(|next| next <= deadline) {
            self.root = self
                .root
                .as_ref()
                .and_then(|root| root.without_expiring(deadline));
        }
    }

    pub(super) fn drop_next_expiring(&mut self) {
        self.root = self.root.as_ref().and_then(Subtree::without_next_expiring);
    }
}

impl Subtree {
    fn leaf(proofs: Vec<Arc<Proof>>) -> Option<Self> {
        Some(Subtree {
            last: proofs.last()?.clone(),
            held: arc_block(size_of_val(&*proofs))
                + proofs.iter().map(|proof| proof.held).sum::<usize>(),
            next_expiry: proofs.iter().map(|proof| proof.expiry).min()?,
            node: Node::Leaf(proofs.into()),
        })
    }

    fn branch(mut children: Vec<Subtree>) -> Option<Self> {
        if children.len() == 1 {
            return children.pop();
        }
        Some(Subtree {
            last: children.last()?.last.clone(),
            held: arc_block(size_of_val(&*children))
                + children.iter().map(|child| child.held).sum::<usize>(),
            next_expiry: children.iter().map(|child| child.next_expiry).min()?,
            node: Node::Branch(children.into()),
        })
    }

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

fn route(children: &[Subtree], order: &impl Fn(&Proof) -> Ordering) -> usize {
    children
        .partition_point(|child| order(&child.last) == Ordering::Less)
        .min(children.len() - 1)
}

fn halves<T>(mut entries: Vec<T>, node: fn(Vec<T>) -> Option<Subtree>) -> [Option<Subtree>; 2] {
    let upper = (entries.len() > 2 * FANOUT).then(|| entries.split_off(entries.len() / 2));
    [node(entries), upper.and_then(node)]
}

#[cfg(test)]
#[path = "../../../../tests/unit/resolver/layers/aggressive_nsec/tree.rs"]
mod tests;
