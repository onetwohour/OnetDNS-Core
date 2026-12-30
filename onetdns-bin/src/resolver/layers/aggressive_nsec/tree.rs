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
#[path = "../../../../tests/unit/resolver/layers/aggressive_nsec/tree.rs"]
mod tests;
