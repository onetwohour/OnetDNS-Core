//! The sorted list a zone keeps its NSEC or NSEC3 proofs in.

use std::sync::Arc;
use std::time::Instant;

use super::proof::Proof;

/// A chunk splits past twice this.
const CHUNK: usize = 32;

/// Proofs in sorted order, in chunks that versions of a zone share: a write copies the chunk it
/// changes and the list of chunks, not every proof.
#[derive(Clone, Default)]
pub(super) struct Chunks {
    chunks: Vec<Arc<[Arc<Proof>]>>,
    /// Records and signatures held, expired ones included until they are dropped.
    pub(super) records: usize,
    /// No proof held expires before this.
    pub(super) next_expiry: Option<Instant>,
}

impl Chunks {
    /// The chunk and place of the first proof not before the target; `order` compares a proof
    /// with the target.
    fn locate(&self, order: &impl Fn(&Proof) -> std::cmp::Ordering) -> (usize, usize) {
        let before = |proof: &Arc<Proof>| order(proof) == std::cmp::Ordering::Less;
        let chunk = self
            .chunks
            .partition_point(|chunk| chunk.last().is_some_and(before));
        let place = self
            .chunks
            .get(chunk)
            .map_or(0, |chunk| chunk.partition_point(before));
        (chunk, place)
    }

    pub(super) fn exact(&self, order: impl Fn(&Proof) -> std::cmp::Ordering) -> Option<&Proof> {
        let (chunk, place) = self.locate(&order);
        let proof = self.chunks.get(chunk)?.get(place)?;
        (order(proof) == std::cmp::Ordering::Equal).then_some(&**proof)
    }

    /// The last proof before the target, or the last of all when none is: denial chains wrap.
    pub(super) fn before(&self, order: impl Fn(&Proof) -> std::cmp::Ordering) -> Option<&Proof> {
        let proof = match self.locate(&order) {
            (0, 0) => self.chunks.last()?.last(),
            (chunk, 0) => self.chunks[chunk - 1].last(),
            (chunk, place) => self.chunks[chunk].get(place - 1),
        }?;
        Some(&**proof)
    }

    pub(super) fn first(&self) -> Option<&Proof> {
        Some(&**self.chunks.first()?.first()?)
    }

    #[cfg(test)]
    pub(super) fn iter(&self) -> impl Iterator<Item = &Proof> {
        self.chunks
            .iter()
            .flat_map(|chunk| chunk.iter().map(|proof| &**proof))
    }

    /// Puts `proof` in order, in place of an equal one. Expired proofs in the chunk it lands in go
    /// as well.
    pub(super) fn put(
        &mut self,
        proof: Arc<Proof>,
        order: impl Fn(&Proof) -> std::cmp::Ordering,
        now: Instant,
    ) {
        let index = self
            .chunks
            .partition_point(|chunk| {
                chunk
                    .last()
                    .is_some_and(|last| order(last) == std::cmp::Ordering::Less)
            })
            .min(self.chunks.len().saturating_sub(1));
        let mut proofs = Vec::with_capacity(CHUNK * 2 + 1);
        for kept in self
            .chunks
            .get(index)
            .into_iter()
            .flat_map(|chunk| chunk.iter())
        {
            if kept.expired(now) {
                self.records = self.records.saturating_sub(kept.len());
            } else {
                proofs.push(kept.clone());
            }
        }
        self.records += proof.len();
        self.next_expiry = Some(
            self.next_expiry
                .map_or(proof.expiry, |next| next.min(proof.expiry)),
        );
        match proofs.binary_search_by(|kept| order(kept)) {
            Ok(place) => {
                self.records = self.records.saturating_sub(proofs[place].len());
                proofs[place] = proof;
            }
            Err(place) => proofs.insert(place, proof),
        }
        let tail = (proofs.len() > CHUNK * 2).then(|| proofs.split_off(proofs.len() / 2));
        if index < self.chunks.len() {
            self.chunks[index] = proofs.into();
        } else {
            self.chunks.push(proofs.into());
        }
        if let Some(tail) = tail {
            self.chunks.insert(index + 1, tail.into());
        }
    }

    /// Drops every expired proof.
    pub(super) fn purge(&mut self, now: Instant) {
        let mut kept = Chunks::default();
        let mut proofs = Vec::with_capacity(CHUNK);
        for proof in self.chunks.iter().flat_map(|chunk| chunk.iter()) {
            if proof.expired(now) {
                continue;
            }
            kept.records += proof.len();
            kept.next_expiry = Some(
                kept.next_expiry
                    .map_or(proof.expiry, |next| next.min(proof.expiry)),
            );
            proofs.push(proof.clone());
            if proofs.len() == CHUNK {
                kept.chunks.push(std::mem::take(&mut proofs).into());
            }
        }
        if !proofs.is_empty() {
            kept.chunks.push(proofs.into());
        }
        *self = kept;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use onetdns_proto::{Name, RData, Record, RecordType};

    #[test]
    fn chunked_proofs_match_a_sorted_map_under_random_writes() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut random = move |below: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % below
        };
        let now = Instant::now();
        let live = now + Duration::from_secs(60);
        let gone = now.checked_sub(Duration::from_secs(1)).unwrap_or(now);
        let proof = |key: u16, records: usize, expiry: Instant| {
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
        };
        let by_key = |key: u16| move |kept: &Proof| kept.hash.as_ref().cmp(&key.to_be_bytes()[..]);

        let mut chunks = Chunks::default();
        let mut model = std::collections::BTreeMap::new();
        for _ in 0..3000 {
            let key = random(2000) as u16;
            let records = 1 + random(3) as usize;
            let expired = random(10) == 0;
            chunks.put(
                proof(key, records, if expired { gone } else { live }),
                by_key(key),
                now,
            );
            model.insert(key, (records, expired));
        }
        let stored: Vec<(u16, usize, bool)> = chunks
            .iter()
            .map(|kept| {
                let key = u16::from_be_bytes([kept.hash[0], kept.hash[1]]);
                (key, kept.len(), kept.expired(now))
            })
            .collect();
        assert!(
            stored.windows(2).all(|pair| pair[0].0 < pair[1].0),
            "chunk 를 이은 순서가 정렬되지 않았습니다"
        );
        assert!(chunks
            .chunks
            .iter()
            .all(|chunk| !chunk.is_empty() && chunk.len() <= CHUNK * 2));
        assert_eq!(
            chunks.records,
            stored.iter().map(|kept| kept.1).sum::<usize>(),
            "센 레코드 수가 담긴 것과 다릅니다"
        );
        let live_model: Vec<(u16, usize)> = model
            .iter()
            .filter(|(_, (_, expired))| !expired)
            .map(|(key, (records, _))| (*key, *records))
            .collect();
        let live_stored: Vec<(u16, usize)> = stored
            .iter()
            .filter(|kept| !kept.2)
            .map(|kept| (kept.0, kept.1))
            .collect();
        assert_eq!(
            live_stored, live_model,
            "살아 있는 증명이 정렬 맵과 다릅니다"
        );
        assert!(
            stored.iter().all(|kept| !kept.2) || chunks.next_expiry.is_some_and(|next| next <= now),
            "만료된 증명이 남았는데 비울 때가 되지 않았다고 봅니다"
        );

        chunks.purge(now);
        let purged: Vec<(u16, usize)> = chunks
            .iter()
            .map(|kept| (u16::from_be_bytes([kept.hash[0], kept.hash[1]]), kept.len()))
            .collect();
        assert_eq!(purged, live_model, "만료된 증명을 비운 결과가 다릅니다");
        assert_eq!(
            chunks.records,
            live_model.iter().map(|kept| kept.1).sum::<usize>()
        );
        assert_eq!(chunks.next_expiry, Some(live));

        let keys: Vec<u16> = live_model.iter().map(|kept| kept.0).collect();
        let edges = [0, keys[0], keys[keys.len() - 1], u16::MAX];
        let targets: Vec<u16> = (0..2000).map(|_| random(2100) as u16).collect();
        for target in edges.into_iter().chain(targets) {
            let key_of = |kept: &Proof| u16::from_be_bytes([kept.hash[0], kept.hash[1]]);
            let expected_before = keys
                .iter()
                .rev()
                .find(|key| **key < target)
                .or(keys.last())
                .copied();
            assert_eq!(
                chunks.before(by_key(target)).map(key_of),
                expected_before,
                "{target} 앞의 증명이 다릅니다"
            );
            assert_eq!(
                chunks.exact(by_key(target)).map(key_of),
                keys.binary_search(&target).ok().map(|_| target),
                "{target} 와 같은 증명을 찾지 못했습니다"
            );
        }
    }
}
