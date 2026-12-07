//! Builds the minimal acyclic automaton from names in reversed order.

use std::mem::size_of;

use super::NONE;

const TERMINAL_BIT: u32 = 1 << 31;
const EDGE_COUNT_MASK: u32 = !TERMINAL_BIT;

#[derive(Debug, Clone, Copy)]
/// Edge start, edge count, and terminal flag in one word.
pub(super) struct PackedState {
    pub(super) first_edge: u32,
    edge_count_and_terminal: u32,
}

impl PackedState {
    fn new(first_edge: u32, edge_count: usize, terminal: bool) -> Self {
        let terminal = if terminal { TERMINAL_BIT } else { 0 };
        Self {
            first_edge,
            edge_count_and_terminal: edge_count as u32 | terminal,
        }
    }

    #[inline]
    pub(super) fn edge_count(self) -> usize {
        (self.edge_count_and_terminal & EDGE_COUNT_MASK) as usize
    }

    #[inline]
    pub(super) fn terminal(self) -> bool {
        self.edge_count_and_terminal & TERMINAL_BIT != 0
    }
}

#[derive(Debug)]
/// Reuses slots through a free list.
struct EdgeArena {
    label: Vec<u8>,
    target: Vec<u32>,
    next: Vec<u32>,
    free: u32,
    live: usize,
}

impl EdgeArena {
    fn new() -> Self {
        Self {
            label: Vec::new(),
            target: Vec::new(),
            next: Vec::new(),
            free: NONE,
            live: 0,
        }
    }

    fn alloc(&mut self, label: u8, target: u32, next: u32) -> u32 {
        self.live += 1;
        if self.free != NONE {
            let cell = self.free as usize;
            self.free = self.next[cell];
            self.label[cell] = label;
            self.target[cell] = target;
            self.next[cell] = next;
            return cell as u32;
        }
        let cell = self.label.len() as u32;
        self.label.push(label);
        self.target.push(target);
        self.next.push(next);
        cell
    }

    fn release(&mut self, head: u32) {
        let mut cursor = head;
        while cursor != NONE {
            debug_assert!(self.live > 0);
            self.live -= 1;
            let following = self.next[cursor as usize];
            self.next[cursor as usize] = self.free;
            self.free = cursor;
            cursor = following;
        }
    }
}

/// `head` is the first edge cell, [`HEAD_NONE`] for none, with the terminal flag in the top bit.
/// Cells stay below that bit: [`blocks_fit`] keeps the edges under it.
#[derive(Debug, Clone, Copy)]
struct BuildState {
    head: u32,
    /// Next state of the same shape in the register, [`FREED`] once merged away. While packing,
    /// the state's breadth-first number.
    register_next: u32,
}

/// Pins the build state size; it scales load memory.
const _: () = assert!(size_of::<BuildState>() == 8);

const HEAD_NONE: u32 = !TERMINAL_BIT;
const FREED: u32 = NONE - 1;

impl BuildState {
    fn new() -> Self {
        Self {
            head: HEAD_NONE,
            register_next: NONE,
        }
    }

    fn edge_head(self) -> u32 {
        match self.head & !TERMINAL_BIT {
            HEAD_NONE => NONE,
            cell => cell,
        }
    }

    fn set_edge_head(&mut self, cell: u32) {
        debug_assert!(cell < HEAD_NONE);
        self.head = (self.head & TERMINAL_BIT) | cell;
    }

    fn terminal(self) -> bool {
        self.head & TERMINAL_BIT != 0
    }

    fn set_terminal(&mut self) {
        self.head |= TERMINAL_BIT;
    }
}

/// The automaton in breadth-first order: state `i` owns edges `first_edge..first_edge + count` of
/// `labels` and `targets`, and reaches `counts[i]` names.
pub(super) struct Packed {
    pub(super) states: Vec<PackedState>,
    pub(super) labels: Vec<u8>,
    pub(super) targets: Vec<u32>,
    pub(super) counts: Vec<u32>,
}

/// Builds a minimal acyclic automaton. Sorted input is inserted in order and the settled tail is
/// minimized right away; minimizing after inserting everything would need far more memory in
/// between.
pub(super) struct DawgBuilder {
    states: Vec<BuildState>,
    free: Vec<u32>,
    edges: EdgeArena,

    buckets: Vec<u32>,
    registered: usize,
    path: Vec<u32>,
    /// The shared prefix with it is reused.
    previous: Vec<u8>,
}

impl DawgBuilder {
    pub(super) fn new() -> Self {
        Self {
            states: vec![BuildState::new()],
            free: Vec::new(),
            edges: EdgeArena::new(),
            buckets: vec![NONE; 1024],
            registered: 0,
            path: vec![0],
            previous: Vec::new(),
        }
    }

    /// The input must be sorted.
    pub(super) fn insert_reversed(&mut self, domain: &[u8]) {
        let common = self
            .previous
            .iter()
            .zip(domain.iter().rev())
            .take_while(|(left, right)| left == right)
            .count();
        self.minimize(common);

        for &label in domain.iter().rev().skip(common) {
            let child = self.new_state();
            let parent = self.path[self.path.len() - 1];
            let head = self.state(parent).edge_head();
            let cell = self.edges.alloc(label, child, head);
            self.state_mut(parent).set_edge_head(cell);
            self.path.push(child);
        }
        let terminal = self.path[self.path.len() - 1];
        self.state_mut(terminal).set_terminal();

        self.previous.clear();
        self.previous.extend(domain.iter().rev().copied());
    }

    /// Minimizes what is left and makes the read-only graph used to check the input.
    pub(super) fn complete(&mut self) {
        self.minimize(0);
        self.buckets = Vec::new();
        self.path.clear();
        self.previous.clear();
    }

    pub(super) fn contains_reversed(&self, domain: &[u8]) -> bool {
        let mut state_id = 0u32;
        for label in domain.iter().rev() {
            let mut cursor = self.state(state_id).edge_head();
            let mut found = None;
            while cursor != NONE {
                let cell = cursor as usize;
                if self.edges.label[cell] == *label {
                    found = Some(self.edges.target[cell]);
                    break;
                }
                cursor = self.edges.next[cell];
            }
            let Some(next) = found else {
                return false;
            };
            state_id = next;
        }
        self.state(state_id).terminal()
    }

    /// Bytes the builder holds, counting reusable slots.
    pub(super) fn footprint(&self) -> usize {
        self.states.len() * size_of::<BuildState>()
            + self.edges.label.len() * (size_of::<u8>() + 2 * size_of::<u32>())
    }

    /// Settles the states past the common prefix and merges equal ones.
    fn minimize(&mut self, prefix_len: usize) {
        while self.path.len() > prefix_len + 1 {
            let child = self.path.pop().unwrap_or(0);
            let canonical = self.register_state(child);
            let parent = self.path[self.path.len() - 1];

            let head = self.state(parent).edge_head();
            if head != NONE {
                debug_assert_eq!(self.edges.target[head as usize], child);
                self.edges.target[head as usize] = canonical;
            }
        }
    }

    /// Reuses an equal state if one exists; otherwise registers this one.
    fn register_state(&mut self, state_id: u32) -> u32 {
        let hash = self.state_hash(state_id);
        let mut candidate = self.buckets[(hash & self.bucket_mask()) as usize];
        while candidate != NONE {
            if self.states_equal(state_id, candidate) {
                let head = self.state(state_id).edge_head();
                self.edges.release(head);
                self.states[state_id as usize].register_next = FREED;
                self.free.push(state_id);
                return candidate;
            }
            candidate = self.state(candidate).register_next;
        }

        if self.registered >= self.buckets.len() {
            self.grow_register();
        }
        let slot = (hash & self.bucket_mask()) as usize;
        self.state_mut(state_id).register_next = self.buckets[slot];
        self.buckets[slot] = state_id;
        self.registered += 1;
        state_id
    }

    #[inline]
    fn bucket_mask(&self) -> u64 {
        self.buckets.len() as u64 - 1
    }

    fn grow_register(&mut self) {
        let old = std::mem::take(&mut self.buckets);
        self.buckets = vec![NONE; old.len() * 2];
        let mask = self.bucket_mask();
        for head in old {
            let mut cursor = head;
            while cursor != NONE {
                let following = self.state(cursor).register_next;
                let slot = (self.state_hash(cursor) & mask) as usize;
                let previous_head = self.buckets[slot];
                self.state_mut(cursor).register_next = previous_head;
                self.buckets[slot] = cursor;
                cursor = following;
            }
        }
    }

    fn new_state(&mut self) -> u32 {
        let state = BuildState::new();
        if let Some(id) = self.free.pop() {
            self.states[id as usize] = state;
            id
        } else {
            let id = self.states.len() as u32;
            self.states.push(state);
            id
        }
    }

    fn state(&self, id: u32) -> BuildState {
        let state = self.states[id as usize];
        assert!(
            state.register_next != FREED,
            "Active compact filter state must exist"
        );
        state
    }

    fn state_mut(&mut self, id: u32) -> &mut BuildState {
        let state = &mut self.states[id as usize];
        assert!(
            state.register_next != FREED,
            "Active compact filter state must exist"
        );
        state
    }

    /// Same language: compares edges and the terminal flag.
    fn states_equal(&self, left: u32, right: u32) -> bool {
        if self.state(left).terminal() != self.state(right).terminal() {
            return false;
        }
        let mut left = self.state(left).edge_head();
        let mut right = self.state(right).edge_head();
        while left != NONE && right != NONE {
            let (left_cell, right_cell) = (left as usize, right as usize);
            if self.edges.label[left_cell] != self.edges.label[right_cell]
                || self.edges.target[left_cell] != self.edges.target[right_cell]
            {
                return false;
            }
            left = self.edges.next[left_cell];
            right = self.edges.next[right_cell];
        }
        left == right
    }

    fn state_hash(&self, id: u32) -> u64 {
        let mut hash = 0xcbf29ce484222325u64;
        hash ^= u64::from(self.state(id).terminal());
        hash = hash.wrapping_mul(0x100000001b3);
        let mut cursor = self.state(id).edge_head();
        while cursor != NONE {
            let cell = cursor as usize;
            hash ^= self.edges.label[cell] as u64;
            hash = hash.wrapping_mul(0x100000001b3);
            for byte in self.edges.target[cell].to_le_bytes() {
                hash ^= byte as u64;
                hash = hash.wrapping_mul(0x100000001b3);
            }
            cursor = self.edges.next[cell];
        }
        hash
    }

    #[cfg(test)]
    fn collect_edges(&self, state_id: u32, out: &mut Vec<u32>) {
        out.clear();
        let mut cursor = self.state(state_id).edge_head();
        while cursor != NONE {
            out.push(cursor);
            cursor = self.edges.next[cursor as usize];
        }
        out.reverse();
    }

    /// Numbers the states breadth-first, then lets the builder's states go before copying the edges
    /// into that order, so the copy never overlaps the whole builder.
    #[cold]
    #[inline(never)]
    pub(super) fn pack(self) -> Packed {
        let Self {
            mut states,
            free,
            edges,
            ..
        } = self;
        let EdgeArena {
            label: labels,
            target: mut targets,
            next: mut destination,
            free: free_cells,
            live: live_edges,
        } = edges;
        // A free cell has no place in the output.
        let mut cursor = free_cells;
        while cursor != NONE {
            let following = destination[cursor as usize];
            destination[cursor as usize] = NONE;
            cursor = following;
        }
        for state in states
            .iter_mut()
            .filter(|state| state.register_next != FREED)
        {
            state.register_next = NONE;
        }
        let live_states = states.len() - free.len();
        drop(free);

        // Until a state is visited, its slot holds the builder id, so the queue needs no array.
        let mut packed = Vec::with_capacity(live_states);
        packed.push(PackedState::new(0, 0, false));
        states[0].register_next = 0;
        let mut chain = Vec::new();
        let mut placed = 0u32;
        let mut cursor = 0usize;
        while cursor < packed.len() {
            let state = states[packed[cursor].first_edge as usize];
            chain.clear();
            let mut cell = state.edge_head();
            while cell != NONE {
                chain.push(cell);
                cell = destination[cell as usize];
            }
            // Edges were added in label order and are linked newest first.
            chain.reverse();
            let first = placed;
            for &cell in &chain {
                let target = targets[cell as usize] as usize;
                let mut number = states[target].register_next;
                if number == NONE {
                    number = packed.len() as u32;
                    states[target].register_next = number;
                    packed.push(PackedState::new(target as u32, 0, false));
                }
                targets[cell as usize] = number;
                destination[cell as usize] = placed;
                placed += 1;
            }
            packed[cursor] = PackedState::new(first, chain.len(), state.terminal());
            cursor += 1;
        }
        debug_assert_eq!(packed.len(), live_states);
        debug_assert_eq!(placed as usize, live_edges);
        drop(states);

        let mut placed_labels = vec![0u8; live_edges];
        let mut placed_targets = vec![0u32; live_edges];
        for (cell, &to) in destination.iter().enumerate() {
            if to != NONE {
                placed_labels[to as usize] = labels[cell];
                placed_targets[to as usize] = targets[cell];
            }
        }
        drop((labels, targets, destination));

        let counts = term_counts(&packed, &placed_targets);
        Packed {
            states: packed,
            labels: placed_labels,
            targets: placed_targets,
            counts,
        }
    }
}

/// Counts the words reachable from each state. Summing the counts of the branches passed over
/// during a walk gives the position in sorted order.
fn term_counts(states: &[PackedState], edge_targets: &[u32]) -> Vec<u32> {
    let mut counts = vec![NONE; states.len()];
    if states.is_empty() {
        return counts;
    }
    let mut stack = vec![(0usize, false)];
    while let Some((state_index, expanded)) = stack.pop() {
        if counts[state_index] != NONE {
            continue;
        }
        let state = states[state_index];
        let first = state.first_edge as usize;
        let end = first + state.edge_count();
        if !expanded {
            stack.push((state_index, true));
            for &target in &edge_targets[first..end] {
                if counts[target as usize] == NONE {
                    stack.push((target as usize, false));
                }
            }
            continue;
        }

        let mut count = u64::from(state.terminal());
        for &target in &edge_targets[first..end] {
            count += u64::from(counts[target as usize]);
        }
        counts[state_index] = count as u32;
    }
    counts
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compact::reverse_cmp;

    #[test]
    #[ignore = "빌더 계량 프로브: cargo test -p onetdns-filter --release -- --ignored --nocapture"]
    /// Growth here grows load memory.
    fn probe_dawg_builder_shape() {
        const N: u32 = 200_000;

        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let tlds = ["com", "net", "org", "io", "ru", "cn", "info"];
        let mut entries: Vec<(Box<str>, u32)> = (0..N)
            .map(|_| {
                let r = next();
                let len = 5 + (r % 9) as usize;
                let mut label = String::with_capacity(len);
                let mut bits = next();
                for _ in 0..len {
                    label.push((b'a' + (bits % 26) as u8) as char);
                    bits /= 26;
                    if bits == 0 {
                        bits = next();
                    }
                }
                let tld = tlds[(r >> 32) as usize % tlds.len()];
                (format!("{label}.{tld}").into_boxed_str(), 0u32)
            })
            .collect();
        entries.sort_unstable_by(|left, right| reverse_cmp(&left.0, &right.0));
        entries.dedup_by(|left, right| left.0 == right.0);
        entries.sort_unstable_by(|left, right| reverse_cmp(&left.0, &right.0));

        let mut builder = DawgBuilder::new();
        for (domain, _) in &entries {
            builder.insert_reversed(domain.as_bytes());
        }

        let slots = builder.states.len();
        let live = builder
            .states
            .iter()
            .filter(|state| state.register_next != FREED)
            .count();
        let mut edges_total = 0usize;
        let mut hist = [0usize; 6];
        let mut chain = Vec::new();
        for id in 0..slots as u32 {
            if builder.states[id as usize].register_next == FREED {
                continue;
            }
            builder.collect_edges(id, &mut chain);
            edges_total += chain.len();
            let bucket = match chain.len() {
                0 => 0,
                1 => 1,
                2 => 2,
                3..=4 => 3,
                5..=8 => 4,
                _ => 5,
            };
            hist[bucket] += 1;
        }

        let arena_cells = builder.edges.label.len();
        println!("PROBE domains={N} slots={slots} live_states={live} edges={edges_total}");
        println!(
            "PROBE edge_hist 0={} 1={} 2={} 3-4={} 5-8={} 9+={}",
            hist[0], hist[1], hist[2], hist[3], hist[4], hist[5]
        );
        println!(
            "PROBE arena_cells={arena_cells} arena_bytes={} state_struct_bytes={} register_buckets={}",
            arena_cells * 9,
            slots * std::mem::size_of::<BuildState>(),
            builder.buckets.len(),
        );
    }
}
