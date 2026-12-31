//! S3-FIFO: which entry a full store gives up. The store keeps each entry's `Place`.

pub type Digest = u32;

const MAX_USES: u8 = 3;

const MAX_KEPT_PER_EVICTION: u32 = 16;

/// In these units the largest answer's entry fits a place's sixteen bits.
const UNIT: usize = 64;

pub trait Places<At> {
    fn place(&mut self, at: At) -> &mut Place<At>;
    fn digest(&self, at: At) -> Digest;
}

pub struct Place<At> {
    prev: Option<At>,
    /// The order leaves it to the store once the entry is out.
    pub next: Option<At>,
    weight: u16,
    uses: u8,
    main: bool,
}

impl<At> Default for Place<At> {
    fn default() -> Self {
        Self {
            prev: None,
            next: None,
            weight: 1,
            uses: 0,
            main: false,
        }
    }
}

impl<At> Place<At> {
    pub fn count_use(&mut self) {
        if self.uses < MAX_USES {
            self.uses += 1;
        }
    }
}

struct Queue<At> {
    head: Option<At>,
    tail: Option<At>,
    len: usize,
    weight: usize,
}

impl<At> Default for Queue<At> {
    fn default() -> Self {
        Self {
            head: None,
            tail: None,
            len: 0,
            weight: 0,
        }
    }
}

pub struct Order<At> {
    cap: usize,
    budget: usize,
    small_cap: usize,
    small_budget: usize,
    small: Queue<At>,
    main: Queue<At>,
    ghost: Box<[Digest]>,
}

impl<At: Copy> Order<At> {
    pub const GHOST_BYTES: usize = size_of::<Digest>();

    pub fn counted(cap: usize) -> Self {
        Self::weighted(cap, cap.saturating_mul(UNIT))
    }

    pub fn weighted(cap: usize, budget: usize) -> Self {
        let cap = cap.max(1);
        let budget = budget / UNIT;
        Self {
            cap,
            budget,
            small_cap: cap / 10,
            small_budget: (budget / 10).max(budget / cap).max(budget.min(1)),
            small: Queue::default(),
            main: Queue::default(),
            ghost: Box::default(),
        }
    }

    pub fn cap(&self) -> usize {
        self.cap
    }

    pub fn len(&self) -> usize {
        self.small.len + self.main.len
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn units(&self) -> usize {
        self.small.weight + self.main.weight
    }

    pub fn weigh(&self, bytes: usize) -> Option<u16> {
        let units = u16::try_from(bytes.div_ceil(UNIT).max(1)).ok()?;
        (usize::from(units) <= self.small_budget).then_some(units)
    }

    pub fn has_room(&self, weight: u16) -> bool {
        self.len() < self.cap && self.units() + usize::from(weight) <= self.budget
    }

    pub fn is_over(&self) -> bool {
        self.units() > self.budget
    }

    pub fn push(&mut self, places: &mut impl Places<At>, at: At, weight: u16, main: bool) {
        places.place(at).weight = weight;
        self.link(places, at, main);
    }

    pub fn succeed(&mut self, places: &mut impl Places<At>, old: At, new: At, weight: u16) {
        let place = places.place(old);
        place.count_use();
        let (prev, next, uses, main) = (place.prev, place.next, place.uses, place.main);
        *places.place(new) = Place {
            prev,
            next,
            weight: place.weight,
            uses,
            main,
        };
        match prev {
            Some(prev) => places.place(prev).next = Some(new),
            None => self.queue(main).head = Some(new),
        }
        match next {
            Some(next) => places.place(next).prev = Some(new),
            None => self.queue(main).tail = Some(new),
        }
        self.reweigh(places, new, weight);
    }

    pub fn reweigh(&mut self, places: &mut impl Places<At>, at: At, weight: u16) {
        let place = places.place(at);
        let old = std::mem::replace(&mut place.weight, weight);
        let queue = self.queue(place.main);
        queue.weight = queue.weight - usize::from(old) + usize::from(weight);
    }

    pub fn remove(&mut self, places: &mut impl Places<At>, at: At) {
        let place = places.place(at);
        let (prev, next, main) = (place.prev, place.next, place.main);
        let weight = usize::from(place.weight);
        match prev {
            Some(prev) => places.place(prev).next = next,
            None => self.queue(main).head = next,
        }
        match next {
            Some(next) => places.place(next).prev = prev,
            None => self.queue(main).tail = prev,
        }
        let queue = self.queue(main);
        queue.len -= 1;
        queue.weight -= weight;
    }

    pub fn evict<P: Places<At>>(
        &mut self,
        places: &mut P,
        mut used: impl FnMut(&P, At) -> bool,
    ) -> Option<At> {
        let mut kept = 0;
        loop {
            let at_share =
                self.small.len >= self.small_cap || self.small.weight >= self.small_budget;
            let from_small = self.small.len > 0 && (at_share || self.main.len == 0);
            let queue = if from_small { &self.small } else { &self.main };
            let at = queue.tail?;
            if kept < MAX_KEPT_PER_EVICTION {
                let uses = match places.place(at).uses {
                    0 => u8::from(used(places, at)),
                    uses => uses,
                };
                if uses > 0 {
                    places.place(at).uses = if from_small { uses } else { uses - 1 };
                    kept += 1;
                    self.remove(places, at);
                    self.link(places, at, true);
                    continue;
                }
            }
            if from_small {
                self.remember(places.digest(at));
            }
            self.remove(places, at);
            return Some(at);
        }
    }

    /// The first of each queue; `Place::next` leads to the rest.
    pub fn clear(&mut self) -> [Option<At>; 2] {
        self.ghost.fill(0);
        [&mut self.small, &mut self.main].map(|queue| std::mem::take(queue).head)
    }

    /// Ask before evicting, or the eviction this insert causes could overwrite its own slot.
    pub fn recall(&mut self, digest: Digest) -> bool {
        if self.ghost.is_empty() {
            return false;
        }
        let slot = self.ghost_slot(digest);
        let remembered = self.ghost[slot] == digest;
        if remembered {
            self.ghost[slot] = 0;
        }
        remembered
    }

    fn remember(&mut self, digest: Digest) {
        if self.ghost.is_empty() {
            let len = self.cap - self.small_cap;
            let mut ghost = Vec::new();
            if ghost.try_reserve_exact(len).is_err() {
                return;
            }
            ghost.resize(len, 0);
            self.ghost = ghost.into_boxed_slice();
        }
        let slot = self.ghost_slot(digest);
        self.ghost[slot] = digest;
    }

    fn ghost_slot(&self, digest: Digest) -> usize {
        ((u64::from(digest) * self.ghost.len() as u64) >> 32) as usize
    }

    fn queue(&mut self, main: bool) -> &mut Queue<At> {
        if main {
            &mut self.main
        } else {
            &mut self.small
        }
    }

    fn link(&mut self, places: &mut impl Places<At>, at: At, main: bool) {
        let head = self.queue(main).head;
        let place = places.place(at);
        place.prev = None;
        place.next = head;
        place.main = main;
        let weight = usize::from(place.weight);
        if let Some(head) = head {
            places.place(head).prev = Some(at);
        }
        let queue = self.queue(main);
        queue.head = Some(at);
        queue.tail.get_or_insert(at);
        queue.len += 1;
        queue.weight += weight;
    }
}

#[cfg(test)]
#[path = "../tests/unit/order.rs"]
mod tests;
