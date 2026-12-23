//! The budget one client query's resolutions share.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Instant;

/// Budgets of the client queries in flight on one reactor. An entry no budget holds any more is
/// reused, so a query allocates nothing for its budget.
#[derive(Clone, Default)]
pub(super) struct Budgets(Rc<RefCell<Entries>>);

#[derive(Default)]
struct Entries {
    entries: Vec<Entry>,
    free: Vec<usize>,
}

struct Entry {
    queries: usize,
    /// Budgets pointing here; the entry is free at zero.
    holders: usize,
}

/// What one client query's resolutions share, like the sync path's `Budget`: its own walk, the
/// aliases it follows, and the children finding name server addresses and keys for them. A
/// budget per session would let the children multiply it, as NXNSAttack does.
pub(super) struct QueryBudget {
    pub(super) deadline: Instant,
    budgets: Budgets,
    index: usize,
}

impl QueryBudget {
    /// `MAX_TOTAL_QUERIES` queries until `deadline`.
    pub(super) fn new(budgets: &Budgets, deadline: Instant) -> Self {
        let mut shared = budgets.0.borrow_mut();
        let entry = Entry {
            queries: crate::MAX_TOTAL_QUERIES,
            holders: 1,
        };
        let index = match shared.free.pop() {
            Some(index) => {
                shared.entries[index] = entry;
                index
            }
            None => {
                shared.entries.push(entry);
                shared.entries.len() - 1
            }
        };
        drop(shared);
        Self {
            deadline,
            budgets: budgets.clone(),
            index,
        }
    }

    /// False once the resolutions sharing it have asked as many as they may. A step counts once
    /// however many servers it asks.
    pub(super) fn take_query(&self) -> bool {
        let mut shared = self.budgets.0.borrow_mut();
        let queries = &mut shared.entries[self.index].queries;
        let left = *queries > 0;
        *queries = queries.saturating_sub(1);
        left
    }
}

impl Clone for QueryBudget {
    fn clone(&self) -> Self {
        self.budgets.0.borrow_mut().entries[self.index].holders += 1;
        Self {
            deadline: self.deadline,
            budgets: self.budgets.clone(),
            index: self.index,
        }
    }
}

impl Drop for QueryBudget {
    fn drop(&mut self) {
        let mut shared = self.budgets.0.borrow_mut();
        let entry = &mut shared.entries[self.index];
        entry.holders -= 1;
        if entry.holders == 0 {
            shared.free.push(self.index);
        }
    }
}
