use std::cell::RefCell;
use std::rc::Rc;
use std::time::Instant;

#[derive(Clone, Default)]
pub(super) struct Budgets(Rc<RefCell<Entries>>);

#[derive(Default)]
struct Entries {
    entries: Vec<Entry>,
    free: Vec<usize>,
}

struct Entry {
    queries: usize,
    holders: usize,
}

/// One each would multiply the queries a client can cause, as NXNSAttack does.
pub(super) struct QueryBudget {
    pub(super) deadline: Instant,
    budgets: Budgets,
    index: usize,
}

impl QueryBudget {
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

    pub(super) fn can_ask(&self, now: Instant) -> bool {
        now < self.deadline && self.budgets.0.borrow().entries[self.index].queries > 0
    }

    /// A step counts once however many servers it asks.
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
