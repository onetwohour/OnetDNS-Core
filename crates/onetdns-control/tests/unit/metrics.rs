use super::*;

use onetdns_core::Transport;

use crate::action::Action;

impl Metrics {
    pub(crate) fn shard(&self) -> &Shard {
        self.shards.current()
    }
}

#[test]
fn carried_totals_show_in_no_graph() {
    let metrics = Metrics::default();
    let ask = || {
        let resolved = Tally::bare(Transport::Do53Udp, Action::Resolved);
        let counted = metrics.push(&[], &resolved, false, true);
        assert!(counted.is_ok());
    };
    let before = metrics.sample_now();
    ask();
    metrics.carry(Totals {
        total: 1_000_000,
        servfail: 1_000,
        ..Totals::default()
    });
    ask();
    let counted = metrics.sample_now().since(before);

    assert_eq!((counted.total, counted.servfail), (2, 0));
    assert_eq!(metrics.snapshot().total, 1_000_002);
    let graph = metrics.history(GraphRange::of(86_400).unwrap(), unix_now() + 1);
    assert_eq!(graph.iter().map(|point| point.queries).sum::<u64>(), 2);
}
