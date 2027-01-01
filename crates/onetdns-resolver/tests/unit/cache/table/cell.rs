use super::*;

#[test]
fn an_entry_is_looked_at_again_soon_after_it_ends() {
    let furthest = (HALF_TURN - 1) * Tick::SECS;
    for start in (0..=TICKS as u64 * Tick::SECS).step_by(7) {
        let at = |secs| Tick((start + secs) / Tick::SECS);
        for left in [0, 1, Tick::SECS, furthest - 1, furthest, 86_400, u64::MAX] {
            let check = Tick(at(0).after(left).0 % TICKS as u64);
            let comes = (0..=HALF_TURN * Tick::SECS).find(|secs| check.has_come(at(*secs)));
            let ends = left.min(furthest);
            let soon = ends.saturating_sub(Tick::SECS)..=ends + Tick::SECS;
            let comes = comes.unwrap();
            assert!(comes > 0 && soon.contains(&comes), "{start} {left} {comes}");
        }
    }
}

#[test]
fn a_line_is_due_when_a_cell_of_it_is() {
    let mut rng = onetdns_core::fuzz::Rng::new(1);
    for _ in 0..2_000 {
        let since = rng.below(3 * TICKS) as u64;
        let now = Tick(since + rng.below(TICKS) as u64);
        let line = [(); 8].map(|()| Cell::empty());
        for cell in &line {
            let address = [usize::MAX, TICKS, 1 << 20][rng.below(3)] / TICKS * TICKS;
            let entry = EntryRef::from_ptr(ptr::without_provenance_mut(address)).unwrap();
            if rng.below(3) == 0 {
                let left = rng.below(TICKS) as u64 * Tick::SECS;
                cell.set(entry, Tick(since).after(left));
            }
        }
        let held = line.iter().any(|cell| cell.due(Tick(since), now).is_some());
        let unknown = now.0 - since > HALF_TURN;
        assert_eq!(Cell::any_due(&line, Tick(since), now), held || unknown);
    }
}

#[test]
fn a_cell_is_due_from_its_check_on_however_long_nobody_looks() {
    let entry = EntryRef::from_ptr(ptr::NonNull::dangling().as_ptr()).unwrap();
    let cell = Cell::empty();
    for set in 0..TICKS as u64 {
        for left in 0..=HALF_TURN {
            let check = Tick(set).after(left * Tick::SECS);
            cell.set(entry, check);
            for now in set..set + 3 * TICKS as u64 {
                let due = cell.due(Tick(set), Tick(now));
                assert!(due.is_none_or(|held| held == entry));
                assert_eq!(due.is_some(), now >= check.0, "{set} {left} {now}");
            }
        }
    }
}
