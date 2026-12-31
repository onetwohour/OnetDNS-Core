use std::sync::Barrier;

use super::*;

#[test]
fn the_last_loop_keeps_watching() {
    let crew = Crew::new(3);
    assert!(crew.park(0) && crew.park(1));
    assert!(!crew.park(2));
    assert_eq!(crew.call(), Some(1));
    assert!(crew.park(2));
}

#[test]
fn the_last_to_park_is_called_first() {
    let crew = Crew::new(3);
    assert_eq!(crew.call(), None);
    assert!(crew.park(2) && crew.park(0));
    assert_eq!([(); 3].map(|()| crew.call()), [Some(0), Some(2), None]);
}

#[test]
fn loops_that_park_at_once_leave_one() {
    const LOOPS: usize = 4;
    let crews: Vec<_> = (0..2_000).map(|_| Crew::new(LOOPS)).collect();
    let together = Barrier::new(LOOPS);
    std::thread::scope(|scope| {
        for at in 0..LOOPS {
            let (crews, together) = (&crews, &together);
            scope.spawn(move || {
                for crew in crews {
                    together.wait();
                    crew.park(at);
                }
            });
        }
    });
    for crew in crews {
        assert_eq!(crew.parked.into_inner().unwrap().len(), LOOPS - 1);
    }
}
