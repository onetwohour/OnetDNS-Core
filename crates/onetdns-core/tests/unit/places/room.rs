use super::*;

fn fill(room: &Room) -> usize {
    (1..).take_while(|&exchanges| room.fits(exchanges)).count()
}

#[test]
fn a_room_leaves_as_much_as_it_takes() {
    static POOL: Pool = Pool::new(|| 100);
    let first = Room::of(&POOL);
    assert_eq!(fill(&first), 50);
    let second = Room::of(&POOL);
    assert_eq!(
        fill(&second),
        25,
        "하나가 가득 차도 다른 쪽 자리가 있어야 합니다"
    );
    assert_eq!(POOL.taken(), 75);

    drop(first);
    assert_eq!(POOL.taken(), 25);
    assert_eq!(fill(&second), 50);
    drop(second);
    assert_eq!(POOL.taken(), 0);
}

#[test]
fn a_room_grows_by_doubling_and_gives_back_what_a_peak_left() {
    static POOL: Pool = Pool::new(|| 1000);
    let room = Room::of(&POOL);
    let steps = (1..=100).filter(|&exchanges| {
        let before = POOL.taken();
        assert!(room.fits(exchanges));
        POOL.taken() > before
    });
    assert_eq!(steps.count(), 8, "질의마다 모두가 나누는 수를 고쳤습니다");
    assert_eq!(POOL.taken(), 128);

    room.shrink(32);
    assert_eq!(POOL.taken(), 128);
    room.shrink(31);
    assert_eq!(POOL.taken(), 62);
    room.shrink(0);
    assert_eq!(POOL.taken(), 4);
}

#[test]
fn a_room_that_comes_to_have_less_grows_no_more_until_it_holds_less() {
    static WHOLE: AtomicUsize = AtomicUsize::new(100);
    static POOL: Pool = Pool::new(|| WHOLE.load(Ordering::Relaxed));
    let room = Room::of(&POOL);
    assert!(room.fits(40));
    WHOLE.store(20, Ordering::Relaxed);
    assert!(room.fits(40), "이미 받은 자리를 잃었습니다");
    assert!(!room.fits(41));
    room.shrink(1);
    assert!(room.fits(10));
    assert!(!room.fits(11));
}

#[test]
fn threads_that_share_a_room_count_what_they_took_and_gave_back() {
    static POOL: Pool = Pool::new(|| 1 << 20);
    let room = Room::of(&POOL);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                for _ in 0..100 {
                    assert!((1..=1000).all(|exchanges| room.fits(exchanges)));
                    room.shrink(0);
                }
            });
        }
    });
    assert_eq!(POOL.taken(), room.exchanges.load(Ordering::Relaxed));
    drop(room);
    assert_eq!(POOL.taken(), 0);
}
