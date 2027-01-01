use std::collections::VecDeque;
use std::sync::Arc;

use super::{extend_within, queue_room, shrink, Body, Budget, Buffer, Share};

#[test]
fn appended_buffers_stop_at_their_end() {
    for end in [1, 100, 65_537] {
        let mut buf = Vec::new();
        let mut grown = 0;
        for _ in 0..end + 1_000 {
            let room = buf.capacity();
            extend_within(&mut buf, &[0x5a], end);
            grown += usize::from(buf.capacity() != room);
            if buf.len() <= end {
                assert!(
                    buf.capacity() <= end,
                    "끝 {end}을 넘어 {}칸을 잡았습니다",
                    buf.capacity()
                );
            }
        }
        let bound = 2 * (end + 1_000).ilog2() as usize + 2;
        assert!(grown <= bound, "끝 {end}까지 {grown}번 늘었습니다");
    }
    let mut whole_but_one = vec![0; 65_536];
    extend_within(&mut whole_but_one, &[0], 65_537);
    assert_eq!(whole_but_one.capacity(), 65_537);
}

#[test]
fn drained_queues_keep_no_more_than_counted() {
    let shrink = |queue: &mut VecDeque<u64>| {
        if let Some(room) = queue_room(queue.len(), queue.capacity()) {
            queue.shrink_to(room);
        }
    };
    let mut queue = VecDeque::new();
    for peak in [3, 1_000, 4_097] {
        queue.extend(0..peak);
        while queue.pop_front().is_some() {
            shrink(&mut queue);
            let (len, slots) = (queue.len(), queue.capacity());
            assert!(
                slots <= 4 * len.max(2),
                "{peak}개에서 빠지던 큐가 항목 {len}개에 칸 {slots}개를 쥐었습니다"
            );
        }
    }
    let room = queue.capacity();
    for job in 0..1_000 {
        queue.push_back(job);
        let pushed = queue.capacity();
        queue.pop_front();
        shrink(&mut queue);
        assert_eq!(
            (pushed, queue.capacity()),
            (room, room),
            "일마다 비는 큐가 다시 할당했습니다"
        );
    }
}

#[test]
fn a_list_gives_up_what_a_burst_took_once() {
    let mut list: Vec<u32> = (0..1000).collect();
    list.truncate(10);
    shrink(&mut list);
    assert!((10..100).contains(&list.capacity()));
    let room = list.capacity();
    shrink(&mut list);
    assert_eq!((list.len(), list.capacity()), (10, room));
}

#[test]
fn a_buffer_doubles_up_to_its_limit() {
    const LIMIT: usize = 100_000;
    let budget = Arc::new(Budget::new(LIMIT));
    let mut buffer = Buffer::new(Share::new(budget.clone()));
    let mut moves = 0;
    while buffer.len() < LIMIT {
        let capacity = buffer.bytes.capacity();
        assert!(buffer.extend(&[0], LIMIT));
        moves += usize::from(buffer.bytes.capacity() != capacity);
    }
    assert!(
        moves <= LIMIT.next_power_of_two().ilog2() as usize + 1,
        "버퍼를 {moves}번 옮겼습니다"
    );
    assert_eq!(
        buffer.bytes.capacity(),
        LIMIT,
        "한도를 넘어 두 배로 자랐습니다"
    );
    assert_eq!(budget.used(), LIMIT);
    let (bytes, share) = buffer.into_parts();
    assert_eq!(bytes.len(), LIMIT);
    drop(share);
    assert_eq!(budget.used(), 0, "몫이 치른 것을 돌려주지 않았습니다");
}

#[test]
fn a_refused_buffer_appends_nothing() {
    let budget = Arc::new(Budget::new(100));
    let other = Share::new(budget.clone());
    assert!(other.resize(0, 100));
    let mut buffer = Buffer::new(Share::new(budget.clone()));
    assert!(buffer.extend(&[1; 40], 1000), "몫 안의 증가를 거절했습니다");
    assert!(
        !buffer.extend(&[2; 20], 1000),
        "찬 예산에서 몫을 넘는 증가를 내줬습니다"
    );
    assert_eq!(&*buffer, &[1; 40]);
    assert_eq!(buffer.share().held(), 40);
}

#[test]
fn a_cut_buffer_keeps_its_room_for_what_comes_next() {
    let mut buffer = Buffer::new(Share::new(Arc::new(Budget::new(100))));
    assert!(buffer.extend(&[1; 40], 1000));
    let room = buffer.bytes.capacity();
    buffer.truncate(10);
    assert_eq!(&*buffer, &[1; 10]);
    assert_eq!(
        (buffer.bytes.capacity(), buffer.share().held()),
        (room, room)
    );
}

#[test]
fn an_appended_buffer_takes_all_the_room_left_and_shrinks_to_what_it_holds() {
    let budget = Arc::new(Budget::new(1000));
    let other = Share::new(budget.clone());
    assert!(other.resize(0, 300));
    let mut buffer = Buffer::new(Share::new(budget.clone()));
    let mut capacities = Vec::new();
    for byte in 0..700 {
        assert!(buffer.append(&[byte as u8]), "{byte}");
        assert_eq!(buffer.share().held(), buffer.bytes.capacity());
        capacities.push(buffer.bytes.capacity());
    }
    capacities.dedup();
    assert_eq!(capacities[capacities.len() - 2..], [512, 700]);
    assert!(!buffer.append(b"x"));
    assert_eq!(buffer.len(), 700);
    buffer.truncate(100);
    buffer.shrink();
    assert_eq!((buffer.share().held(), budget.used()), (100, 400));
}

#[test]
fn only_a_body_of_its_own_memory_is_paid_for() {
    static PAGE: [u8; 8] = [1; 8];
    let budget = Arc::new(Budget::new(100));
    let lent = vec![2; 8];
    for mut free in [Body::Fixed(&PAGE), Body::Lent(&lent)] {
        assert_eq!((free.unpaid(), free.pay(&budget)), (0, Ok(())));
        assert_eq!(budget.used(), 0);
    }
    let mut bytes = Vec::with_capacity(60);
    bytes.push(3);
    let mut body = Body::Owned(bytes);
    assert_eq!((body.unpaid(), body.pay(&budget)), (60, Ok(())));
    assert_eq!((body.unpaid(), budget.used()), (0, 60));
    let mut refused = Body::Owned(vec![4; 60]);
    assert_eq!(refused.pay(&budget), Err(60));
    assert_eq!((&refused[..], budget.used()), (&[4; 60][..], 60));
    drop(body);
    assert_eq!((refused.pay(&budget), budget.used()), (Ok(()), 60));
}

#[test]
fn a_kept_body_copies_only_the_rest_of_what_was_lent() {
    static PAGE: [u8; 4] = *b"page";
    let rest = |body: Body<'_>| {
        let (kept, start) = body.keep(1);
        (kept.unpaid(), kept[start..].to_vec())
    };
    assert_eq!(rest(Body::Lent(b"lent")), (3, b"ent".to_vec()));
    assert_eq!(rest(Body::Fixed(&PAGE)), (0, b"age".to_vec()));
    assert_eq!(rest(Body::Owned(b"mine".to_vec())), (4, b"ine".to_vec()));
    let budget = Arc::new(Budget::new(4));
    let paid = Buffer::adopt(Share::new(budget.clone()), b"paid".to_vec()).unwrap();
    assert_eq!(rest(Body::Paid(paid)), (0, b"aid".to_vec()));
    assert_eq!(budget.used(), 0);
}

#[test]
fn an_adopted_buffer_pays_for_its_capacity() {
    let budget = Arc::new(Budget::new(100));
    let mut bytes = Vec::with_capacity(60);
    bytes.extend_from_slice(&[1; 10]);
    let buffer = Buffer::adopt(Share::new(budget.clone()), bytes).unwrap();
    assert_eq!(&*buffer, &[1; 10]);
    assert_eq!(buffer.share().held(), buffer.into_parts().0.capacity());
    assert_eq!(budget.used(), 0, "버린 버퍼의 몫이 남았습니다");

    let other = Share::new(budget.clone());
    assert!(other.resize(0, 100));
    let refused = Buffer::adopt(Share::new(budget.clone()), vec![2; 60]).unwrap_err();
    assert_eq!(refused, [2; 60]);
    assert_eq!(budget.used(), 100);
}

#[test]
fn room_the_allocator_refuses_is_not_paid_for() {
    let budget = Arc::new(Budget::new(usize::MAX));
    let share = Share::new(budget.clone());
    let mut bytes = vec![0u8; 8];
    assert!(!share.reserve(&mut bytes, isize::MAX as usize, usize::MAX));
    assert_eq!(bytes.capacity(), 8);
    assert_eq!(share.held(), 0, "할당기가 거절한 자리의 몫을 쥐고 있습니다");
    assert_eq!(budget.used(), 0);
}

#[test]
fn reserved_items_are_paid_for_by_their_size() {
    let budget = Arc::new(Budget::new(100));
    let share = Share::new(budget.clone());
    let mut items: Vec<u64> = Vec::new();
    for len in 1..=8 {
        assert!(share.reserve(&mut items, 1, usize::MAX));
        items.push(len);
        assert_eq!(share.held(), items.capacity() * size_of::<u64>());
    }
    assert!(
        !share.reserve(&mut items, 5, usize::MAX),
        "13개가 차지할 104바이트를 100바이트 예산에서 내줬습니다"
    );
    assert_eq!(share.held(), items.capacity() * size_of::<u64>());
    assert!(!share.reserve(&mut items, usize::MAX, usize::MAX));
}

#[test]
fn a_share_past_the_room_left_grows_only_within_its_part() {
    let budget = Arc::new(Budget::new(100));
    let large = Share::new(budget.clone());
    assert!(large.resize(0, 80));
    let small = Share::new(budget.clone());
    assert!(small.resize(0, 20), "남은 자리에서 자라지 못했다");
    assert!(
        small.resize(20, 50),
        "찬 예산에서 몫(한도를 몫 수로 나눈 값)까지 자라지 못했다"
    );
    assert!(
        !small.resize(50, 51),
        "몫을 넘는 만큼을 남은 자리 없이 내줬다"
    );
    assert_eq!(small.held(), 50, "거절한 증가가 쥔 양을 바꿨다");
    assert!(budget.used() > budget.limit());
    assert!(
        !large.fits(),
        "넘친 예산에서 몫보다 많이 쥔 몫을 놓게 하지 않았다"
    );
    assert!(small.fits());
    drop(large);
    assert_eq!(budget.used(), 50);
    drop(small);
    assert_eq!(
        budget.used(),
        0,
        "drop 한 몫이 쥔 것을 모두 돌려주지 않았다"
    );
}

#[test]
fn a_firm_budget_never_passes_its_limit() {
    let budget = Arc::new(Budget::firm(100));
    let [first, second, third] = [0, 1, 2].map(|_| Share::new(budget.clone()));
    assert!(first.resize(0, 60) && second.resize(0, 40));
    for share in [&first, &second, &third] {
        assert_eq!(share.room(), 0);
        assert!(!share.resize(share.held(), share.held() + 1));
        assert!(share.fits(), "돌려줄 것이 없는 몫에게 놓으라고 했습니다");
    }
    assert_eq!(budget.used(), 100);
    drop(first);
    assert_eq!(third.room(), 60);
    assert!(third.resize(0, 60));
}

#[test]
fn what_replaces_a_share_fits_beside_it_every_time() {
    let budget = Arc::new(Budget::firm(1000));
    let others = Share::new(budget.clone());
    assert!(others.resize(0, 100));
    let mut running = Share::beside(budget.clone(), 0);
    assert_eq!(running.held(), 450);
    for _ in 0..3 {
        running = Share::beside(budget.clone(), running.held());
        assert_eq!(running.held(), 450, "바꿀 때마다 자리가 달라집니다");
    }
    assert!(running.resize(450, 50));
    running = Share::beside(budget.clone(), running.held());
    assert_eq!(running.held(), 450);
    assert!(others.resize(100, 500));
    running = Share::beside(budget.clone(), running.held());
    assert_eq!(running.held(), 50, "남은 자리보다 많이 잡았습니다");
    drop((others, running));
    assert_eq!(budget.used(), 0);
}

#[test]
fn shares_taken_at_once_each_get_half_of_what_is_left() {
    const TAKERS: usize = 4;
    const LIMIT: usize = 1 << 20;
    let budget = Arc::new(Budget::firm(LIMIT));
    let together = std::sync::Barrier::new(TAKERS);
    let take = || {
        let mut uneven = 0;
        for _ in 0..10_000 {
            together.wait();
            let share = Share::beside(budget.clone(), 0);
            together.wait();
            uneven += usize::from(budget.unused() != LIMIT >> TAKERS);
            together.wait();
            drop(share);
        }
        uneven
    };
    let uneven = std::thread::scope(|scope| {
        let takers = [(); TAKERS].map(|()| scope.spawn(take));
        takers.map(|taker| taker.join().unwrap())
    });
    assert_eq!(uneven, [0; TAKERS]);
}

#[test]
fn a_share_grows_by_its_room_and_no_more() {
    let budget = Arc::new(Budget::new(1000));
    let first = Share::new(budget.clone());
    let second = Share::new(budget.clone());
    for (share, room) in [(&first, 1000), (&second, 500), (&first, 0)] {
        let held = share.held();
        assert_eq!(share.room(), room);
        assert!(
            !share.resize(held, held + room + 1),
            "남은 자리보다 더 자랐습니다"
        );
        assert!(
            share.resize(held, held + room),
            "남은 자리만큼 자라지 못했습니다"
        );
    }
}

#[test]
fn a_share_knows_its_room_before_it_resizes() {
    let budget = Arc::new(Budget::new(1000));
    let first = Share::new(budget.clone());
    let second = Share::new(budget.clone());
    assert!(first.resize(0, 100));
    for (share, current, target) in [
        (&first, 0, 800),
        (&second, 0, 400),
        (&first, 800, 450),
        (&second, 400, 450),
        (&first, 450, 300),
    ] {
        let room = share.room_with(current, target);
        assert!(share.resize(current, target));
        assert_eq!(
            share.room(),
            room,
            "{current} 바이트를 {target} 바이트로 바꾼 뒤의 자리를 미리 틀리게 셌습니다"
        );
    }
}

#[test]
fn a_share_within_its_part_stays_and_one_sweep_ends_an_overspend() {
    const LIMIT: usize = 1 << 16;
    let budget = Arc::new(Budget::new(LIMIT));
    let mut shares: Vec<(Share, usize)> = Vec::new();
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    for round in 0..20_000 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let pick = (state >> 32) as usize;
        match state % 4 {
            0 => shares.push((Share::new(budget.clone()), 0)),
            1 if !shares.is_empty() => {
                shares.swap_remove(pick % shares.len());
            }
            _ if !shares.is_empty() => {
                let i = pick % shares.len();
                let target = (state >> 16) as usize % (LIMIT / 2);
                let within =
                    target <= LIMIT / shares.len() && (shares[i].1 > 0 || budget.used() <= LIMIT);
                let (share, held) = &mut shares[i];
                let kept = share.resize(*held, target) && share.fits();
                if kept {
                    *held = target;
                } else {
                    assert!(!within, "몫 안에서 자라는 몫을 거절했다");
                    shares.swap_remove(i);
                }
            }
            _ => {}
        }
        let held: usize = shares.iter().map(|(_, held)| held).sum();
        assert_eq!(budget.used(), held);
        assert!(budget.used() <= 2 * LIMIT, "넘친 양이 한도를 넘었다");
        if round % 64 == 0 {
            shares.retain(|(share, _)| share.fits());
            assert!(budget.used() <= LIMIT, "한 번 훑었는데도 예산이 넘쳤다");
        }
    }
}

#[test]
fn a_charge_is_never_refused_and_shows_as_an_overspend() {
    let budget = Arc::new(Budget::new(100));
    let [small, large] = [(); 2].map(|()| Share::new(budget.clone()));
    small.charge(0, 10);
    large.charge(0, 90);
    assert_eq!((budget.used(), budget.overspent()), (100, None));
    large.charge(90, 91);
    assert_eq!((budget.used(), budget.overspent()), (101, Some(50)));
    large.charge(91, 40);
    assert_eq!((large.held(), budget.used()), (40, 50));
    assert_eq!(budget.overspent(), None);
}

#[test]
fn a_share_holding_nothing_waits_out_an_overspend() {
    const LIMIT: usize = 1000;
    let budget = Arc::new(Budget::new(LIMIT));
    let large = Share::new(budget.clone());
    assert!(large.resize(0, 990));
    let small = Share::new(budget.clone());
    assert!(small.resize(0, 10));
    let first = Share::new(budget.clone());
    assert!(
        first.resize(0, LIMIT / 3),
        "찬 예산에서 새 몫이 제 몫을 받지 못했다"
    );
    assert!(budget.used() > LIMIT);
    let late = Share::new(budget.clone());
    assert_eq!(late.room(), 0, "넘친 예산에서 빈 몫의 자리를 셌다");
    assert!(!late.resize(0, 1), "넘친 예산에서 빈 몫이 자랐다");
    drop(late);
    assert!(
        small.resize(10, LIMIT / 3),
        "넘치기 전부터 쥐던 몫이 제 몫까지 자라지 못했다"
    );
    assert!(!large.fits());
    drop(large);
    let after = Share::new(budget.clone());
    assert!(
        after.resize(0, LIMIT / 4),
        "넘친 상태가 끝났는데 새 몫이 자라지 못했다"
    );
    drop(first);
}

#[test]
fn the_limit_is_known_and_no_more_than_physical_memory() {
    let physical = super::physical().expect("이 시스템의 물리 메모리를 읽지 못했다");
    let limit = super::limit();
    assert!(limit > 0 && limit as u64 <= physical);
}

#[test]
fn the_holders_together_keep_at_most_half() {
    use super::Holder::*;
    let holders = [
        RecursionCaches,
        ForwardChains,
        DnscryptKeys,
        ExtraWorkers,
        SharedCacheWrites,
        OpenConnections,
        Exchanges,
        Connections,
        ControlRequests,
        ControlConnections,
        UpstreamResponses,
        AuthorityServers,
        HandshakeMessages,
        QueryLogWrites,
        RateLimitBuckets,
        DhcpLeases,
        TsigSignatures,
        ClusterState,
        ResponseCaches,
    ];
    assert_eq!(holders.len(), super::Holder::COUNT);
    assert!(holders.iter().all(|holder| holder.bytes() > 0));
    let together = holders.iter().map(|holder| holder.bytes()).sum::<usize>();
    assert!(
        together + super::settings().limit() <= super::limit(),
        "외부 입력이 채우는 몫의 합이 운영자 몫을 침범했다"
    );
}

#[test]
fn settings_cannot_hold_more_than_their_budget() {
    let settings = super::settings();
    let [first, second] = [0, 1].map(|_| Share::new(settings.clone()));
    assert!(first.resize(0, settings.limit()));
    assert!(!second.resize(0, 1));
}
