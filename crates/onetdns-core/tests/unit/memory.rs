use std::collections::VecDeque;
use std::sync::Arc;

use super::{extend_within, queue_room, Budget, Buffer, Replay, Share};

#[test]
/// Bytes appended one at a time grow a buffer by doubling, never past the end it is meant for
/// while they fit there, and by doubling again past it.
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
/// However high the peak a queue drains from, it keeps four slots per entry, or eight with
/// fewer than two, and one that empties after every push never reallocates.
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
/// Replayed bytes come out in order across reads, and their share goes once the last is read.
fn a_replay_lets_its_share_go_once_read() {
    let budget = Arc::new(Budget::new(100));
    let share = Share::new(budget.clone());
    assert!(share.resize(0, 10));
    let mut replay = Replay::new(b"abcdef".to_vec(), Some(share));
    let mut output = [0; 4];
    assert_eq!(replay.read(&mut output), 4);
    assert_eq!(&output, b"abcd");
    assert_eq!(replay.unread(), b"ef");
    assert_eq!(budget.used(), 10, "다 읽기 전에 몫을 놓았습니다");
    assert_eq!(replay.read(&mut output), 2);
    assert_eq!(budget.used(), 0, "다 읽은 뒤에도 몫을 쥐고 있습니다");
    assert_eq!(replay.read(&mut output), 0);
}

#[test]
/// Bytes arriving one at a time move the buffer a logarithmic number of times, not once each.
/// The buffer stops doubling at its limit, the share pays for what it holds, and the payment
/// goes back with the share.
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
/// A buffer whose share may not grow keeps what it had.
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
/// Room the share pays for but the allocator refuses is given back to the budget.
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
/// The room is the budget's while it has some, then what is left of the share's part, and none
/// for a share above its part of a spent budget.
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
/// The room a share would have once part of what it keeps changed is the room it has after,
/// also when it shrinks while the budget is overspent and it keeps more than its part.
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
/// A sweep over every share is what the QUIC listener timer and the encrypted TCP accept loop
/// do.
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
/// Shares joining one after another while the budget is overspent would each add their part to
/// what the others still hold above theirs, by the harmonic series.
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
        QuicConnections,
        RecursionCaches,
        ForwardChains,
        DnscryptKeys,
        ExtraWorkers,
        SharedCacheWrites,
        OpenConnections,
        Connections,
        ControlRequests,
        DohRequests,
        UpstreamResponses,
        AuthorityServers,
        HandshakeMessages,
        QueryLogWrites,
        RateLimitBuckets,
        DhcpLeases,
        TsigSignatures,
    ];
    assert_eq!(holders.len(), super::Holder::COUNT);
    assert!(holders.iter().all(|holder| holder.bytes() > 0));
    assert!(
        holders.iter().map(|holder| holder.bytes()).sum::<usize>() <= super::limit() / 2,
        "외부 입력이 채우는 몫의 합이 운영자 몫을 침범했다"
    );
}
