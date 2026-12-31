use std::collections::BTreeMap;
use std::sync::Arc;

use onetdns_core::memory::{Budget, Share};

use super::*;
use crate::line::Method;
use crate::server::Content;

impl<E> Streams<E> {
    pub(in crate::server::h2) fn stages(&self) -> impl Iterator<Item = &Stage<E>> {
        self.open.iter().map(|(_, stage)| stage)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Receiving,
    Asked,
    Sending,
}

impl Kind {
    const ALL: [Kind; 3] = [Kind::Receiving, Kind::Asked, Kind::Sending];

    fn of(stage: &Stage<()>) -> Self {
        match stage {
            Stage::Receiving(_) => Kind::Receiving,
            Stage::Asked(_) => Kind::Asked,
            Stage::Sending(_) => Kind::Sending,
        }
    }

    fn stage(self) -> Stage<()> {
        match self {
            Kind::Receiving => {
                let content = Content::of(Method::Get, None, None).unwrap();
                let paid = Share::new(Arc::new(Budget::new(0)));
                Stage::Receiving(Arriving::doh(content, &[], &[], &paid).unwrap())
            }
            Kind::Asked => Stage::Asked(()),
            Kind::Sending => Stage::Sending(Outgoing {
                body: Body::Fixed(&[]),
                offset: 0,
                request_open: false,
            }),
        }
    }
}

fn stream(id: u32) -> Stream {
    Stream {
        id,
        send_window: 0,
        received: 0,
    }
}

#[test]
fn the_counts_follow_the_streams() {
    let mut streams = Streams::default();
    let mut model: BTreeMap<u32, Kind> = BTreeMap::new();
    let mut abandoned = 0usize;
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    for _ in 0..20_000 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let id = 2 * ((seed >> 8) as u32 % 40) + 1;
        match seed % 8 {
            0..=3 if !model.contains_key(&id) => {
                let kind = Kind::ALL[(seed >> 16) as usize % 3];
                streams.insert(stream(id), kind.stage());
                model.insert(id, kind);
            }
            0..=4 => {
                let closed = streams.close(id).as_ref().map(Kind::of);
                assert_eq!(closed, model.remove(&id));
                abandoned += usize::from(closed == Some(Kind::Asked));
            }
            5 | 6 => {
                let answered = streams.take_asked(id).map(|(stream, _)| stream.id);
                if model.get(&id) == Some(&Kind::Asked) {
                    assert_eq!(answered, Some(id));
                    model.remove(&id);
                } else {
                    assert_eq!(answered, None);
                    abandoned = abandoned.saturating_sub(1);
                }
            }
            _ => {
                streams.retain_sending(|stream, _| stream.id != id);
                if model.get(&id) == Some(&Kind::Sending) {
                    model.remove(&id);
                }
            }
        }
        assert_eq!(streams.concurrent(), model.len() + abandoned);
        assert_eq!(streams.is_empty(), model.is_empty());
        let waits = model.values().any(|kind| *kind != Kind::Asked);
        assert_eq!(streams.wait_for_client(), waits);
        for id in (1..80).step_by(2) {
            let found = streams.get_mut(id);
            let found = found.map(|(stream, stage)| (stream.id, Kind::of(stage)));
            assert_eq!(found, model.get(&id).map(|kind| (id, *kind)));
        }
    }
}

#[test]
fn a_table_gives_back_the_room_of_a_peak() {
    let entry = size_of::<(Stream, Stage<()>)>();
    let ids = (0..MAX_H2_STREAMS as u32).map(|index| 2 * index + 1);
    let mut streams = Streams::default();
    for close in [
        |streams: &mut Streams<()>, id| {
            streams.close(id);
        },
        |streams: &mut Streams<()>, id| streams.retain_sending(|stream, _| stream.id != id),
    ] {
        for id in ids.clone() {
            streams.insert(stream(id), Kind::Sending.stage());
        }
        assert_eq!(streams.held(), MAX_H2_STREAMS * entry, "상한보다 큰 자리");
        for id in ids.clone() {
            close(&mut streams, id);
        }
        let held = streams.held();
        assert!(held <= 8 * entry, "빈 표에 {held}바이트가 남았습니다");
    }
}
