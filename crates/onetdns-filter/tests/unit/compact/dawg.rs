use super::*;
use crate::compact::reverse_cmp;

impl DawgBuilder {
    fn collect_edges(&self, state_id: u32, out: &mut Vec<u32>) {
        out.clear();
        let mut cursor = self.state(state_id).edge_head();
        while cursor != NONE {
            out.push(cursor);
            cursor = self.edges.next[cursor as usize];
        }
        out.reverse();
    }
}

#[test]
#[ignore = "빌더 계량 프로브: cargo test -p onetdns-filter --release -- --ignored --nocapture"]
/// Growth here grows load memory.
fn probe_dawg_builder_shape() {
    const N: u32 = 200_000;

    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let tlds = ["com", "net", "org", "io", "ru", "cn", "info"];
    let mut entries: Vec<(Box<str>, u32)> = (0..N)
        .map(|_| {
            let r = next();
            let len = 5 + (r % 9) as usize;
            let mut label = String::with_capacity(len);
            let mut bits = next();
            for _ in 0..len {
                label.push((b'a' + (bits % 26) as u8) as char);
                bits /= 26;
                if bits == 0 {
                    bits = next();
                }
            }
            let tld = tlds[(r >> 32) as usize % tlds.len()];
            (format!("{label}.{tld}").into_boxed_str(), 0u32)
        })
        .collect();
    entries.sort_unstable_by(|left, right| reverse_cmp(&left.0, &right.0));
    entries.dedup_by(|left, right| left.0 == right.0);
    entries.sort_unstable_by(|left, right| reverse_cmp(&left.0, &right.0));

    let mut builder = DawgBuilder::new();
    for (domain, _) in &entries {
        builder.insert_reversed(domain.as_bytes());
    }

    let slots = builder.states.len();
    let live = builder
        .states
        .iter()
        .filter(|state| state.register_next != FREED)
        .count();
    let mut edges_total = 0usize;
    let mut hist = [0usize; 6];
    let mut chain = Vec::new();
    for id in 0..slots as u32 {
        if builder.states[id as usize].register_next == FREED {
            continue;
        }
        builder.collect_edges(id, &mut chain);
        edges_total += chain.len();
        let bucket = match chain.len() {
            0 => 0,
            1 => 1,
            2 => 2,
            3..=4 => 3,
            5..=8 => 4,
            _ => 5,
        };
        hist[bucket] += 1;
    }

    let arena_cells = builder.edges.label.len();
    println!("PROBE domains={N} slots={slots} live_states={live} edges={edges_total}");
    println!(
        "PROBE edge_hist 0={} 1={} 2={} 3-4={} 5-8={} 9+={}",
        hist[0], hist[1], hist[2], hist[3], hist[4], hist[5]
    );
    println!(
        "PROBE arena_cells={arena_cells} arena_bytes={} state_struct_bytes={} register_buckets={}",
        arena_cells * 9,
        slots * std::mem::size_of::<BuildState>(),
        builder.buckets.len(),
    );
}
