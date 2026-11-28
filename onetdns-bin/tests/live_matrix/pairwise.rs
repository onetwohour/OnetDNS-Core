//! Rows that put every value of every key together with every value of every other key at least
//! once, except pairs no valid config can hold. Greedy, in the manner of AETG: each row starts from
//! a pair not yet covered and takes, key by key, the value that covers the most new pairs while
//! the config stays valid.

use std::collections::HashSet;

/// Value indexes, one per key.
pub type Row = Vec<u8>;

/// A pair no valid config holds, with what validation said.
pub struct Infeasible {
    pub first: (usize, u8),
    pub second: (usize, u8),
    pub reason: String,
}

pub struct Plan {
    pub rows: Vec<Row>,
    pub infeasible: Vec<Infeasible>,
}

type Pair = (u16, u8, u16, u8);

fn pair(i: usize, a: u8, j: usize, b: u8) -> Pair {
    if i < j {
        (i as u16, a, j as u16, b)
    } else {
        (j as u16, b, i as u16, a)
    }
}

/// `sizes` is how many values each key has; the row of all zeros must be valid. `check` says why a
/// row is invalid, naming the keys at fault when it can. `confirm` is a slower check run once per
/// finished row, for what only starting the server would show. `order` is the key order rows are
/// filled in, which decides which of several equally good rows is taken. `named` finds the keys a
/// validation message names.
pub fn plan(
    sizes: &[u8],
    order: &[usize],
    check: &mut dyn FnMut(&Row) -> Result<(), String>,
    confirm: &mut dyn FnMut(&Row) -> Result<(), String>,
    named: &dyn Fn(&str) -> Vec<usize>,
) -> Plan {
    let base: Row = vec![0; sizes.len()];
    if let Err(reason) = check(&base).and_then(|()| confirm(&base)) {
        panic!("기준 설정이 유효하지 않습니다: {reason}");
    }
    let mut uncovered: HashSet<Pair> = HashSet::new();
    for i in 0..sizes.len() {
        for j in i + 1..sizes.len() {
            for a in 0..sizes[i] {
                for b in 0..sizes[j] {
                    uncovered.insert((i as u16, a, j as u16, b));
                }
            }
        }
    }
    let mut rows = Vec::new();
    let mut infeasible = Vec::new();
    // Seeds in a fixed order, so a run is reproducible.
    let mut seeds: Vec<Pair> = uncovered.iter().copied().collect();
    seeds.sort_by_key(|&(i, a, j, b)| {
        (
            order.iter().position(|&k| k == i as usize),
            a,
            order.iter().position(|&k| k == j as usize),
            b,
        )
    });
    for seed in seeds {
        if !uncovered.contains(&seed) {
            continue;
        }
        let (i, a, j, b) = (seed.0 as usize, seed.1, seed.2 as usize, seed.3);
        let mut row = match seeded(&base, (i, a), (j, b), sizes, check, named) {
            Ok(row) => row,
            Err(reason) => {
                infeasible.push(Infeasible {
                    first: (i, a),
                    second: (j, b),
                    reason,
                });
                uncovered.remove(&seed);
                continue;
            }
        };
        let mut fixed = vec![false; sizes.len()];
        fixed[i] = true;
        fixed[j] = true;
        for &k in order {
            if fixed[k] {
                continue;
            }
            let gain = |value: u8| {
                (0..sizes.len())
                    .filter(|&other| fixed[other])
                    .filter(|&other| uncovered.contains(&pair(k, value, other, row[other])))
                    .count()
            };
            let mut candidates: Vec<(usize, u8)> =
                (0..sizes[k]).map(|value| (gain(value), value)).collect();
            // Most new pairs first; among equals, the current value, then the lowest.
            candidates
                .sort_by_key(|&(count, value)| (std::cmp::Reverse(count), value != row[k], value));
            for (count, value) in candidates {
                if value == row[k] {
                    break;
                }
                if count == 0 {
                    break;
                }
                let previous = row[k];
                row[k] = value;
                if check(&row).is_ok() {
                    break;
                }
                row[k] = previous;
            }
            fixed[k] = true;
        }
        if let Err(reason) = confirm(&row) {
            match repaired(&row, (i, j), sizes, check, confirm, named, &reason) {
                Some(fixed_row) => row = fixed_row,
                None => {
                    infeasible.push(Infeasible {
                        first: (i, a),
                        second: (j, b),
                        reason,
                    });
                    uncovered.remove(&seed);
                    continue;
                }
            }
        }
        for x in 0..sizes.len() {
            for y in x + 1..sizes.len() {
                uncovered.remove(&(x as u16, row[x], y as u16, row[y]));
            }
        }
        rows.push(row);
    }
    Plan { rows, infeasible }
}

/// A row `confirm` accepts, still holding the seed pair: first another value for a key the reason
/// names, following the reason while each step moves it, then base values back, one more key each
/// try.
fn repaired(
    row: &Row,
    seed: (usize, usize),
    sizes: &[u8],
    check: &mut dyn FnMut(&Row) -> Result<(), String>,
    confirm: &mut dyn FnMut(&Row) -> Result<(), String>,
    named: &dyn Fn(&str) -> Vec<usize>,
    reason: &str,
) -> Option<Row> {
    const STEPS: usize = 8;
    const TRIES: usize = 24;
    let free = |k: usize| k != seed.0 && k != seed.1;
    let mut row = row.clone();
    let mut reason = reason.to_string();
    let mut seen = vec![reason.clone()];
    'steps: for _ in 0..STEPS {
        for k in named(&reason).into_iter().filter(|&k| free(k)) {
            for value in (0..sizes[k]).filter(|&value| value != row[k]) {
                let mut tried = row.clone();
                tried[k] = value;
                if check(&tried).is_err() {
                    continue;
                }
                match confirm(&tried) {
                    Ok(()) => return Some(tried),
                    Err(next) if !seen.contains(&next) => {
                        seen.push(next.clone());
                        row = tried;
                        reason = next;
                        continue 'steps;
                    }
                    Err(_) => {}
                }
            }
        }
        break;
    }
    let mut accept = |tried: &Row| check(tried).is_ok() && confirm(tried).is_ok();
    let mut tried = row.clone();
    for k in (0..sizes.len())
        .rev()
        .filter(|&k| free(k) && row[k] != 0)
        .take(TRIES)
    {
        tried[k] = 0;
        if accept(&tried) {
            return Some(tried);
        }
    }
    None
}

/// The base with the pair set, if some valid row holds it. While the row is invalid, the keys the
/// validation message names take another value, as long as each step fixes the row or moves the
/// complaint elsewhere.
fn seeded(
    base: &Row,
    first: (usize, u8),
    second: (usize, u8),
    sizes: &[u8],
    check: &mut dyn FnMut(&Row) -> Result<(), String>,
    named: &dyn Fn(&str) -> Vec<usize>,
) -> Result<Row, String> {
    const STEPS: usize = 8;
    let mut row = base.clone();
    row[first.0] = first.1;
    row[second.0] = second.1;
    let mut reason = match check(&row) {
        Ok(()) => return Ok(row),
        Err(reason) => reason,
    };
    let original = reason.clone();
    let mut seen = vec![reason.clone()];
    'steps: for _ in 0..STEPS {
        let free: Vec<usize> = named(&reason)
            .into_iter()
            .filter(|&k| k != first.0 && k != second.0)
            .collect();
        for &k in &free {
            for value in 0..sizes[k] {
                if value == row[k] {
                    continue;
                }
                let mut tried = row.clone();
                tried[k] = value;
                match check(&tried) {
                    Ok(()) => return Ok(tried),
                    Err(next) if !seen.contains(&next) => {
                        seen.push(next.clone());
                        row = tried;
                        reason = next;
                        continue 'steps;
                    }
                    Err(_) => {}
                }
            }
        }
        break;
    }
    Err(original)
}
