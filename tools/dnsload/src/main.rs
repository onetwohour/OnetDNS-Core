//! DNS load generator that runs on every platform. dnsperf does not exist on Windows, and its
//! threads sleep until an answer arrives, so a server on the same host spends its own CPU time
//! waking them. These threads poll their sockets instead, so the server pays only to deliver its
//! answers, as it would to a network card. The query list and the summary match dnsperf, so
//! existing harnesses read them.
//!
//! It also speaks DoQ and DoH3.
//!
//! Built separately, like tls-diff, outside the root workspace.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use onetdns_proto::{Edns, Message, Name, RecordType};
use onetdns_quic::{DoqClient, H3Client};

mod flow;

use flow::quic::Quic;
use flow::{Arrival, Flow, Udp, RECV_BUF};

/// dnsperf's -e advertises this payload size, so the two generators send the same queries.
const EDNS_PAYLOAD: u16 = 4096;

/// A thread tells its queries apart by transaction ID, so it keeps at most this many in flight.
const ID_SPACE: usize = 1 << 16;

/// Lost queries are looked for this often: far finer than a timeout needs, and rare enough that
/// the scan costs nothing next to the queries.
const EXPIRY_SCAN: Duration = Duration::from_millis(10);

/// Latencies below 2^SUB_BITS microseconds get a bucket each; above that, every doubling splits
/// into 2^SUB_BITS buckets, so a bucket's bounds are within 1/2^SUB_BITS of each other.
const SUB_BITS: u32 = 5;
const BUCKETS: usize = (64 - SUB_BITS as usize + 1) << SUB_BITS;

const RCODES: [&str; 11] = [
    "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "YXDOMAIN", "YXRRSET",
    "NXRRSET", "NOTAUTH", "NOTZONE",
];

const USAGE: &str = "사용법: dnsload -s IP:PORT -d 질의목록 [-m udp|doq|doh3] [-l 초] [-T 스레드]
               [-c 스레드당 미회수] [--sockets 스레드당 소켓] [--queries-per-conn 연결당 질의]
               [-Q 초당 질의] [-n 회독] [-t 대기 초] [-e]
       dnsload --serve-echo [포트] [스레드]";

/// Minimal echo server for this host's UDP round-trip floor. It does no DNS work, so no DNS server
/// can answer faster; comparing against it separates server cost from platform UDP cost.
fn serve_echo(port: u16, workers: usize) -> Result<(), String> {
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], port))
        .map_err(|e| format!("{port} 포트를 열지 못했습니다: {e}"))?;
    let mut handles = Vec::with_capacity(workers);
    for _ in 0..workers {
        let sock = sock
            .try_clone()
            .map_err(|e| format!("소켓을 복제하지 못했습니다: {e}"))?;
        handles.push(std::thread::spawn(move || {
            let mut buf = [0u8; RECV_BUF];
            while let Ok((len, from)) = sock.recv_from(&mut buf) {
                let _ = sock.send_to(&buf[..len], from);
            }
        }));
    }
    println!("에코 서버가 127.0.0.1:{port}에서 {workers}개 스레드로 돕니다. Ctrl+C로 끝냅니다.");
    for handle in handles {
        let _ = handle.join();
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Transport {
    Udp,
    Doq,
    Doh3,
}

impl std::str::FromStr for Transport {
    type Err = ();

    fn from_str(text: &str) -> Result<Self, ()> {
        match text {
            "udp" => Ok(Self::Udp),
            "doq" => Ok(Self::Doq),
            "doh3" => Ok(Self::Doh3),
            _ => Err(()),
        }
    }
}

struct Plan {
    server: SocketAddr,
    transport: Transport,
    /// One `name type` per line.
    queries: String,
    /// Sending stops after this long; none leaves the end to `passes`.
    deadline: Option<Duration>,
    threads: usize,
    /// Each socket is a source port, so a server's SO_REUSEPORT sockets share the load as they
    /// would among many clients. DoQ and DoH3 have a connection on each.
    sockets: usize,
    /// Queries after which a new connection takes the place of one; none keeps it to the end.
    per_connection: Option<u64>,
    /// Unanswered queries allowed per thread: the pressure on the server in a closed loop.
    outstanding: usize,
    /// Queries a second from all threads together; none sends as fast as answers return.
    rate: Option<f64>,
    /// Times through the list; zero cycles through it until the deadline.
    passes: u64,
    /// An unanswered query counts as lost after this long.
    timeout: Duration,
    edns: bool,
}

fn parsed<T: std::str::FromStr>(flag: &str, text: &str) -> Result<T, String> {
    text.parse()
        .map_err(|_| format!("{flag}의 값 {text}을 읽지 못했습니다"))
}

fn seconds(flag: &str, text: &str) -> Result<Duration, String> {
    Duration::try_from_secs_f64(parsed(flag, text)?)
        .map_err(|_| format!("{flag}의 값 {text}은 0 이상의 초여야 합니다"))
}

fn parse_args(mut args: impl Iterator<Item = String>) -> Result<Plan, String> {
    let mut plan = Plan {
        server: SocketAddr::from(([127, 0, 0, 1], 15353)),
        transport: Transport::Udp,
        queries: String::new(),
        deadline: Some(Duration::from_secs(10)),
        threads: 4,
        sockets: 1,
        per_connection: None,
        outstanding: 64,
        rate: None,
        passes: 0,
        timeout: Duration::from_secs(5),
        edns: false,
    };
    while let Some(flag) = args.next() {
        if flag == "-e" || flag == "--edns" {
            plan.edns = true;
            continue;
        }
        let value = args
            .next()
            .ok_or_else(|| format!("{flag} 뒤에 값이 없습니다"))?;
        match flag.as_str() {
            "-s" | "--server" => plan.server = parsed(&flag, &value)?,
            "-m" | "--transport" => plan.transport = parsed(&flag, &value)?,
            "-d" | "--queries" => plan.queries = value,
            "-l" | "--seconds" => {
                plan.deadline = Some(seconds(&flag, &value)?).filter(|limit| !limit.is_zero())
            }
            "-T" | "--threads" => plan.threads = parsed(&flag, &value)?,
            "--sockets" => plan.sockets = parsed(&flag, &value)?,
            "--queries-per-conn" => plan.per_connection = Some(parsed(&flag, &value)?),
            "-c" | "--outstanding" => plan.outstanding = parsed(&flag, &value)?,
            "-Q" | "--rate" => plan.rate = Some(parsed(&flag, &value)?),
            "-n" | "--passes" => plan.passes = parsed(&flag, &value)?,
            "-t" | "--timeout" => plan.timeout = seconds(&flag, &value)?,
            other => return Err(format!("모르는 인자입니다: {other}")),
        }
    }
    if plan.queries.is_empty() {
        return Err("-d로 질의 목록 파일을 주어야 합니다".to_string());
    }
    if plan.threads == 0 || plan.sockets == 0 || plan.sockets > usize::from(u16::MAX) {
        return Err(format!(
            "스레드는 1 이상, 스레드당 소켓은 1~{}이어야 합니다",
            u16::MAX
        ));
    }
    if plan.per_connection == Some(0)
        || (plan.per_connection.is_some() && plan.transport == Transport::Udp)
    {
        return Err("연결당 질의는 1 이상이어야 하고, DoQ와 DoH3에만 있습니다".to_string());
    }
    if plan.outstanding == 0 || plan.outstanding > ID_SPACE {
        return Err(format!("스레드당 미회수는 1~{ID_SPACE}이어야 합니다"));
    }
    if plan.deadline.is_none() && plan.passes == 0 {
        return Err("-l이 0이면 -n으로 끝을 정해야 합니다".to_string());
    }
    if plan
        .rate
        .is_some_and(|rate| !rate.is_finite() || rate <= 0.0)
        || plan.timeout.is_zero()
    {
        return Err("-Q와 -t는 0보다 커야 합니다".to_string());
    }
    Ok(plan)
}

/// Encodes the list up front so a send only copies bytes and stamps a transaction ID.
fn bake_queries(path: &str, edns: bool) -> Result<Vec<Vec<u8>>, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("{path}를 읽지 못했습니다: {e}"))?;
    let opt = Edns {
        udp_payload: EDNS_PAYLOAD,
        ..Edns::default()
    }
    .try_to_record()
    .map_err(|e| format!("EDNS 레코드를 만들지 못했습니다: {e:?}"))?;
    let mut out = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(name_text) = parts.next() else {
            continue;
        };
        let type_text = parts.next().unwrap_or("A");
        let qtype = RecordType::from_name(type_text)
            .ok_or_else(|| format!("{path}:{}: 모르는 타입 {type_text}", index + 1))?;
        let name = Name::from_str(name_text)
            .map_err(|e| format!("{path}:{}: {name_text}: {e:?}", index + 1))?;
        let mut message = Message::query(0, name, qtype);
        if edns {
            message.additionals.push(opt.clone());
        }
        out.push(
            message
                .try_encode()
                .map_err(|e| format!("{path}:{}: 인코딩 실패: {e:?}", index + 1))?,
        );
    }
    if out.is_empty() {
        return Err(format!("{path}에 질의가 없습니다"));
    }
    Ok(out)
}

fn bucket(micros: u64) -> usize {
    let sub = 1u64 << SUB_BITS;
    if micros < sub {
        return micros as usize;
    }
    let shift = 63 - micros.leading_zeros() - SUB_BITS;
    (((shift + 1) as usize) << SUB_BITS) + ((micros >> shift) - sub) as usize
}

/// The microseconds a bucket covers, lower bound included; the last one ends at `u64::MAX`.
fn bucket_bounds(index: usize) -> (u64, u64) {
    let sub = 1usize << SUB_BITS;
    if index < sub {
        return (index as u64, index as u64 + 1);
    }
    let shift = (index >> SUB_BITS) - 1;
    let lower = ((sub + (index & (sub - 1))) as u64) << shift;
    (lower, lower.saturating_add(1 << shift))
}

struct Tally {
    sent: u64,
    completed: u64,
    lost: u64,
    unmatched: u64,
    rcodes: [u64; 16],
    latency_ns: u128,
    min_ns: u64,
    max_ns: u64,
    buckets: Vec<u64>,
    /// When sending stopped, from the common start.
    stopped: Duration,
}

impl Tally {
    fn new() -> Self {
        Tally {
            sent: 0,
            completed: 0,
            lost: 0,
            unmatched: 0,
            rcodes: [0; 16],
            latency_ns: 0,
            min_ns: u64::MAX,
            max_ns: 0,
            buckets: vec![0; BUCKETS],
            stopped: Duration::ZERO,
        }
    }

    fn answer(&mut self, rcode: u8, latency_ns: u64) {
        self.completed += 1;
        self.rcodes[usize::from(rcode & 0xF)] += 1;
        self.latency_ns += u128::from(latency_ns);
        self.min_ns = self.min_ns.min(latency_ns);
        self.max_ns = self.max_ns.max(latency_ns);
        self.buckets[bucket(latency_ns / 1000)] += 1;
    }

    fn merge(&mut self, other: Tally) {
        self.sent += other.sent;
        self.completed += other.completed;
        self.lost += other.lost;
        self.unmatched += other.unmatched;
        for (mine, theirs) in self.rcodes.iter_mut().zip(other.rcodes) {
            *mine += theirs;
        }
        self.latency_ns += other.latency_ns;
        self.min_ns = self.min_ns.min(other.min_ns);
        self.max_ns = self.max_ns.max(other.max_ns);
        for (mine, theirs) in self.buckets.iter_mut().zip(other.buckets) {
            *mine += theirs;
        }
        self.stopped = self.stopped.max(other.stopped);
    }
}

#[derive(Clone, Copy, Default)]
struct Slot {
    sent_ns: u64,
    id: u16,
    socket: u16,
    /// Advances on every reuse, so a late answer to a lost query does not match its successor.
    generation: u16,
    busy: bool,
}

/// One thread's share of the load. Its queries are list positions `first`, `first + step`, ...,
/// so the threads together send the list in order. Each slot keeps to one socket, and freed slots
/// are reused oldest first: a closed loop asks again on the socket that just answered, so every
/// source port keeps its share in flight as separate clients would, and a fixed rate rotates
/// through all of them.
struct Driver<'a, F> {
    queries: &'a [Vec<u8>],
    flows: Vec<F>,
    in_flight: Vec<u32>,
    slots: Vec<Slot>,
    free: VecDeque<u32>,
    /// An ID is `generation * slots + slot`; this many generations fit in its 16 bits.
    generations: u32,
    position: u64,
    step: u64,
    end: u64,
    /// Queries a second for this thread, or none for a closed loop.
    rate: Option<f64>,
    start: Instant,
    timeout_ns: u64,
    tally: Tally,
}

fn nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

impl<'a, F: Flow> Driver<'a, F> {
    fn new(plan: &Plan, queries: &'a [Vec<u8>], flows: Vec<F>, first: u64, start: Instant) -> Self {
        let slots: Vec<Slot> = (0..plan.outstanding)
            .map(|index| Slot {
                socket: (index % flows.len()) as u16,
                ..Slot::default()
            })
            .collect();
        Driver {
            queries,
            in_flight: vec![0; flows.len()],
            flows,
            free: (0..slots.len() as u32).collect(),
            generations: (ID_SPACE / slots.len()) as u32,
            slots,
            position: first,
            step: plan.threads as u64,
            end: match plan.passes {
                0 => u64::MAX,
                passes => (queries.len() as u64).saturating_mul(passes),
            },
            rate: plan.rate.map(|rate| rate / plan.threads as f64),
            start,
            timeout_ns: nanos(plan.timeout),
            tally: Tally::new(),
        }
    }

    /// Sends the next query; false when no slot is free or the socket refused it.
    fn send(&mut self) -> bool {
        let Some(index) = self.free.pop_front() else {
            return false;
        };
        let capacity = self.slots.len() as u32;
        let slot = &mut self.slots[index as usize];
        let socket = usize::from(slot.socket);
        let generation = (u32::from(slot.generation) + 1) % self.generations;
        let id = (generation * capacity + index) as u16;
        let query = &self.queries[(self.position % self.queries.len() as u64) as usize];
        let sent_ns = nanos(self.start.elapsed());
        if !self.flows[socket].send(id, query) {
            self.free.push_front(index);
            return false;
        }
        slot.generation = generation as u16;
        slot.sent_ns = sent_ns;
        slot.id = id;
        slot.busy = true;
        self.in_flight[socket] += 1;
        self.tally.sent += 1;
        self.position += self.step;
        true
    }

    fn release(&mut self, index: usize) {
        let slot = &mut self.slots[index];
        slot.busy = false;
        self.in_flight[usize::from(slot.socket)] -= 1;
        self.free.push_back(index as u32);
    }

    /// Reads every answer that waits on a flow.
    fn receive(&mut self) {
        for socket in 0..self.flows.len() {
            while F::LISTENS || self.in_flight[socket] > 0 {
                let (id, rcode) = match self.flows[socket].receive() {
                    Arrival::Nothing => break,
                    Arrival::Answer { id, rcode } => (id, rcode),
                    Arrival::Stray => {
                        self.tally.unmatched += 1;
                        continue;
                    }
                };
                let now = nanos(self.start.elapsed());
                let index = usize::from(id) % self.slots.len();
                let slot = self.slots[index];
                if !slot.busy || slot.id != id || usize::from(slot.socket) != socket {
                    self.tally.unmatched += 1;
                    continue;
                }
                self.tally.answer(rcode, now.saturating_sub(slot.sent_ns));
                self.release(index);
            }
        }
    }

    fn expire(&mut self, now_ns: u64) {
        for index in 0..self.slots.len() {
            let slot = self.slots[index];
            if slot.busy && now_ns.saturating_sub(slot.sent_ns) >= self.timeout_ns {
                self.tally.lost += 1;
                self.release(index);
            }
        }
    }

    /// Queries this thread may have sent by now.
    fn allowed(&self, now: Duration) -> u64 {
        match self.rate {
            Some(rate) => (now.as_secs_f64() * rate) as u64,
            None => u64::MAX,
        }
    }

    /// Sends until `deadline` or the end of its positions, then waits for what is in flight to
    /// be answered or lost.
    fn run(mut self, deadline: Option<Duration>) -> Tally {
        let mut sending = true;
        let mut next_scan = EXPIRY_SCAN;
        loop {
            let now = self.start.elapsed();
            if sending && (deadline.is_some_and(|end| now >= end) || self.position >= self.end) {
                sending = false;
                self.tally.stopped = now;
            }
            let before = (self.tally.sent, self.tally.completed);
            if sending {
                let allowed = self.allowed(now);
                while self.tally.sent < allowed && self.position < self.end && self.send() {}
            }
            self.flows.iter_mut().for_each(Flow::settle);
            self.receive();
            if now >= next_scan {
                self.expire(nanos(now));
                next_scan = now + EXPIRY_SCAN;
            }
            if !sending && self.free.len() == self.slots.len() {
                return self.tally;
            }
            if before == (self.tally.sent, self.tally.completed) {
                std::hint::spin_loop();
            }
        }
    }
}

fn drive(plan: &Plan, queries: &[Vec<u8>]) -> Result<Tally, String> {
    let (server, share) = (plan.server, plan.per_connection);
    match plan.transport {
        Transport::Udp => drive_over(plan, queries, || Udp::connect(server)),
        Transport::Doq => drive_over(plan, queries, || Ok(Quic::<DoqClient>::new(server, share))),
        Transport::Doh3 => drive_over(plan, queries, || Ok(Quic::<H3Client>::new(server, share))),
    }
}

/// Runs the plan on its threads and adds up what they saw.
fn drive_over<F: Flow + Send>(
    plan: &Plan,
    queries: &[Vec<u8>],
    open: impl Fn() -> Result<F, String>,
) -> Result<Tally, String> {
    let mut groups = Vec::with_capacity(plan.threads);
    for _ in 0..plan.threads {
        let flows: Result<Vec<F>, String> = (0..plan.sockets).map(|_| open()).collect();
        groups.push(flows?);
    }
    let start = Instant::now();
    let tallies = std::thread::scope(|scope| {
        let handles: Vec<_> = groups
            .into_iter()
            .enumerate()
            .map(|(thread, flows)| {
                let driver = Driver::new(plan, queries, flows, thread as u64, start);
                scope.spawn(move || driver.run(plan.deadline))
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("load thread panicked"))
            .collect::<Vec<_>>()
    });
    let mut total = Tally::new();
    for tally in tallies {
        total.merge(tally);
    }
    Ok(total)
}

fn percent(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        return 0.0;
    }
    part as f64 * 100.0 / whole as f64
}

fn report(tally: &Tally) {
    let run = tally.stopped.as_secs_f64();
    let rate = if run > 0.0 {
        tally.completed as f64 / run
    } else {
        0.0
    };
    let codes: Vec<String> = (0..16)
        .filter(|&code| tally.rcodes[code] > 0)
        .map(|code| {
            let name = RCODES
                .get(code)
                .map_or_else(|| format!("RCODE{code}"), |name| (*name).to_string());
            let count = tally.rcodes[code];
            format!("{name} {count} ({:.2}%)", percent(count, tally.completed))
        })
        .collect();
    let (mean, min) = if tally.completed > 0 {
        (
            tally.latency_ns as f64 / tally.completed as f64,
            tally.min_ns as f64,
        )
    } else {
        (0.0, 0.0)
    };
    println!("Statistics:");
    println!();
    println!("  Queries sent:         {}", tally.sent);
    println!(
        "  Queries completed:    {} ({:.2}%)",
        tally.completed,
        percent(tally.completed, tally.sent)
    );
    println!(
        "  Queries lost:         {} ({:.2}%)",
        tally.lost,
        percent(tally.lost, tally.sent)
    );
    if tally.unmatched > 0 {
        println!("  Unmatched answers:    {}", tally.unmatched);
    }
    println!();
    println!("  Response codes:       {}", codes.join(", "));
    println!("  Run time (s):         {run:.6}");
    println!("  Queries per second:   {rate:.6}");
    println!();
    println!(
        "  Average Latency (s):  {:.6} (min {:.6}, max {:.6})",
        mean / 1e9,
        min / 1e9,
        tally.max_ns as f64 / 1e9
    );
    println!();
    println!("Latency bucket (s): count");
    for (index, &count) in tally.buckets.iter().enumerate() {
        if count > 0 {
            let (lower, upper) = bucket_bounds(index);
            println!(
                "{:.6} - {:.6}: {count}",
                lower as f64 / 1e6,
                upper as f64 / 1e6
            );
        }
    }
}

fn main() {
    // Floor measurement mode needs no query list or deadline, so it branches before the argument
    // checks.
    let raw: Vec<String> = std::env::args().collect();
    if let Some(at) = raw.iter().position(|a| a == "--serve-echo") {
        let port: u16 = raw
            .get(at + 1)
            .and_then(|v| v.parse().ok())
            .unwrap_or(15354);
        let workers: usize = raw.get(at + 2).and_then(|v| v.parse().ok()).unwrap_or(4);
        if let Err(message) = serve_echo(port, workers) {
            eprintln!("{message}");
            std::process::exit(1);
        }
        return;
    }
    let plan = match parse_args(raw.into_iter().skip(1)) {
        Ok(plan) => plan,
        Err(message) => {
            eprintln!("{message}");
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    };
    match bake_queries(&plan.queries, plan.edns).and_then(|queries| drive(&plan, &queries)) {
        Ok(tally) => report(&tally),
        Err(message) => {
            eprintln!("{message}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/root.rs"]
mod tests;
