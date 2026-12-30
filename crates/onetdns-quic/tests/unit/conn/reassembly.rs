use super::*;

thread_local! {
    /// How many bytes joining pieces moved.
    pub(super) static MOVED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl CryptoIn {
    pub(crate) fn paid(&self) -> Option<usize> {
        self.share.as_ref().map(Share::held)
    }
}

#[test]
fn reassembly_deduplicates_retransmitted_future_fragment() {
    let mut reasm = Reasm::default();
    for _ in 0..3 {
        assert!(reasm.push(100, b"future".to_vec()).unwrap().is_empty());
    }
    assert_eq!(reasm.pending.len(), 1);
    assert_eq!(reasm.pending[&100].len(), 6);
}

#[test]
fn reassembly_merges_consistent_overlaps_and_delivers_once() {
    let mut reasm = Reasm::default();
    assert!(reasm.push(3, b"def".to_vec()).unwrap().is_empty());
    assert_eq!(reasm.push(0, b"abcdef".to_vec()).unwrap(), b"abcdef");
    assert!(reasm.pending.is_empty());
    assert_eq!(reasm.recv_offset, 6);
}

#[test]
fn reassembly_rejects_conflicting_overlap_without_corrupting_state() {
    let mut reasm = Reasm::default();
    assert!(reasm.push(3, b"def".to_vec()).unwrap().is_empty());
    assert_eq!(reasm.push(4, b"XX".to_vec()), Err(QuicError::Frame));
    assert_eq!(reasm.push(0, b"abc".to_vec()).unwrap(), b"abcdef");
    assert!(reasm.pending.is_empty());
}

#[test]
fn pieces_wait_however_many_there_are() {
    let total: u16 = 4096;
    let byte = |offset: u16| offset.to_le_bytes()[0] ^ offset.to_le_bytes()[1];
    let mut reasm = Reasm::default();
    for offset in (1..total).step_by(2).rev() {
        let newly = reasm.push(u64::from(offset), vec![byte(offset)]);
        assert!(newly.unwrap().is_empty());
    }
    assert_eq!(reasm.pending.len(), usize::from(total / 2));
    let mut out = Vec::new();
    for offset in (0..total).step_by(2) {
        out.extend(reasm.push(u64::from(offset), vec![byte(offset)]).unwrap());
    }
    assert_eq!(out, (0..total).map(byte).collect::<Vec<_>>());
    assert_eq!(reasm.retained_payload_bytes(), 0);
}

#[test]
fn crypto_data_waits_only_under_its_budget() {
    let budget = Arc::new(Budget::new(4096));
    let mut crypto = CryptoIn::default();
    crypto.push(100, vec![1; 50]).unwrap();
    assert!(crypto.pay(&budget));
    assert_eq!(budget.used(), crypto.retained_payload_bytes());
    crypto.push(200, vec![1; 8192]).unwrap();
    assert!(
        !crypto.pay(&budget),
        "예산을 넘는 데이터를 기다리게 했습니다"
    );
    drop(crypto);
    assert_eq!(budget.used(), 0, "버린 단계의 몫이 남았습니다");

    let mut crypto = CryptoIn::default();
    crypto.push(0, vec![1; 10]).unwrap();
    assert_eq!(crypto.take_ready(), [1; 10]);
    assert!(crypto.pay(&budget));
    assert_eq!(crypto.paid(), None, "바로 읽은 데이터에 몫을 잡았습니다");

    crypto.push(30, vec![3; 5]).unwrap();
    crypto.push(20, vec![2; 5]).unwrap();
    assert!(crypto.pay(&budget));
    crypto.push(10, vec![1; 10]).unwrap();
    assert!(crypto.pay(&budget));
    assert_eq!(budget.used(), crypto.retained_payload_bytes());
    assert_eq!(crypto.take_ready(), [[1; 10].as_slice(), &[2; 5]].concat());
    assert!(crypto.has_pending());
    assert_eq!(
        budget.used(),
        crypto.retained_payload_bytes(),
        "읽은 데이터의 몫이 남았습니다"
    );
    crypto.push(25, vec![2; 5]).unwrap();
    crypto.take_ready();
    assert_eq!(budget.used(), 0, "TLS 가 읽은 데이터의 몫이 남았습니다");
    assert_eq!(crypto.paid(), None);

    assert_eq!(
        crypto.push(varint::MAX, vec![0]),
        Err(QuicError::CryptoBufferExceeded)
    );
}

#[test]
/// Data sent backwards, one byte at a time or two at a time with the second filling the hole
/// before the piece after it, joins the longest piece it touches, which keeps its bytes.
fn data_sent_backwards_moves_each_byte_once() {
    let total: u16 = 4096;
    let byte = |offset: u16| offset.to_le_bytes()[0];
    let one_at_a_time: Vec<u16> = (1..total).rev().collect();
    let filling_holes: Vec<u16> = std::iter::once(total - 1)
        .chain(
            (1..total - 1)
                .step_by(2)
                .rev()
                .flat_map(|odd| [odd, odd + 1]),
        )
        .collect();
    for order in [one_at_a_time, filling_holes] {
        let mut reasm = Reasm::default();
        MOVED.with(|moved| moved.set(0));
        for offset in order {
            let newly = reasm.push(u64::from(offset), vec![byte(offset)]);
            assert!(newly.unwrap().is_empty());
        }
        let out = reasm.push(0, vec![byte(0)]).unwrap();
        assert_eq!(out, (0..total).map(byte).collect::<Vec<_>>());
        assert_eq!(
            MOVED.with(std::cell::Cell::get),
            usize::from(total) - 1,
            "바이트마다 한 번만 옮겨야 합니다"
        );
    }
}

#[test]
/// However the data is cut, ordered and repeated, it comes out once and in order.
fn data_cut_shuffled_and_repeated_comes_out_in_order() {
    let stream: Vec<u8> = (0u16..6000)
        .map(|at| at.to_le_bytes()[0] ^ at.to_le_bytes()[1])
        .collect();
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let mut random = |bound: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state % u64::try_from(bound).unwrap()).unwrap()
    };
    let mut pieces = Vec::new();
    let mut at = 0;
    while at < stream.len() {
        let len = (1 + random(64)).min(stream.len() - at);
        pieces.push(at..at + len);
        at += len;
    }
    for _ in 0..40 {
        let from = random(stream.len());
        pieces.push(from..(from + 1 + random(200)).min(stream.len()));
    }
    for index in (1..pieces.len()).rev() {
        pieces.swap(index, random(index + 1));
    }

    let mut reasm = Reasm::default();
    let mut out = Vec::new();
    for piece in pieces {
        let offset = u64::try_from(piece.start).unwrap();
        out.extend(reasm.push(offset, stream[piece].to_vec()).unwrap());
        let walked: usize = reasm.pending.values().map(VecDeque::capacity).sum();
        assert_eq!(reasm.held, walked, "조각 용량 합계가 실제와 같아야 합니다");
    }
    assert_eq!(
        out, stream,
        "조각을 섞어 보내도 데이터는 한 번씩 순서대로 나와야 합니다"
    );
    assert!(!reasm.has_pending());
}
