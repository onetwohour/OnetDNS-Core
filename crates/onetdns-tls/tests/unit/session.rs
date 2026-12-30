use super::*;

fn sample_state() -> ResumptionState {
    ResumptionState {
        server_name: Some("dns.example".to_string()),
        suite: 0x1301,
        psk: vec![7u8; 32],
        alpn: Some(b"doq".to_vec()),
        issued_ms: 1_700_000_000_000,
        age_add: 0xDEADBEEF,
        lifetime_secs: 7200,
        max_early_data: 0xffff_ffff,
    }
}

#[test]
fn ticket_seal_open_roundtrip() {
    let t = Ticketer::new();
    let st = sample_state();
    let ticket = t.seal(&st).unwrap();
    assert_eq!(t.open(&ticket), Some(st));
}

#[test]
fn a_ticketer_built_from_the_key_opens_the_tickets() {
    let t = Ticketer::new();
    let st = sample_state();
    let ticket = t.seal(&st).unwrap();
    assert_eq!(Ticketer::from_key(*t.key()).open(&ticket), Some(st));
}

#[test]
fn tampered_or_foreign_ticket_rejected() {
    let t = Ticketer::new();
    let mut ticket = t.seal(&sample_state()).unwrap();
    let n = ticket.len();
    ticket[n - 1] ^= 0xFF;
    assert_eq!(t.open(&ticket), None, "변조 티켓은 열리지 않아야");

    let other = Ticketer::new();
    let foreign = other.seal(&sample_state()).unwrap();
    assert_eq!(t.open(&foreign), None, "다른 STEK 티켓은 열리지 않아야");
    assert_eq!(t.open(&[0u8; 8]), None, "짧은 티켓 거부");
}

#[test]
/// AES-GCM protects nothing once a key seals twice with one nonce.
fn each_ticket_has_its_own_nonce() {
    let ticketer = Ticketer::new();
    let [first, second] = [(); 2].map(|()| ticketer.seal(&sample_state()).unwrap());
    assert_ne!(first[..12], second[..12]);
}

#[test]
fn state_alpn_none_roundtrip() {
    let t = Ticketer::from_key([9u8; 32]);
    let mut st = sample_state();
    st.alpn = None;
    let ticket = t.seal(&st).unwrap();
    assert_eq!(t.open(&ticket), Some(st));
}

#[test]
fn oversized_or_empty_length_prefixed_state_is_rejected() {
    let t = Ticketer::from_key([9u8; 32]);
    let mut st = sample_state();
    st.psk.clear();
    assert!(t.seal(&st).is_none());

    st.psk = vec![7; u8::MAX as usize + 1];
    assert!(t.seal(&st).is_none());

    st.psk = vec![7; 32];
    st.alpn = Some(Vec::new());
    assert!(t.seal(&st).is_none());

    st.alpn = Some(vec![b'a'; u8::MAX as usize + 1]);
    assert!(t.seal(&st).is_none());

    st.alpn = None;
    st.server_name = Some(String::new());
    assert!(t.seal(&st).is_none());
    st.server_name = Some("a".repeat(254));
    assert!(t.seal(&st).is_none());
    st.server_name = Some("한글.example".to_string());
    assert!(t.seal(&st).is_none());
}

#[test]
fn obfuscated_age_wraps() {
    let s = TlsSession {
        server_name: "dns.example".to_string(),
        suite: 0x1301,
        psk: vec![],
        ticket: vec![],
        lifetime_secs: 10,
        age_add: u32::MAX,
        max_early_data: 0,
        alpn: None,
        server_transport_params: vec![],
        obtained_at_ms: 1000,
    };

    assert_eq!(s.obfuscated_age(3000), 2000u32.wrapping_add(u32::MAX));
    assert!(s.is_fresh(1000 + 9_999));
    assert!(!s.is_fresh(1000 + 10_000));
}

#[test]
/// Even when the server states a longer lifetime.
fn ticket_freshness_never_exceeds_seven_days() {
    let mut session = TlsSession {
        server_name: "dns.example".to_string(),
        suite: 0x1301,
        psk: vec![1; 32],
        ticket: vec![2],
        lifetime_secs: u32::MAX,
        age_add: 0,
        max_early_data: 0,
        alpn: None,
        server_transport_params: Vec::new(),
        obtained_at_ms: 1_000,
    };
    assert!(session.is_fresh(1_000 + 604_799_000));
    assert!(!session.is_fresh(1_000 + 604_800_000));
    session.lifetime_secs = 60;
    assert!(!session.is_fresh(1_000 + 60_000));
}
