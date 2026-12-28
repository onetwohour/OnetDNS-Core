use super::*;
use crate::resolver::PendingJobs;
use onetdns_core::test_scratch::ScratchDir;
use onetdns_dnssec::sign::ZoneSigner;
use onetdns_proto::{DnsClass, RData, RecordType};

fn signed_set(keys: &[Dnskey], signer: &ZoneSigner, now: u64) -> (Vec<Record>, Vec<Rrsig>) {
    let root = Name::root();
    let mut records: Vec<Record> = keys
        .iter()
        .map(|key| Record {
            name: root.clone(),
            rtype: RecordType::DNSKEY,
            class: DnsClass::IN,
            ttl: 3600,
            rdata: RData::Unknown(48, key.rdata_bytes()),
        })
        .collect();
    records.push(signer.sign_rrset(&records, now).expect("sign"));
    extract_dnskey_rrset(&records, &root)
}

fn job(dir: &ScratchDir, state: AnchorManager) -> Rfc5011 {
    Rfc5011 {
        file: dir.join("anchors.txt"),
        anchors: Arc::new(SnapshotCell::new(Arc::new(state.active_ds()))),
        state: Some(state),
        fetcher: onetdns_recurse::Recursor::new(vec![], std::time::Duration::from_millis(50)),
    }
}

#[test]
fn configured_trust_anchor_loads_synchronously_and_fails_closed() {
    let dir = ScratchDir::new();
    let root = Name::root();
    let signer = ZoneSigner::generate(root.clone(), [73; 32]);
    let manager = AnchorManager::bootstrap(root, vec![signer.dnskey()], 0);
    let path = dir.join("static-anchor-test.txt");
    std::fs::write(&path, manager.serialize()).expect("write anchor state");

    let loaded = read_anchor_file(&path).expect("load anchor state");
    assert_eq!(loaded.anchors, manager.active_ds());
    assert!(loaded.state.is_some());

    let child = Name::from_str("child.example").unwrap();
    let child_signer = ZoneSigner::generate(child.clone(), [74; 32]);
    let child_manager = AnchorManager::bootstrap(child, vec![child_signer.dnskey()], 0);
    std::fs::write(&path, child_manager.serialize()).expect("write child anchor state");
    assert!(read_anchor_file(&path).is_err());

    std::fs::write(&path, "damaged anchor state").expect("damage anchor state");
    assert!(read_anchor_file(&path).is_err());
}

#[test]
fn trust_anchor_file_takes_root_ds_and_dnskey_records() {
    let dir = ScratchDir::new();
    use onetdns_dnssec::tsig::b64_encode;
    let root = Name::root();
    let path = dir.join("record-anchor-test.txt");
    let load = |text: String| {
        std::fs::write(&path, text).expect("write anchor file");
        read_anchor_file(&path).map(|file| file.anchors)
    };
    let ds_line = |owner: &str, ds: &Ds| {
        format!(
            "{owner} IN DS {} {} {} {}\n",
            ds.key_tag,
            ds.algorithm,
            ds.digest_type,
            onetdns_core::to_hex(&ds.digest).to_uppercase()
        )
    };

    let builtin = onetdns_dnssec::anchor::root_trust_anchors();
    let text: String = builtin.iter().map(|ds| ds_line(".", ds)).collect();
    assert_eq!(
        load(format!("; root anchors\n$TTL 86400\n{text}")).expect("DS 앵커"),
        builtin
    );

    let key = ZoneSigner::generate(root.clone(), [75; 32]).dnskey();
    let dnskey_line = |flags: u16| {
        format!(
            ".\t172800\tIN\tDNSKEY\t{flags} {} {} {} ;{{id = {}}} ;;state=2\n",
            key.protocol,
            key.algorithm,
            b64_encode(&key.public_key),
            key.key_tag()
        )
    };
    assert_eq!(
        load(format!(
            ";;id: . 1\n{}{}. IN A 192.0.2.1\n",
            dnskey_line(key.flags),
            dnskey_line(key.flags | 0x0080)
        ))
        .expect("DNSKEY 앵커"),
        vec![Ds::from_dnskey(&key, &root, 2).expect("DS")],
        "폐기된 키와 다른 형식의 레코드는 빠져야 합니다"
    );

    assert!(
        load(ds_line("child.example.", &builtin[0])).is_err(),
        "루트가 아닌 앵커"
    );
    let sha1 = Ds {
        digest_type: 1,
        digest: vec![0; 20],
        ..builtin[0].clone()
    };
    assert!(
        load(ds_line(".", &sha1)).is_err(),
        "쓸 수 있는 키가 없는 파일"
    );
    assert!(load(String::new()).is_err(), "빈 파일");
}

#[test]
/// Validation starts from what was saved, and the job continues from the same state: a file not
/// written yet starts from the built-in anchors, one that cannot be read stops the chain.
fn saved_anchors_are_read_once_and_fail_closed() {
    let dir = ScratchDir::new();
    let path = dir.join("saved.txt");
    assert!(read_saved_anchors(&path).expect("없는 파일").is_none());

    let signer = ZoneSigner::generate(Name::root(), [76; 32]);
    let manager = AnchorManager::bootstrap(Name::root(), vec![signer.dnskey()], 0);
    std::fs::write(&path, manager.serialize()).expect("write state");
    let saved = read_saved_anchors(&path)
        .expect("저장 상태")
        .expect("저장 상태");
    assert_eq!(saved.anchors, manager.active_ds());
    assert_eq!(
        saved.state.map(|state| state.serialize()),
        Some(manager.serialize())
    );

    std::fs::write(&path, "damaged").expect("damage state");
    assert!(
        read_saved_anchors(&path).is_err(),
        "읽을 수 없는 상태를 내장 앵커로 덮어쓸 수 있습니다"
    );
    assert!(read_saved_anchors(dir.as_ref()).is_err(), "읽기 오류");
}

#[test]
/// Seeing the same keys again saves when they were seen but leaves the anchors validation uses
/// as they are: a new copy would throw away the keys validated with them.
fn unchanged_anchors_are_not_published_again() {
    let dir = ScratchDir::new();
    let now = 1_700_000_000;
    let signer = ZoneSigner::generate(Name::root(), [77; 32]);
    let mut job = job(
        &dir,
        AnchorManager::bootstrap(Name::root(), vec![signer.dnskey()], now),
    );
    let published = job.anchors.load_full();
    let (_jobs, signals) = PendingJobs::new();

    let (keys, sigs) = signed_set(&[signer.dnskey()], &signer, now + 60);
    assert!(job.observe(&keys, &sigs, now + 60, &signals));
    assert!(
        Arc::ptr_eq(&published, &job.anchors.load_full()),
        "같은 앵커를 새로 게시했습니다"
    );
    let saved = read_anchor_file(&job.file).expect("저장한 상태");
    assert_eq!(
        saved.state.map(|state| state.serialize()),
        job.state.as_ref().map(AnchorManager::serialize)
    );
}

#[test]
/// A state without a trusted key cannot validate the next look and fails the next start, so it
/// is neither saved nor published.
fn a_set_leaving_no_trusted_key_is_not_taken_in() {
    let dir = ScratchDir::new();
    let now = 1_700_000_000;
    let old = ZoneSigner::generate(Name::root(), [78; 32]);
    let new = ZoneSigner::generate(Name::root(), [79; 32]);
    let mut job = job(
        &dir,
        AnchorManager::bootstrap(Name::root(), vec![old.dnskey()], now),
    );
    let published = job.anchors.load_full();
    let (_jobs, signals) = PendingJobs::new();

    let mut revoked = old.dnskey();
    revoked.flags |= 0x0080;
    let (keys, sigs) = signed_set(&[revoked, new.dnskey()], &old, now + 60);
    assert!(!job.observe(&keys, &sigs, now + 60, &signals));
    assert!(!job.file.exists(), "쓸 앵커가 없는 상태를 저장했습니다");
    assert!(Arc::ptr_eq(&published, &job.anchors.load_full()));
}

#[test]
/// A replaced chain's job saves nothing over what its successor saves.
fn a_stopped_job_saves_nothing() {
    let dir = ScratchDir::new();
    let now = 1_700_000_000;
    let signer = ZoneSigner::generate(Name::root(), [80; 32]);
    let mut job = job(
        &dir,
        AnchorManager::bootstrap(Name::root(), vec![signer.dnskey()], now),
    );
    let (jobs, signals) = PendingJobs::new();
    drop(jobs);

    let (keys, sigs) = signed_set(&[signer.dnskey()], &signer, now + 60);
    assert!(!job.observe(&keys, &sigs, now + 60, &signals));
    assert!(!job.file.exists(), "버린 체인의 작업이 상태를 저장했습니다");
}

#[test]
fn ta_signal_label_uses_the_configured_anchors() {
    let anchor = |key_tag| Ds {
        key_tag,
        algorithm: 13,
        digest_type: 2,
        digest: vec![0; 32],
    };
    assert_eq!(ta_signal_label(&[]), None);
    assert_eq!(
        ta_signal_label(&[anchor(0x1234), anchor(0x00ab), anchor(0x1234)]).as_deref(),
        Some("_ta-00ab-1234")
    );
    let builtin = onetdns_dnssec::anchor::root_trust_anchors();
    assert_ne!(
        ta_signal_label(&[anchor(0x1234)]),
        ta_signal_label(&builtin),
        "사용자 앵커를 쓰면 내장 앵커와 다른 신호가 나가야 한다"
    );
}
