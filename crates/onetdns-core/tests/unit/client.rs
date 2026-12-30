use super::*;

#[test]
fn a_client_id_has_one_spelling() {
    for (written, canonical) in [
        ("AA-BB-CC-DD-EE-0F", "aa:bb:cc:dd:ee:0f"),
        (" aa:BB:cc:DD:ee:0F ", "aa:bb:cc:dd:ee:0f"),
        ("MTLS:04AB", "mtls:04ab"),
        (" Laptop-1\t", "laptop-1"),
    ] {
        assert_eq!(canonical_client_id(written), canonical, "{written:?}");
    }
    let neighbor = ClientId::Neighbor(MacText::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f]));
    assert_eq!(
        canonical_client_id(&neighbor),
        &*neighbor,
        "이웃 표가 주는 ID 는 이미 표준 표기여야 합니다"
    );
}

#[test]
fn client_ids_match_a_query_however_the_ids_were_written() {
    // In descending order, so only a sorted set finds them all.
    let ids: ClientIds = ["TV", "mtls:04AB", "Laptop", "laptop", "AA-BB-CC-DD-EE-0F"]
        .into_iter()
        .collect();
    let client = |client_id| ClientInfo {
        source_ip: "192.0.2.1".parse().unwrap(),
        client_id,
        transport: Transport::DoT,
        authenticated: false,
    };
    for id in [
        ClientId::Certificate("tv"),
        ClientId::Certificate("mtls:04ab"),
        ClientId::Certificate("laptop"),
        ClientId::Neighbor(MacText::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f])),
        ClientId::Lease(MacText::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f])),
    ] {
        assert!(ids.matches(&client(Some(id))), "{id:?}");
    }
    for other in [Some(ClientId::Certificate("kids")), None] {
        assert!(
            !ids.matches(&client(other)),
            "목록에 없는 ID 나 ID 가 없는 질의는 맞지 않아야 합니다: {other:?}"
        );
    }
}

#[test]
fn a_client_index_finds_the_first_entry_a_client_matches() {
    let nets =
        |list: &[&str]| -> Vec<IpNet> { list.iter().map(|net| net.parse().unwrap()).collect() };
    let entries = [
        (nets(&["192.0.2.0/24"]), vec!["Kids"]),
        (nets(&["192.0.2.7/32"]), vec!["TV", "kids"]),
        (nets(&[]), vec!["AA-BB-CC-DD-EE-0F"]),
        (nets(&["198.51.100.0/24"]), vec![]),
    ];
    let index = ClientIndex::new(entries.iter().map(|(nets, ids)| (nets.as_slice(), ids)));
    let first = |source: &str, client_id| {
        index.first(&ClientInfo {
            source_ip: source.parse().unwrap(),
            client_id,
            transport: Transport::DoT,
            authenticated: false,
        })
    };
    assert_eq!(
        first("192.0.2.7", None),
        Some(0),
        "접두사가 더 긴 네트워크가 뒤에 있어도 앞 항목이 이겨야 합니다"
    );
    assert_eq!(
        first("198.51.100.1", Some(ClientId::Certificate("tv"))),
        Some(1),
        "주소로 맞는 뒤 항목보다 ID 로 맞는 앞 항목이 이겨야 합니다"
    );
    assert_eq!(
        first("203.0.113.1", Some(ClientId::Certificate("kids"))),
        Some(0),
        "여러 항목이 적은 ID 는 그 가운데 앞 항목으로 찾아야 합니다"
    );
    assert_eq!(
        first(
            "203.0.113.1",
            Some(ClientId::Neighbor(MacText::new([
                0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f
            ])))
        ),
        Some(2),
        "하이픈으로 적은 MAC 도 이웃 표가 주는 주소로 찾아야 합니다"
    );
    assert_eq!(first("198.51.100.1", None), Some(3));
    let matched = |source: &str, client_id| {
        index.matched(&ClientInfo {
            source_ip: source.parse().unwrap(),
            client_id,
            transport: Transport::DoT,
            authenticated: false,
        })
    };
    assert_eq!(
        matched("192.0.2.7", Some(ClientId::Certificate("kids"))),
        Some((0, ClientSource::Certificate)),
        "주소와 ID 가 같은 항목에 맞으면 ID 로 맞았다고 해야 합니다"
    );
    assert_eq!(
        matched("192.0.2.7", Some(ClientId::Certificate("tv"))),
        Some((0, ClientSource::Address)),
        "ID 가 뒤 항목에 맞으면 앞 항목에 맞은 주소를 출처로 해야 합니다"
    );
    assert_eq!(
        matched(
            "203.0.113.1",
            Some(ClientId::Lease(MacText::new([
                0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f
            ])))
        ),
        Some((2, ClientSource::Lease)),
        "임대에서 찾은 MAC 은 임대를 출처로 해야 합니다"
    );
    assert_eq!(
        first("203.0.113.1", Some(ClientId::Certificate("laptop"))),
        None,
        "주소와 ID 가 모두 목록에 없으면 찾지 않아야 합니다"
    );
}

#[test]
fn every_source_reads_back_from_its_code_and_name() {
    for source in ClientSource::ALL {
        assert_eq!(
            (
                ClientSource::from_code(source.code()),
                ClientSource::from_name(source.name())
            ),
            (Some(source), Some(source)),
            "출처마다 코드와 이름이 달라야 질의 로그가 다른 출처로 읽히지 않습니다"
        );
    }
}

#[test]
fn only_a_client_without_a_borrowed_id_outlives_its_query() {
    let anonymous = ClientInfo {
        source_ip: "192.0.2.1".parse().unwrap(),
        client_id: None,
        transport: Transport::DoT,
        authenticated: true,
    };
    let device = ClientInfo {
        client_id: Some(ClientId::Neighbor(MacText::new([
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f,
        ]))),
        ..anonymous
    };
    let leased = ClientInfo {
        client_id: Some(ClientId::Lease(MacText::new([
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f,
        ]))),
        ..anonymous
    };
    let relayed = ClientInfo {
        client_id: Some(ClientId::Relay(MacText::new([
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f,
        ]))),
        ..anonymous
    };
    for client in [anonymous, device, leased, relayed] {
        let kept = client
            .detached()
            .expect("빌린 ID 가 없는 클라이언트는 질의 뒤까지 둘 수 있어야 합니다");
        assert_eq!(
            (
                kept.source_ip,
                kept.client_id.as_deref(),
                kept.client_id.map(|id| id.source()),
                kept.transport,
                kept.authenticated
            ),
            (
                client.source_ip,
                client.client_id.as_deref(),
                client.client_id.map(|id| id.source()),
                client.transport,
                client.authenticated
            ),
            "질의 뒤까지 둘 클라이언트는 원래 값을 그대로 가져야 합니다"
        );
    }
    let named = ClientInfo {
        client_id: Some(ClientId::Certificate("laptop")),
        ..anonymous
    };
    assert!(
        named.detached().is_none(),
        "연결에서 빌린 ID 는 질의 뒤까지 둘 수 없어야 합니다"
    );
}
