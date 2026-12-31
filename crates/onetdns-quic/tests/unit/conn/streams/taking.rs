use std::collections::{HashMap, HashSet};

use super::*;

#[test]
fn a_doq_length_that_disagrees_with_the_stream_closes_the_connection() {
    for message in [
        &b"\x00"[..],
        b"\x00\x00",
        b"\x00\x05four",
        b"\x00\x05sixsix",
    ] {
        let (mut client, mut server) = established_doq_pair();
        client.send_stream(0, message, true).unwrap();
        pump(&mut client, &mut server);
        assert!(server.take_stream_requests().is_empty());
        assert!(server.is_closed());
        pump(&mut client, &mut server);
        assert_eq!(
            client.peer_close().map(|close| close.error_code),
            Some(crate::doq::PROTOCOL_ERROR),
            "{message:?}"
        );
    }
}

#[test]
fn application_reads_release_buffer_and_slide_flow_control_windows() {
    let mut tp = TransportParams::server_defaults();
    tp.initial_max_data = 4;
    let mut conn = Connection::new_server(server_cfg(vec![b"h3".to_vec()]), b"SERVERID", tp);
    conn.read_streams_as_they_arrive();

    conn.on_stream(0, 0, false, b"ab".to_vec()).unwrap();
    assert_eq!(conn.recv_window.untaken, 2);

    assert_eq!(conn.take_readable(), vec![(0, b"ab".to_vec(), false)]);
    assert_eq!(conn.recv_window.untaken, 0);
    assert_eq!(
        conn.recv_window.limit, 4,
        "서버가 꺼낸 데이터만큼 연결 한도를 올렸습니다"
    );
    conn.allow_peer_data(4);
    assert_eq!(conn.recv_window.limit, 6);

    conn.on_stream(0, 2, false, b"cdef".to_vec()).unwrap();
    assert_eq!(conn.take_readable(), vec![(0, b"cdef".to_vec(), false)]);
    assert_eq!(conn.recv_window.untaken, 0);
    conn.allow_peer_data(4);
    assert_eq!(conn.recv_window.limit, 10);
}

#[test]
fn reset_after_application_read_releases_only_unconsumed_credit() {
    let mut tp = TransportParams::server_defaults();
    tp.initial_max_data = 4;
    let mut conn = Connection::new_server(server_cfg(vec![b"h3".to_vec()]), b"SERVERID", tp);
    conn.read_streams_as_they_arrive();

    conn.on_stream(0, 0, false, b"ab".to_vec()).unwrap();
    conn.take_readable();
    conn.allow_peer_data(4);
    assert_eq!(conn.recv_window.limit, 6);

    conn.on_reset_stream(0, 0x10, 5).unwrap();
    conn.allow_peer_data(4);
    assert_eq!(conn.recv_window.limit, 9);
    assert_eq!(conn.recv_window.untaken, 0);
    assert_eq!(conn.take_resets(), vec![(0, 0x10)]);
}

#[test]
fn a_stream_that_comes_in_one_frame_keeps_no_state() {
    let mut conn = keyed_server();
    conn.on_stream(0, 0, true, b"\x00\x03dns".to_vec()).unwrap();
    assert_eq!(conn.streams.held(), 0);
    assert_eq!(conn.take_stream_requests(), [(0, b"dns".to_vec())]);
}

#[test]
fn an_end_that_comes_alone_is_handed_on() {
    let mut conn = keyed_server();
    conn.read_streams_as_they_arrive();
    conn.on_stream(0, 0, false, b"data".to_vec()).unwrap();
    conn.on_stream(0, 4, true, Vec::new()).unwrap();
    assert_eq!(
        conn.take_readable(),
        [(0, b"data".to_vec(), false), (0, Vec::new(), true)]
    );
    assert!(conn.streams.is_empty() && conn.ended_recv.contains(0));
}

#[test]
fn data_not_taken_keeps_its_place_in_the_window() {
    let mut window = RecvWindow::new(100);
    window.receive(60).unwrap();
    assert_eq!(window.raise(100), None);
    window.untaken = 0;
    assert_eq!(window.raise(100), Some(160));
}

fn client_with_window(window: u64) -> Connection {
    let mut tp = TransportParams::client_defaults();
    tp.initial_max_data = window;
    let config = client_cfg(vec![b"doq".to_vec()]);
    Connection::new_client(config, b"INITDCID", b"CLIENTID", tp).unwrap()
}

#[test]
fn a_client_gets_the_window_of_a_stopped_stream_back() {
    let mut client = client_with_window(8);
    client.read_streams_as_they_arrive();
    client.send_dns_message(0, b"query").unwrap();
    client.peer_max_streams_bidi = 1;
    client.on_stream(0, 1, false, b"bcdef".to_vec()).unwrap();
    client.stop_sending(0, 0x0100);
    assert_eq!(client.recv_window.limit, 6 + 8);
    client.on_stream(0, 6, false, b"ghijkl".to_vec()).unwrap();
    assert_eq!(client.recv_window.limit, 12 + 8);
}

#[test]
fn a_client_gets_the_window_of_a_reset_stream_back() {
    let mut client = client_with_window(8);
    client.send_dns_message(0, b"query").unwrap();
    client
        .on_stream(0, 0, false, b"\x00\x09abc".to_vec())
        .unwrap();
    client.on_reset_stream(0, 0, 8).unwrap();
    assert_eq!(client.recv_window.limit, 8 + 8);
}

#[test]
fn a_client_keeps_its_first_window_as_it_takes_data() {
    let raised = |conn: &Connection| -> Vec<u64> {
        conn.out_limits
            .iter()
            .filter_map(|frame| match frame {
                OutFrame::Frame(Frame::MaxData(max)) => Some(*max),
                _ => None,
            })
            .collect()
    };
    for whole in [true, false] {
        let mut client = client_with_window(8);
        if !whole {
            client.read_streams_as_they_arrive();
        }
        let taken = |conn: &mut Connection| -> Vec<u64> {
            if whole {
                conn.take_stream_requests()
                    .into_iter()
                    .map(|(id, _)| id)
                    .collect()
            } else {
                conn.take_readable()
                    .into_iter()
                    .map(|(id, ..)| id)
                    .collect()
            }
        };
        for id in [0, 4] {
            client.send_dns_message(id, b"query").unwrap();
        }

        client.on_stream(0, 0, true, b"\x00\x01a".to_vec()).unwrap();
        assert_eq!(taken(&mut client), [0]);
        assert!(
            raised(&client).is_empty(),
            "상대가 창의 절반을 쓰기 전에 한도를 올렸습니다"
        );

        client
            .on_stream(4, 0, true, b"\x00\x02ab".to_vec())
            .unwrap();
        assert!(raised(&client).is_empty(), "꺼내기 전에 한도를 올렸습니다");
        assert_eq!(taken(&mut client), [4]);
        assert_eq!(raised(&client), vec![7 + 8], "통째로 꺼냄: {whole}");
    }
}

#[test]
fn retransmitted_stream_after_application_release_is_not_delivered_twice() {
    let request = b"\x00\x03dns";
    let window = 2 * request.len() as u64;
    let mut tp = TransportParams::server_defaults();
    tp.initial_max_data = window;
    let mut conn = Connection::new_server(server_cfg(vec![b"doq".to_vec()]), b"SERVERID", tp);
    let mut payload = Vec::new();
    frame::encode(
        &mut payload,
        &Frame::Stream {
            id: 0,
            offset: 0,
            fin: true,
            data: request.to_vec(),
        },
    );

    conn.process_packet(APP, 1, &payload).unwrap();
    assert_eq!(conn.take_stream_requests(), vec![(0, b"dns".to_vec())]);
    conn.allow_peer_data(window);
    let max_data_after_release = conn.recv_window.limit;
    assert!(max_data_after_release > window);

    conn.process_packet(APP, 2, &payload).unwrap();
    assert!(conn.take_stream_requests().is_empty());
    conn.allow_peer_data(window);
    assert_eq!(conn.recv_window.limit, max_data_after_release);
}

fn walked_recv_payload(conn: &Connection) -> usize {
    let streams: usize = conn.streams.values().map(StreamRecv::held).sum();
    let arrived = conn.arrived.iter().map(|(_, data, _)| data.capacity());
    streams + arrived.sum::<usize>()
}

fn walked_untaken(conn: &Connection) -> u64 {
    let kept = |stream: &StreamRecv| {
        stream.data.as_ref().map_or(0, |data| {
            stream.highest_offset - data.asm.recv_offset + data.buf.len() as u64
        })
    };
    let streams: u64 = conn.streams.values().map(kept).sum();
    let arrived = conn.arrived.iter().map(|(_, data, _)| data.len() as u64);
    streams + arrived.sum::<u64>()
}

#[test]
fn stream_data_is_held_once_and_counted_as_held() {
    const LENGTH: usize = 18;
    let message = |stream: u64| {
        let mut message = vec![0x00, 0x10];
        message.resize(LENGTH, stream.to_le_bytes()[0]);
        message
    };
    for whole in [true, false] {
        let mut conn = Connection::new_server(
            server_cfg(vec![b"doq".to_vec()]),
            b"SERVERID",
            TransportParams::server_defaults(),
        );
        if !whole {
            conn.read_streams_as_they_arrive();
        }
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        let mut random = |bound: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state % u64::try_from(bound).unwrap()).unwrap()
        };
        let mut arrived: HashMap<u64, Vec<u8>> = HashMap::new();
        let mut delivered = HashSet::new();
        let (mut sent, mut stopped) = (HashSet::new(), HashSet::new());
        for step in 0..3000 {
            let stream = u64::try_from(step / 25 + random(8)).unwrap();
            let id = stream << 2;
            match random(40) {
                0 => conn.on_reset_stream(id, 0x10, LENGTH as u64).unwrap(),
                1..=4 if whole => {
                    for (id, query) in conn.take_stream_requests() {
                        assert!(!stopped.contains(&id), "거절한 {id} 스트림이 나왔습니다");
                        assert!(delivered.insert(id), "{id} 스트림이 두 번 나왔습니다");
                        assert_eq!(query, message(id >> 2)[2..]);
                    }
                }
                1..=4 => {
                    for (id, data, end) in conn.take_readable() {
                        assert!(!stopped.contains(&id), "거절한 {id} 스트림이 나왔습니다");
                        let so_far = arrived.entry(id).or_default();
                        so_far.extend(data);
                        if end {
                            assert!(delivered.insert(id), "{id} 스트림이 두 번 끝났습니다");
                            assert_eq!(*so_far, message(id >> 2));
                        }
                    }
                }
                5 if sent.contains(&id) => {
                    if !conn.recv_stream_ended(id) {
                        stopped.insert(id);
                    }
                    conn.stop_sending(id, 0x10);
                }
                _ => {
                    sent.insert(id);
                    let offset = random(LENGTH);
                    let end = offset + 1 + random(LENGTH - offset);
                    let piece = message(stream)[offset..end].to_vec();
                    conn.on_stream(id, offset as u64, end == LENGTH, piece)
                        .unwrap();
                }
            }
            conn.take_resets();
            assert_eq!(conn.recv_payload, walked_recv_payload(&conn));
            assert_eq!(conn.untaken_stream_bytes(), walked_untaken(&conn));
            if whole {
                assert!(conn.arrived.iter().all(|(_, _, fin)| *fin));
            } else {
                assert!(conn.streams.values().all(|stream| stream
                    .data
                    .as_ref()
                    .is_none_or(|data| data.buf.capacity() == 0)));
            }
        }
        assert!(delivered.len() > 32, "{}개만 나왔습니다", delivered.len());
        assert!(stopped.len() > 16, "{}개만 거절했습니다", stopped.len());
    }
}

#[test]
fn a_stream_asked_to_stop_only_counts_against_the_window() {
    let mut tp = TransportParams::server_defaults();
    tp.initial_max_data = 8;
    let mut conn = Connection::new_server(server_cfg(vec![b"h3".to_vec()]), b"SERVERID", tp);
    conn.read_streams_as_they_arrive();
    conn.on_stream(0, 0, false, b"ab".to_vec()).unwrap();
    conn.on_stream(0, 4, false, b"ef".to_vec()).unwrap();
    conn.stop_sending(0, 0x0100);
    conn.stop_sending(0, 0x0100);
    assert_eq!(conn.asked_to_stop(), [(0, 0x0100)]);
    assert_eq!((conn.recv_payload, conn.untaken_stream_bytes()), (2, 2));
    assert_eq!(conn.take_readable(), []);
    assert_eq!((conn.recv_payload, conn.untaken_stream_bytes()), (0, 0));

    conn.on_stream(0, 6, false, b"gh".to_vec()).unwrap();
    assert_eq!((conn.recv_payload, conn.untaken_stream_bytes()), (0, 0));
    let past = conn.on_stream(0, 8, false, b"i".to_vec());
    assert_eq!(past, Err(QuicError::FlowControl));
    conn.allow_peer_data(1);
    let cut = conn.on_stream(0, 7, true, vec![]);
    assert_eq!(cut, Err(QuicError::FinalSize));
    conn.on_stream(0, 8, true, b"i".to_vec()).unwrap();
    assert!(conn.streams.is_empty(), "끝난 스트림의 상태가 남았습니다");
    assert_eq!(conn.take_readable(), []);
}

#[test]
fn a_stream_that_came_whole_is_dropped_without_a_word() {
    let mut conn = Connection::new_server(
        server_cfg(vec![b"h3".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    conn.read_streams_as_they_arrive();
    conn.on_stream(0, 0, false, b"ab".to_vec()).unwrap();
    conn.on_stream(0, 2, true, b"cd".to_vec()).unwrap();
    conn.stop_sending(0, 0x0100);
    assert_eq!(conn.asked_to_stop(), []);
    conn.on_stream(0, 2, true, b"cd".to_vec()).unwrap();
    conn.on_reset_stream(0, 0x10, 4).unwrap();
    assert_eq!(conn.take_readable(), []);
    assert_eq!(conn.take_resets(), []);
    assert!(conn.streams.is_empty(), "끝난 스트림의 상태가 남았습니다");
}

#[test]
fn a_stream_whose_end_is_known_leaves_nothing_once_stopped() {
    let mut conn = Connection::new_server(
        server_cfg(vec![b"h3".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    conn.read_streams_as_they_arrive();
    conn.on_stream(0, 4, true, b"ef".to_vec()).unwrap();
    conn.stop_sending(0, 0x0100);
    assert_eq!(conn.asked_to_stop(), [(0, 0x0100)]);
    assert!(conn.streams.is_empty(), "끝난 스트림의 상태가 남았습니다");
    conn.on_stream(0, 0, false, b"abcd".to_vec()).unwrap();
    assert_eq!((conn.recv_payload, conn.untaken_stream_bytes()), (0, 0));
    assert_eq!(conn.take_readable(), []);
}

#[test]
fn a_reset_after_all_the_data_changes_nothing() {
    for whole in [true, false] {
        let mut conn = Connection::new_server(
            server_cfg(vec![b"doq".to_vec()]),
            b"SERVERID",
            TransportParams::server_defaults(),
        );
        if !whole {
            conn.read_streams_as_they_arrive();
        }
        conn.on_stream(0, 0, true, b"\x00\x03dns".to_vec()).unwrap();
        conn.on_stream(4, 0, false, b"\x00\x03".to_vec()).unwrap();
        conn.on_stream(4, 2, true, b"dns".to_vec()).unwrap();
        for id in [0, 4] {
            conn.on_reset_stream(id, 0x10, 5).unwrap();
        }

        let data: Vec<u8> = if whole {
            let requests = conn.take_stream_requests().into_iter();
            requests.flat_map(|(_, query)| query).collect()
        } else {
            let pieces = conn.take_readable().into_iter();
            pieces.flat_map(|(_, data, _)| data).collect()
        };
        let expected: &[u8] = if whole {
            b"dnsdns"
        } else {
            b"\x00\x03dns\x00\x03dns"
        };
        assert_eq!(data, expected);
        assert_eq!((conn.recv_payload, conn.untaken_stream_bytes()), (0, 0));
        assert!(conn.take_resets().is_empty());
        conn.send_stream(0, b"answer", true).unwrap();
    }
}

#[test]
fn a_reset_stream_hands_on_none_of_its_pieces() {
    let mut conn = keyed_server();
    conn.read_streams_as_they_arrive();
    conn.on_stream(0, 0, false, b"gone".to_vec()).unwrap();
    conn.on_stream(4, 0, false, b"kept".to_vec()).unwrap();
    conn.on_reset_stream(0, 0x10, 9).unwrap();
    assert_eq!(conn.untaken_stream_bytes(), 8);
    assert_eq!(conn.take_readable(), vec![(4, b"kept".to_vec(), false)]);
    assert_eq!((conn.recv_payload, conn.untaken_stream_bytes()), (0, 0));
    assert_eq!(conn.take_resets(), vec![(0, 0x10)]);
}

#[test]
fn reset_stream_releases_credit_once_and_reports_cancellation() {
    let final_size = 12;
    let initial_data = 2 * final_size;
    let mut tp = TransportParams::server_defaults();
    tp.initial_max_data = initial_data;
    let mut conn = Connection::new_server(server_cfg(vec![b"doq".to_vec()]), b"SERVERID", tp);
    let resets_sent = |conn: &Connection| {
        conn.out_frames_app
            .iter()
            .filter(|frame| {
                matches!(
                    frame,
                    OutFrame::Frame(Frame::ResetStream {
                        id: 0,
                        error_code: 0x10,
                        ..
                    })
                )
            })
            .count()
    };

    conn.on_stream(0, 0, false, b"partial".to_vec()).unwrap();
    conn.on_reset_stream(0, 0x10, final_size).unwrap();
    conn.allow_peer_data(initial_data);

    assert_eq!(conn.take_resets(), vec![(0, 0x10)]);
    assert_eq!(conn.recv_window.untaken, 0);
    assert_eq!(conn.recv_window.limit, initial_data + final_size);
    assert_eq!(conn.peer_retired_bidi, 1);
    assert_eq!(resets_sent(&conn), 1);

    conn.on_reset_stream(0, 0x10, final_size).unwrap();
    conn.on_stop_sending(0, 0x10).unwrap();
    conn.allow_peer_data(initial_data);
    assert!(conn.take_resets().is_empty());
    assert_eq!(conn.recv_window.limit, initial_data + final_size);
    assert_eq!(conn.peer_retired_bidi, 1);
    assert_eq!(resets_sent(&conn), 1);
    assert!(conn.on_stream(0, 0, true, b"duplicate".to_vec()).is_ok());
    assert!(conn.take_stream_requests().is_empty());
}

#[test]
fn a_closing_connection_hands_out_no_more_requests() {
    let mut conn = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    conn.on_stream(0, 0, true, b"\x00\x05four".to_vec())
        .unwrap();
    conn.on_stream(4, 0, true, b"\x00\x03dns".to_vec()).unwrap();
    assert!(conn.next_stream_request().is_none());
    assert!(conn.is_closed());
    assert!(
        conn.next_stream_request().is_none(),
        "닫는 연결이 요청을 넘겼습니다"
    );
}

#[test]
fn a_stream_is_bounded_by_the_connection_window_alone() {
    let mut tp = TransportParams::server_defaults();
    tp.initial_max_data = 1 << 20;
    let mut conn = Connection::new_server(server_cfg(vec![b"h3".to_vec()]), b"SERVERID", tp);
    conn.read_streams_as_they_arrive();
    let last = (1 << 20) - 1;
    conn.on_stream(0, last, false, vec![1]).unwrap();
    conn.on_stream(0, 0, false, vec![0; last as usize]).unwrap();
    assert_eq!(conn.untaken_stream_bytes(), 1 << 20);
    assert_eq!(
        conn.on_stream(4, 0, false, vec![0]),
        Err(QuicError::FlowControl)
    );
    assert!(
        !conn
            .out_limits
            .iter()
            .any(|frame| matches!(frame, OutFrame::Frame(Frame::MaxStreamData { .. }))),
        "스트림별 한도를 보냈습니다"
    );
}

#[test]
fn the_connection_window_stops_at_the_largest_varint() {
    let mut conn = Connection::new_server(
        server_cfg(vec![b"h3".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    conn.allow_peer_data(u64::MAX);
    assert_eq!(conn.recv_window.limit, varint::MAX);
}

#[test]
fn taken_queues_give_back_their_room_after_a_peak() {
    const STREAMS: u64 = 64;
    for whole in [true, false] {
        let mut conn = Connection::new_server(
            server_cfg(vec![b"doq".to_vec()]),
            b"SERVERID",
            TransportParams::server_defaults(),
        );
        if !whole {
            conn.read_streams_as_they_arrive();
        }
        for stream in 0..STREAMS {
            conn.on_stream(stream << 2, 0, true, b"\x00\x01a".to_vec())
                .unwrap();
            conn.on_reset_stream((STREAMS + stream) << 2, 0x10, 0)
                .unwrap();
        }
        let taken = if whole {
            conn.take_stream_requests().len()
        } else {
            conn.take_readable().len()
        };
        assert_eq!(taken as u64, STREAMS);
        assert_eq!(conn.take_resets().len() as u64, STREAMS);
        for (queue, capacity) in [
            ("arrived", conn.arrived.capacity()),
            ("reset_streams", conn.reset_streams.capacity()),
        ] {
            assert!(
                capacity <= 4 * 2,
                "{queue} 가 정점의 자리 {capacity}칸을 쥐고 있습니다"
            );
        }
    }
}
