//! The HTTP/2 client: [`H2Connection`] speaks the protocol, and [`H2Client`] runs one over a
//! blocking stream.

mod connection;

use std::io::{Read, Write};

use crate::frame::frame_type;
use crate::wire::read_frame_into;
use crate::H2Error;
pub use connection::{H2Connection, H2Response};
use connection::{Payload, KEY_CONFIGS, OBLIVIOUS, OHTTP};

/// What an opaque relayed POST carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObliviousMedia {
    /// An ObliviousDoHMessage (RFC 9230).
    Odoh,
    /// An Encapsulated Request, answered by an Encapsulated Response (RFC 9458).
    Ohttp,
}

/// HTTP/2 client for a DoH upstream, a request at a time. `S` provides the transport (TLS);
/// [`H2Connection`] does the HTTP/2.
pub struct H2Client<S> {
    stream: S,
    conn: H2Connection,
    /// The last frame read, kept so reading a response does not allocate for it.
    frame: Vec<u8>,
}

impl<S: Read + Write> H2Client<S> {
    /// Sends the preface and SETTINGS in one write.
    pub fn connect(stream: S) -> Result<Self, H2Error> {
        let mut client = H2Client {
            stream,
            conn: H2Connection::new(),
            frame: Vec::new(),
        };
        client.send()?;
        Ok(client)
    }

    pub fn stream_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    /// POSTs DNS `dns_wire` with ID 0, as [`H2Connection::query`] does. The answer comes with the
    /// seconds an HTTP cache held it.
    pub fn query(
        &mut self,
        authority: &str,
        path: &str,
        dns_wire: &[u8],
    ) -> Result<(Vec<u8>, u32), H2Error> {
        let stream = self.conn.query(authority, path, dns_wire)?;
        self.response(stream, false, |_| {})
    }

    /// Sends a PING ahead of the query for a two-stage deadline. A reused connection may be dead,
    /// and that is unknown until something is sent. A PING reply proves it alive, so `on_alive` can
    /// extend the deadline to give the upstream time to resolve; without one the connection is dead
    /// and the query gives up early.
    pub fn query_probed(
        &mut self,
        authority: &str,
        path: &str,
        dns_wire: &[u8],
        on_alive: impl FnOnce(&mut S),
    ) -> Result<(Vec<u8>, u32), H2Error> {
        self.conn.ping();
        let stream = self.conn.query(authority, path, dns_wire)?;
        self.response(stream, true, on_alive)
    }

    /// `query_probed` for an ObliviousDoHMessage or an Encapsulated Request. A non-200 status comes
    /// back as `H2Error::BadStatus` with its code, which an ODoH client acts on: 401 means a stale
    /// key.
    pub fn oblivious_probed(
        &mut self,
        authority: &str,
        path: &str,
        message: &[u8],
        media: ObliviousMedia,
        on_alive: impl FnOnce(&mut S),
    ) -> Result<Vec<u8>, H2Error> {
        let payload = match media {
            ObliviousMedia::Odoh => OBLIVIOUS,
            ObliviousMedia::Ohttp => OHTTP,
        };
        self.request(authority, path, Some(message), payload, true, on_alive)
            .map(|(body, _)| body)
    }

    /// GETs the key configurations at `path`: an Oblivious DoH target's ObliviousDoHConfigs or an
    /// Oblivious HTTP gateway's keys.
    pub fn key_configs(&mut self, authority: &str, path: &str) -> Result<Vec<u8>, H2Error> {
        self.request(authority, path, None, KEY_CONFIGS, false, |_| {})
            .map(|(body, _)| body)
    }

    /// POSTs `body`, or GETs without one, with a PING ahead of it if `probe`.
    fn request(
        &mut self,
        authority: &str,
        path: &str,
        body: Option<&[u8]>,
        payload: Payload,
        probe: bool,
        on_alive: impl FnOnce(&mut S),
    ) -> Result<(Vec<u8>, u32), H2Error> {
        if probe {
            self.conn.ping();
        }
        let stream = self.conn.request(authority, path, body, payload)?;
        self.response(stream, probe, on_alive)
    }

    /// Writes what the connection has queued. A write that fails leaves nothing to send again: the
    /// server may have taken part of a frame.
    fn send(&mut self) -> Result<(), H2Error> {
        let out = self.conn.output();
        if out.is_empty() {
            return Ok(());
        }
        let sent = self
            .stream
            .write_all(out)
            .and_then(|()| self.stream.flush());
        out.clear();
        sent.map_err(|_| H2Error::Io)
    }

    /// Reads frames until `stream`'s response ends, and runs `on_alive` once the server shows it is
    /// there: the response starts, or if `probe`, the PING sent ahead of the request is
    /// acknowledged. Answers what the server asks on the way, such as SETTINGS and PING, before
    /// each read.
    ///
    /// `H2Error::BadStatus` means the final status was not 200. Only that stream is reset, without
    /// reading the body, so the connection stays usable. The reset goes out at once, not with the
    /// next request: until it arrives the server keeps sending a body nobody reads.
    fn response(
        &mut self,
        stream: u32,
        probe: bool,
        on_alive: impl FnOnce(&mut S),
    ) -> Result<(Vec<u8>, u32), H2Error> {
        let mut on_alive = Some(on_alive);
        let mut ended = None;
        loop {
            self.send()?;
            if let Some(response) = ended {
                return answer(response);
            }
            let h = read_frame_into(&mut self.stream, &mut self.frame)?;
            let started = h.stream_id == stream
                && matches!(h.frame_type, frame_type::HEADERS | frame_type::DATA);
            self.conn.receive(h, &self.frame, |id, response| {
                if id == stream {
                    ended = Some(response);
                }
            })?;
            if started || (probe && !self.conn.awaits_ping()) {
                if let Some(alive) = on_alive.take() {
                    alive(&mut self.stream);
                }
            }
        }
    }
}

/// What the one request a blocking caller waits on comes to: the body and its age.
fn answer(response: H2Response) -> Result<(Vec<u8>, u32), H2Error> {
    match response {
        H2Response::Body { body, age } => Ok((body, age)),
        H2Response::Status(status) => Err(H2Error::BadStatus(status)),
        H2Response::Refused => Err(H2Error::Refused),
        // The connection is replaced rather than trusted after its server reset a request.
        H2Response::Reset => Err(H2Error::Protocol),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{
        error_code, flags, settings, FrameHeader, DEFAULT_MAX_FRAME, FRAME_HEADER_LEN,
    };
    use crate::hpack;
    use crate::serve_doh;
    use crate::wire::{read_frame, send_frame};
    use onetdns_core::test_sockets::{deadline_accept, deadline_connect};
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    #[test]
    fn error_page_yields_bad_status() {
        let page = b"<html>not here</html>";
        let length = page.len().to_string();
        let head = hpack::encode_response(&[
            (":status", "404"),
            ("content-type", "text/html"),
            ("content-length", length.as_str()),
        ]);
        let result = scripted_response(
            true,
            &[
                (frame_type::HEADERS, flags::END_HEADERS, 1, &head),
                (frame_type::DATA, flags::END_STREAM, 1, page),
            ],
        );
        assert!(matches!(result, Err(H2Error::BadStatus(404))), "{result:?}");
    }

    #[test]
    /// Without a cap an endless sender fills memory.
    fn response_body_is_bounded_without_content_length() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut stream = deadline_accept(&listener);
            let mut preface = [0u8; 24];
            stream.read_exact(&mut preface).unwrap();
            assert_eq!(preface, crate::frame::PREFACE);
            send_frame(&mut stream, frame_type::SETTINGS, 0, 0, &[]).unwrap();
            loop {
                let (header, _) = read_frame(&mut stream).unwrap();
                if header.stream_id == 1 && header.has_flag(flags::END_STREAM) {
                    break;
                }
            }
            let block = hpack::encode_response(&[
                (":status", "200"),
                ("content-type", "application/dns-message"),
            ]);
            send_frame(
                &mut stream,
                frame_type::HEADERS,
                flags::END_HEADERS,
                1,
                &block,
            )
            .unwrap();
            for index in 0..4 {
                let frame_flags = if index == 3 { flags::END_STREAM } else { 0 };
                if send_frame(
                    &mut stream,
                    frame_type::DATA,
                    frame_flags,
                    1,
                    &vec![0; DEFAULT_MAX_FRAME],
                )
                .is_err()
                {
                    break;
                }
            }
        });

        let tcp = deadline_connect(addr);
        let mut client = H2Client::connect(tcp).unwrap();
        let result = client.query("dns.test", "/dns-query", b"query");
        assert!(result.is_err(), "{result:?}");
        server.join().unwrap();
    }

    /// Frame type, flags, stream ID, payload.
    type ScriptedFrame<'a> = (u8, u8, u32, &'a [u8]);

    /// Exchanges one query with a server that answers the first request with `frames`, in order.
    /// `send_settings_first` sends an empty SETTINGS before the request is read.
    fn scripted_response(
        send_settings_first: bool,
        frames: &[ScriptedFrame],
    ) -> Result<Vec<u8>, H2Error> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let frames: Vec<(u8, u8, u32, Vec<u8>)> = frames
            .iter()
            .map(|&(kind, frame_flags, stream_id, payload)| {
                (kind, frame_flags, stream_id, payload.to_vec())
            })
            .collect();
        let server = thread::spawn(move || {
            let mut stream = deadline_accept(&listener);
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .unwrap();
            let mut preface = [0u8; 24];
            stream.read_exact(&mut preface).unwrap();
            assert_eq!(preface, crate::frame::PREFACE);
            if send_settings_first {
                send_frame(&mut stream, frame_type::SETTINGS, 0, 0, &[]).unwrap();
            }
            read_request(&mut stream, 1);
            for (kind, frame_flags, stream_id, payload) in &frames {
                // The client may fail on an earlier frame and close, so a failed send does not
                // matter.
                let _ = send_frame(&mut stream, *kind, *frame_flags, *stream_id, payload);
            }
            let mut byte = [0u8; 1];
            while stream.read(&mut byte).is_ok_and(|read| read != 0) {}
        });

        let tcp = deadline_connect(addr);
        tcp.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let mut client = H2Client::connect(tcp).unwrap();
        let result = client
            .query("dns.test", "/dns-query", b"query")
            .map(|(body, _)| body);
        drop(client);
        server.join().unwrap();
        result
    }

    /// Server side with the preface checked and an empty SETTINGS sent.
    fn accept_client(listener: &TcpListener) -> TcpStream {
        let mut stream = deadline_accept(listener);
        let mut preface = [0u8; 24];
        stream.read_exact(&mut preface).unwrap();
        assert_eq!(preface, crate::frame::PREFACE);
        send_frame(&mut stream, frame_type::SETTINGS, 0, 0, &[]).unwrap();
        stream
    }

    /// Reads until the request stream ends; returns the frames of other streams seen meanwhile.
    fn read_request(stream: &mut TcpStream, sid: u32) -> Vec<(FrameHeader, Vec<u8>)> {
        let mut others = Vec::new();
        loop {
            let (header, payload) = read_frame(stream).unwrap();
            if header.stream_id != sid {
                others.push((header, payload));
            } else if header.has_flag(flags::END_STREAM) {
                return others;
            }
        }
    }

    fn send_headers(stream: &mut TcpStream, sid: u32, block: &[u8], end_stream: bool) {
        let frame_flags = if end_stream {
            flags::END_HEADERS | flags::END_STREAM
        } else {
            flags::END_HEADERS
        };
        send_frame(stream, frame_type::HEADERS, frame_flags, sid, block).unwrap();
    }

    #[test]
    fn first_peer_frame_must_be_non_ack_settings() {
        assert!(matches!(
            scripted_response(false, &[(frame_type::PING, 0, 0, &[0; 8])]),
            Err(H2Error::Protocol)
        ));
        assert!(matches!(
            scripted_response(false, &[(frame_type::SETTINGS, flags::ACK, 0, &[])]),
            Err(H2Error::Protocol)
        ));
    }

    #[test]
    fn malformed_control_frames_are_rejected() {
        let malformed: &[(u8, u8, u32, &[u8])] = &[
            (frame_type::SETTINGS, 0, 1, &[]),
            (frame_type::SETTINGS, flags::ACK, 0, &[0]),
            (frame_type::SETTINGS, 0, 0, &[0, 2, 0, 0, 0, 1]),
            (frame_type::PING, 0, 0, &[0; 7]),
            (frame_type::GOAWAY, 0, 1, &[0; 8]),
            (frame_type::RST_STREAM, 0, 0, &[0; 4]),
            (frame_type::PRIORITY, 0, 0, &[0; 5]),
            (frame_type::WINDOW_UPDATE, 0, 0, &[0; 4]),
        ];
        for &frame in malformed {
            assert!(matches!(
                scripted_response(true, &[frame]),
                Err(H2Error::Protocol)
            ));
        }
    }

    #[test]
    /// A response is any number of interim responses, the final response, the body, and an optional
    /// trailer section. Rejecting them would turn a compliant answer into a protocol error and drop
    /// the connection.
    fn interim_responses_and_trailers_are_accepted() {
        let continue_head = hpack::encode_response(&[(":status", "100")]);
        let early_hints =
            hpack::encode_response(&[(":status", "103"), ("link", "</dns>; rel=preload")]);
        let head = hpack::encode_response(&[
            (":status", "200"),
            ("content-type", "application/dns-message"),
            ("content-length", "6"),
        ]);
        let trailer = hpack::encode_response(&[("x-checksum", "abc")]);
        let result = scripted_response(
            true,
            &[
                (frame_type::HEADERS, flags::END_HEADERS, 1, &continue_head),
                (frame_type::HEADERS, flags::END_HEADERS, 1, &early_hints),
                (frame_type::HEADERS, flags::END_HEADERS, 1, &head),
                (frame_type::DATA, 0, 1, b"answer"),
                (
                    frame_type::HEADERS,
                    flags::END_HEADERS | flags::END_STREAM,
                    1,
                    &trailer,
                ),
            ],
        );
        assert!(
            matches!(&result, Ok(body) if body == b"answer"),
            "중간 응답과 트레일러가 붙은 응답을 받지 못했습니다: {result:?}"
        );
    }

    #[test]
    /// HTTP/2 has no 101. Interim responses cannot end the stream or follow body data. Trailers
    /// must end the stream and carry no pseudo-headers or connection-specific fields. A response
    /// ending in trailers must still match the announced body length.
    fn interim_and_trailer_violations_are_rejected() {
        const MORE: u8 = flags::END_HEADERS;
        const END: u8 = flags::END_HEADERS | flags::END_STREAM;
        let headers = frame_type::HEADERS;
        let data = frame_type::DATA;
        let interim = hpack::encode_response(&[(":status", "103")]);
        let switching = hpack::encode_response(&[(":status", "101")]);
        let head = hpack::encode_response(&[
            (":status", "200"),
            ("content-type", "application/dns-message"),
        ]);
        let longer_head = hpack::encode_response(&[
            (":status", "200"),
            ("content-type", "application/dns-message"),
            ("content-length", "7"),
        ]);
        let trailer = hpack::encode_response(&[("x-checksum", "abc")]);
        let pseudo_trailer = hpack::encode_response(&[(":status", "200")]);
        let connection_trailer = hpack::encode_response(&[("connection", "close")]);
        let te_trailer = hpack::encode_response(&[("te", "trailers")]);
        let with_trailer = |head: &[u8], trailer: &[u8], trailer_flags: u8| {
            vec![
                (headers, MORE, 1, head.to_vec()),
                (data, 0, 1, b"answer".to_vec()),
                (headers, trailer_flags, 1, trailer.to_vec()),
            ]
        };
        let cases = [
            (
                "101 응답",
                vec![
                    (headers, MORE, 1, switching),
                    (headers, MORE, 1, head.clone()),
                    (data, flags::END_STREAM, 1, b"answer".to_vec()),
                ],
            ),
            (
                "스트림을 끝낸 중간 응답",
                vec![(headers, END, 1, interim.clone())],
            ),
            (
                "최종 응답 없이 중간 응답 뒤에 온 본문",
                vec![
                    (headers, MORE, 1, interim),
                    (data, flags::END_STREAM, 1, b"answer".to_vec()),
                ],
            ),
            (
                "스트림을 끝내지 않은 트레일러",
                with_trailer(&head, &trailer, MORE),
            ),
            (
                "의사 헤더를 실은 트레일러",
                with_trailer(&head, &pseudo_trailer, END),
            ),
            (
                "연결 전용 필드를 실은 트레일러",
                with_trailer(&head, &connection_trailer, END),
            ),
            ("TE 를 실은 트레일러", with_trailer(&head, &te_trailer, END)),
            (
                "알린 길이보다 짧은 본문",
                with_trailer(&longer_head, &trailer, END),
            ),
        ];
        for (case, frames) in cases {
            let frames: Vec<ScriptedFrame> = frames
                .iter()
                .map(|(kind, frame_flags, stream_id, payload)| {
                    (*kind, *frame_flags, *stream_id, payload.as_slice())
                })
                .collect();
            let result = scripted_response(true, &frames);
            assert!(
                matches!(result, Err(H2Error::Protocol)),
                "{case}: {result:?}"
            );
        }
    }

    #[test]
    /// The client resets an error response's stream with CANCEL without reading the body. The body
    /// and trailers the server sent before seeing the reset arrive while the next query is read.
    /// The body is dropped but its connection window is returned; the trailers are dropped but
    /// still decoded, because the server refers by index to fields it added to the HPACK dynamic
    /// table.
    fn error_status_cancels_only_that_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let page = vec![b'x'; 3000];
        let page_len = page.len();
        let server = thread::spawn(move || {
            let mut stream = accept_client(&listener);
            read_request(&mut stream, 1);
            let error_head =
                hpack::encode_response(&[(":status", "404"), ("content-type", "text/html")]);
            send_headers(&mut stream, 1, &error_head, false);
            send_frame(&mut stream, frame_type::DATA, 0, 1, &page).unwrap();
            // Trailer with a new-name literal added to the dynamic table, as entry 62.
            let mut trailer = vec![0x40, 9];
            trailer.extend_from_slice(b"x-trailer");
            trailer.extend_from_slice(&[1, b't']);
            send_headers(&mut stream, 1, &trailer, true);

            let mut received = read_request(&mut stream, 3);
            let mut head = hpack::encode_response(&[
                (":status", "200"),
                ("content-type", "application/dns-message"),
            ]);
            head.push(0x80 | 62);
            send_headers(&mut stream, 3, &head, false);
            send_frame(
                &mut stream,
                frame_type::DATA,
                flags::END_STREAM,
                3,
                b"answer",
            )
            .unwrap();
            while let Ok(frame) = read_frame(&mut stream) {
                received.push(frame);
            }
            received
        });

        let mut client = H2Client::connect(deadline_connect(addr)).unwrap();
        let first = client.query("dns.test", "/dns-query", b"one");
        assert!(matches!(first, Err(H2Error::BadStatus(_))), "{first:?}");
        let second = client.query("dns.test", "/dns-query", b"two");
        assert!(
            matches!(&second, Ok((body, _)) if body == b"answer"),
            "오류 상태를 받은 연결로 다음 질의를 주고받지 못했습니다: {second:?}"
        );
        drop(client);

        let received = server.join().unwrap();
        assert!(
            received.iter().any(|(header, payload)| {
                header.frame_type == frame_type::RST_STREAM
                    && header.stream_id == 1
                    && payload[..] == crate::frame::error_code::CANCEL.to_be_bytes()
            }),
            "오류 응답의 스트림을 CANCEL 로 끊지 않았습니다"
        );
        let returned: usize = received
            .iter()
            .filter(|(header, _)| {
                header.frame_type == frame_type::WINDOW_UPDATE && header.stream_id == 0
            })
            .map(|(_, payload)| u32::from_be_bytes(payload[..4].try_into().unwrap()) as usize)
            .sum();
        assert_eq!(
            returned, page_len,
            "버린 본문만큼 연결 윈도우를 돌려주지 않았습니다"
        );
    }

    #[test]
    /// A stream both sides ended with END_STREAM is closed, and RFC 9113 allows no frame but
    /// PRIORITY on a closed stream.
    fn ended_error_response_is_not_reset() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut stream = accept_client(&listener);
            let mut received = read_request(&mut stream, 1);
            send_headers(
                &mut stream,
                1,
                &hpack::encode_response(&[(":status", "503")]),
                true,
            );
            while let Ok(frame) = read_frame(&mut stream) {
                received.push(frame);
            }
            received
        });

        let mut client = H2Client::connect(deadline_connect(addr)).unwrap();
        let result = client.query("dns.test", "/dns-query", b"query");
        assert!(matches!(result, Err(H2Error::BadStatus(_))), "{result:?}");
        drop(client);
        let received = server.join().unwrap();
        assert!(
            !received
                .iter()
                .any(|(header, _)| header.frame_type == frame_type::RST_STREAM),
            "닫힌 스트림에 RST_STREAM 을 보냈습니다"
        );
    }

    #[test]
    /// Without replenishing, the response stalls midway.
    fn receive_window_is_replenished_across_large_responses() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut stream = deadline_accept(&listener);
            serve_doh(&mut stream, "/dns-query", |_, _| answer(vec![7; 40_000])).unwrap();
        });

        let tcp = deadline_connect(addr);
        tcp.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let mut client = H2Client::connect(tcp).unwrap();
        assert_eq!(
            client
                .query("dns.test", "/dns-query", b"one")
                .unwrap()
                .0
                .len(),
            40_000
        );
        assert_eq!(
            client
                .query("dns.test", "/dns-query", b"two")
                .unwrap()
                .0
                .len(),
            40_000
        );
        drop(client);
        server.join().unwrap();
    }

    /// Reads what the server sends from a script and keeps each write the client makes apart.
    struct Scripted {
        from_server: std::io::Cursor<Vec<u8>>,
        to_server: Vec<Vec<u8>>,
    }

    impl Read for Scripted {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.from_server.read(buf)
        }
    }

    impl Write for Scripted {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.to_server.push(buf.to_vec());
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn scripted_client(frames: &[ScriptedFrame]) -> H2Client<Scripted> {
        let mut from_server = Vec::new();
        send_frame(&mut from_server, frame_type::SETTINGS, 0, 0, &[]).unwrap();
        for &(kind, frame_flags, stream_id, payload) in frames {
            send_frame(&mut from_server, kind, frame_flags, stream_id, payload).unwrap();
        }
        H2Client::connect(Scripted {
            from_server: std::io::Cursor::new(from_server),
            to_server: Vec::new(),
        })
        .unwrap()
    }

    fn goaway(last_stream: u32) -> Vec<u8> {
        let mut payload = last_stream.to_be_bytes().to_vec();
        payload.extend_from_slice(&error_code::NO_ERROR.to_be_bytes());
        payload
    }

    /// The frames in one write, as header and payload.
    fn frames_in(mut write: &[u8]) -> Vec<(FrameHeader, &[u8])> {
        let mut frames = Vec::new();
        while let Some(header) = FrameHeader::parse(write) {
            let (frame, rest) = write.split_at(FRAME_HEADER_LEN + header.length as usize);
            frames.push((header, &frame[FRAME_HEADER_LEN..]));
            write = rest;
        }
        frames
    }

    fn frame_types(write: &[u8]) -> Vec<u8> {
        frames_in(write)
            .iter()
            .map(|(header, _)| header.frame_type)
            .collect()
    }

    #[test]
    /// Each write is a TLS record and a system call. A request leaves in one write, after the PING
    /// that probes the server, and the window update for the last DATA of an answer waits for the
    /// next request instead of taking a write of its own before the answer comes back.
    fn a_request_leaves_in_one_write_with_the_window_it_owes() {
        let head = hpack::encode_response(&[
            (":status", "200"),
            ("content-type", "application/dns-message"),
        ]);
        let mut client = scripted_client(&[
            (frame_type::HEADERS, flags::END_HEADERS, 1, &head),
            (frame_type::DATA, flags::END_STREAM, 1, b"answer"),
            (frame_type::HEADERS, flags::END_HEADERS, 3, &head),
            (frame_type::DATA, flags::END_STREAM, 3, b"answer"),
        ]);
        for _ in 0..2 {
            let answered = client.query_probed("dns.test", "/dns-query", b"query", |_| {});
            assert!(
                matches!(&answered, Ok((body, _)) if body == b"answer"),
                "{answered:?}"
            );
        }
        let writes = &client.stream_mut().to_server;
        let (preface, settings) = writes[0].split_at(crate::frame::PREFACE.len());
        assert_eq!(preface, crate::frame::PREFACE);
        assert_eq!(
            frame_types(settings),
            [frame_type::SETTINGS],
            "연결 서문과 SETTINGS 는 한 번에 나가야 합니다"
        );
        assert_eq!(
            writes[1..]
                .iter()
                .map(|w| frame_types(w))
                .collect::<Vec<_>>(),
            [
                vec![frame_type::PING, frame_type::HEADERS, frame_type::DATA],
                vec![frame_type::SETTINGS],
                vec![
                    frame_type::PING,
                    frame_type::WINDOW_UPDATE,
                    frame_type::HEADERS,
                    frame_type::DATA,
                ],
            ]
        );
        let (window, increment) = frames_in(&writes[3])[1];
        assert_eq!(
            (window.stream_id, increment),
            (0, &6u32.to_be_bytes()[..]),
            "앞 답의 본문만큼 연결 윈도우를 다음 요청과 함께 돌려줘야 합니다"
        );
    }

    #[test]
    /// Until the reset arrives the server keeps sending a body nobody reads.
    fn a_reset_does_not_wait_for_the_next_request() {
        let head = hpack::encode_response(&[(":status", "404")]);
        let mut client = scripted_client(&[(frame_type::HEADERS, flags::END_HEADERS, 1, &head)]);
        let refused = client.query("dns.test", "/dns-query", b"query");
        assert!(matches!(refused, Err(H2Error::BadStatus(_))), "{refused:?}");
        let last = client.stream_mut().to_server.last().unwrap();
        assert_eq!(frame_types(last), [frame_type::RST_STREAM]);
    }

    #[test]
    /// RFC 9113: streams up to the one a GOAWAY names are still answered, as a server shutting
    /// down gracefully first names the highest ID. Streams after it were not processed and can be
    /// sent again elsewhere. Either way the connection opens no more streams.
    fn goaway_ends_only_the_streams_after_the_one_it_names() {
        let head = hpack::encode_response(&[
            (":status", "200"),
            ("content-type", "application/dns-message"),
            ("content-length", "6"),
        ]);
        let (announced, named) = (goaway(0x7fff_ffff), goaway(1));
        let mut client = scripted_client(&[
            (frame_type::GOAWAY, 0, 0, &announced),
            (frame_type::HEADERS, flags::END_HEADERS, 1, &head),
            (frame_type::GOAWAY, 0, 0, &named),
            (frame_type::DATA, flags::END_STREAM, 1, b"answer"),
        ]);
        let answered = client.query("dns.test", "/dns-query", b"query");
        assert!(
            matches!(&answered, Ok((body, _)) if body == b"answer"),
            "GOAWAY 가 처리한다고 한 스트림의 답을 받지 못했습니다: {answered:?}"
        );
        let written = client.stream_mut().to_server.len();
        assert!(matches!(
            client.query("dns.test", "/dns-query", b"query"),
            Err(H2Error::Refused)
        ));
        assert_eq!(
            client.stream_mut().to_server.len(),
            written,
            "GOAWAY 를 받은 연결에 새 요청을 보냈습니다"
        );

        let earlier = goaway(0);
        let mut client = scripted_client(&[(frame_type::GOAWAY, 0, 0, &earlier)]);
        assert!(matches!(
            client.query("dns.test", "/dns-query", b"query"),
            Err(H2Error::Refused)
        ));
    }

    #[test]
    /// Left on, the peer fills resources this client never uses.
    fn client_preface_disables_unsupported_server_push() {
        let mut client = H2Client::connect(std::io::Cursor::new(Vec::new())).unwrap();
        let bytes = client.stream_mut().get_ref().clone();
        assert_eq!(&bytes[..crate::frame::PREFACE.len()], crate::frame::PREFACE);
        let mut frame = std::io::Cursor::new(&bytes[crate::frame::PREFACE.len()..]);
        let (header, payload) = read_frame(&mut frame).unwrap();
        assert_eq!(header.frame_type, frame_type::SETTINGS);
        assert_eq!(header.stream_id, 0);
        assert_eq!(
            payload,
            [
                0,
                settings::ENABLE_PUSH as u8,
                0,
                0,
                0,
                0,
                0,
                settings::MAX_HEADER_LIST_SIZE as u8,
                0,
                0,
                0x80,
                0,
            ]
        );
    }

    fn answer(body: Vec<u8>) -> Result<Option<crate::server::DohAnswer>, &'static str> {
        Ok(Some(crate::server::DohAnswer { body, max_age: 0 }))
    }

    #[test]
    fn doh_post_roundtrip_against_serve_doh() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut s = deadline_accept(&listener);
            serve_doh(&mut s, "/dns-query", |q, _cid| {
                let mut r = q.to_vec();
                r.reverse();
                answer(r)
            })
            .ok();
        });

        let tcp = deadline_connect(addr);
        let mut client = H2Client::connect(tcp).unwrap();

        // The server sees each query with ID 0 and sends it back reversed.
        let (r1, _) = client
            .query("dns.test", "/dns-query", &[0xAB, 0xCD, 0x01, 0x02])
            .unwrap();
        assert_eq!(r1, [0x02, 0x01, 0x00, 0x00]);
        let (r2, _) = client
            .query("dns.test", "/dns-query", &[0x11, 0x22, 0x33, 0x44, 0x55])
            .unwrap();
        assert_eq!(r2, [0x55, 0x44, 0x33, 0x00, 0x00]);

        drop(client);
        server.join().ok();
    }

    #[test]
    /// The server here works on one request at a time and holds the query until the client has
    /// heard from it, so only a PING that went ahead of the query can be answered in time.
    fn a_probe_is_answered_before_the_query_it_goes_with() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (alive, heard) = std::sync::mpsc::channel();
        let server = thread::spawn(move || {
            let mut s = deadline_accept(&listener);
            serve_doh(&mut s, "/dns-query", |q, _cid| {
                heard
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .map_err(|_| "503")?;
                answer(q.to_vec())
            })
            .ok();
        });

        let tcp = deadline_connect(addr);
        let mut client = H2Client::connect(tcp).unwrap();
        let answered = client.query_probed("dns.test", "/dns-query", b"query", |_| {
            alive.send(()).unwrap();
        });
        assert!(
            matches!(&answered, Ok((body, _)) if body == b"\0\0ery"),
            "{answered:?}"
        );
        drop(client);
        server.join().ok();
    }

    #[test]
    fn doh_bad_path_yields_bad_status() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut s = deadline_accept(&listener);
            serve_doh(&mut s, "/dns-query", |q, _cid| answer(q.to_vec())).ok();
        });

        let tcp = deadline_connect(addr);
        let mut client = H2Client::connect(tcp).unwrap();
        let q = vec![0x00, 0x01, 0x02, 0x03];
        let res = client.query("dns.test", "/wrong-path", &q);
        assert!(matches!(res, Err(H2Error::BadStatus(_))));
        drop(client);
        server.join().ok();
    }

    #[test]
    fn doh_large_body_chunked() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut s = deadline_accept(&listener);

            serve_doh(&mut s, "/dns-query", |q, _cid| {
                answer((q.len() as u32).to_be_bytes().to_vec())
            })
            .ok();
        });

        let tcp = deadline_connect(addr);
        let mut client = H2Client::connect(tcp).unwrap();
        let big = vec![0x5A; DEFAULT_MAX_FRAME * 2 + 7];
        let (r, _) = client.query("dns.test", "/dns-query", &big).unwrap();
        assert_eq!(r, (big.len() as u32).to_be_bytes().to_vec());
        drop(client);
        server.join().ok();
    }
}
