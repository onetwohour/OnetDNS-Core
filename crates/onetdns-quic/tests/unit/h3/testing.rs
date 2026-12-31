use crate::conn::Connection;
use crate::h3::control::UNI_CONTROL;
use crate::h3::frames::frame_header;
use crate::h3::message::decode;
use crate::h3::{
    encode_frame, H3Client, H3Connection, FRAME_DATA, FRAME_HEADERS, FRAME_SETTINGS,
    PEER_UNI_STREAMS,
};
use crate::params::TransportParams;
use crate::{qpack, varint};
use onetdns_http2::Fields;

pub(super) fn message(frames: &[(u64, &[u8])]) -> Vec<u8> {
    let mut stream = Vec::new();
    for (frame_type, payload) in frames {
        encode_frame(&mut stream, *frame_type, payload);
    }
    stream
}

pub(super) fn frames_in(mut stream: &[u8]) -> Vec<(u64, &[u8])> {
    let mut frames = Vec::new();
    while let Some((frame_type, len, start)) = frame_header(stream) {
        let (frame, rest) = stream.split_at(start + len as usize);
        frames.push((frame_type, &frame[start..]));
        stream = rest;
    }
    assert!(stream.is_empty(), "온전하지 않은 프레임이 남았습니다");
    frames
}

pub(super) fn fresh(body: &[u8]) -> onetdns_http2::HttpResponse {
    onetdns_http2::HttpResponse::Body {
        body: body.to_vec(),
        age: 0,
    }
}

pub(super) fn fields_of(section: &[u8]) -> Fields {
    let mut fields = Fields::default();
    decode(section, |line| fields.push(line.name, line.value)).unwrap();
    fields
}

pub(super) fn encoded_headers(headers: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut section = Vec::new();
    qpack::encode_field_section(&mut section, headers.iter().copied());
    section
}

pub(super) fn h3_params() -> TransportParams {
    TransportParams {
        initial_max_streams_uni: PEER_UNI_STREAMS,
        ..TransportParams::server_defaults()
    }
}

pub(super) fn h3_pair_with(
    resumption: Option<onetdns_tls::ServerResumption>,
    session: Option<onetdns_tls::TlsSession>,
) -> (H3Client, H3Connection) {
    h3_pair_with_server_tp(resumption, session, h3_params())
}

pub(super) fn h3_pair_with_server_tp(
    resumption: Option<onetdns_tls::ServerResumption>,
    session: Option<onetdns_tls::TlsSession>,
    server_tp: TransportParams,
) -> (H3Client, H3Connection) {
    let ck = rcgen::generate_simple_self_signed(vec!["dns.example".to_string()]).unwrap();
    let key = ck.key_pair.serialize_der();
    let identity = onetdns_tls::Identity::from_pkcs8(vec![ck.cert.der().to_vec()], &key);
    let scfg = onetdns_tls::ServerConfig {
        resumption,
        ..onetdns_tls::ServerConfig::new(identity.unwrap()).with_alpn(vec![b"h3".to_vec()])
    };
    let ccfg = onetdns_tls::ClientConfig {
        server_name: "dns.example".to_string(),
        roots: None,
        insecure_verifier: Some(
            onetdns_tls::InsecureVerifier::dangerously_disable_certificate_verification(),
        ),
        alpn: vec![b"h3".to_vec()],

        enable_early_data: session.is_some(),
        session,
        ..Default::default()
    };
    let server = H3Connection::new(Connection::new_server(
        std::sync::Arc::new(scfg),
        b"SRV0",
        server_tp,
    ));
    let client =
        H3Client::new(Connection::new_client(ccfg, b"DCID0000", b"CLI0", h3_params()).unwrap());
    (client, server)
}

pub(super) fn h3_pair() -> (H3Client, H3Connection) {
    h3_pair_with(None, None)
}

pub(super) fn pump_h3(client: &mut H3Client, server: &mut H3Connection) -> Vec<(u64, Vec<u8>)> {
    let mut requests = Vec::new();
    for _ in 0..30 {
        let mut moved = false;
        while let Some(dg) = client.take_datagram() {
            server.recv_copy(&dg).unwrap();
            requests.extend(server.take_requests());
            moved = true;
        }
        while let Some(dg) = server.take_datagram() {
            client.recv_copy(&dg).unwrap();
            moved = true;
        }
        if !moved {
            break;
        }
    }
    requests
}

pub(super) fn request_without_path() -> Vec<u8> {
    let mut request = Vec::new();
    encode_frame(
        &mut request,
        FRAME_HEADERS,
        &encoded_headers(&[
            (b":method", b"POST"),
            (b":scheme", b"https"),
            (b":authority", b"dns.example"),
            (b"content-type", b"application/dns-message"),
        ]),
    );
    encode_frame(&mut request, FRAME_DATA, b"\x00\x00 query");
    request
}

pub(super) fn send_second_control_stream(conn: &mut Connection) {
    let id = conn.open_uni_stream().unwrap();
    let mut data = Vec::new();
    varint::write(&mut data, UNI_CONTROL);
    encode_frame(&mut data, FRAME_SETTINGS, &[]);
    conn.send_stream(id, &data, false).unwrap();
}
