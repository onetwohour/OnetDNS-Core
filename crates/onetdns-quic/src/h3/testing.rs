//! Client and server pairs and header sections that the tests of several modules share.

use crate::conn::Connection;
use crate::h3::control::{our_settings, QPACK_CAPACITY, UNI_CONTROL};
use crate::h3::{encode_frame, H3Client, H3Connection, FRAME_DATA, FRAME_HEADERS, FRAME_SETTINGS};
use crate::params::TransportParams;
use crate::{qpack, varint};

pub(super) fn encoded_headers(headers: &[(&[u8], &[u8])]) -> Vec<u8> {
    qpack::Encoder::new().encode_field_section(headers).0
}

/// A header section that references a table entry the decoder has not received, and the encoder
/// instructions that bring the entry. One header must be outside the static table.
pub(super) fn blocked_section(headers: &[(&[u8], &[u8])]) -> (Vec<u8>, Vec<u8>) {
    let mut encoder = qpack::Encoder::new();
    encoder.set_peer_max_capacity(QPACK_CAPACITY as usize);
    let (_, inserts) = encoder.encode_field_section(headers);
    // Fakes an acknowledgment so the encoder references an entry the decoder has not received.
    encoder.on_decoder_stream(&[0x01]).unwrap();
    let (section, _) = encoder.encode_field_section(headers);
    (section, inserts)
}

pub(super) fn h3_pair_with(
    resumption: Option<onetdns_tls::ServerResumption>,
    session: Option<onetdns_tls::TlsSession>,
) -> (H3Client, H3Connection) {
    h3_pair_with_server_tp(resumption, session, TransportParams::server_defaults())
}

pub(super) fn h3_pair_with_server_tp(
    resumption: Option<onetdns_tls::ServerResumption>,
    session: Option<onetdns_tls::TlsSession>,
    server_tp: TransportParams,
) -> (H3Client, H3Connection) {
    use p256::pkcs8::DecodePrivateKey;
    use std::sync::Arc;
    let ck = rcgen::generate_simple_self_signed(vec!["dns.example".to_string()]).unwrap();
    let cert_der = ck.cert.der().as_ref().to_vec();
    let key_der = ck.key_pair.serialize_der();
    let signing = p256::ecdsa::SigningKey::from(p256::SecretKey::from_pkcs8_der(&key_der).unwrap());
    let scfg = onetdns_tls::ServerConfig {
        cert_chain: vec![cert_der],
        sign_scheme: 0x0403,
        sign: Arc::new(move |content| {
            use p256::ecdsa::{signature::Signer, Signature};
            let sig: Signature = signing.sign(content);
            sig.to_der().as_bytes().to_vec()
        }),
        alpn: vec![b"h3".to_vec()],
        client_ca: None,
        resumption,
    };
    let ccfg = onetdns_tls::ClientConfig {
        server_name: "dns.example".to_string(),
        verify_name: true,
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
        Arc::new(scfg),
        b"SRV0".to_vec(),
        server_tp,
    ));
    let client = H3Client::new(
        Connection::new_client(
            ccfg,
            b"DCID0000".to_vec(),
            b"CLI0".to_vec(),
            TransportParams::server_defaults(),
        )
        .unwrap(),
    );
    (client, server)
}

pub(super) fn h3_pair() -> (H3Client, H3Connection) {
    h3_pair_with(None, None)
}

pub(super) fn pump_h3(client: &mut H3Client, server: &mut H3Connection) {
    for _ in 0..30 {
        let mut moved = false;
        while let Some(dg) = client.next_datagram() {
            server.recv_datagram(&dg).unwrap();
            moved = true;
        }
        while let Some(dg) = server.next_datagram() {
            client.recv_datagram(&dg).unwrap();
            moved = true;
        }
        if !moved {
            break;
        }
    }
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
    encode_frame(&mut data, FRAME_SETTINGS, &our_settings());
    conn.send_stream(id, &data, false).unwrap();
}
