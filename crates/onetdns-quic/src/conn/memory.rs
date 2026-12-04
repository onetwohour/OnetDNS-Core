//! Bytes a connection holds, counted by capacity, so a listener can cap memory per connection.

use std::collections::HashMap;

use onetdns_tls::engine::ServerHandshake;

use super::cid::PeerCid;
use super::close::ClosePeriod;
use super::recovery::SentPacket;
use super::streams::PendingStreamSend;
use super::Connection;
use crate::frame::Frame;
use crate::params::TransportParams;
use crate::PacketKeys;

fn frame_retained_payload_bytes(frame: &Frame) -> usize {
    match frame {
        Frame::Ack { ranges, .. } => ranges
            .capacity()
            .saturating_mul(std::mem::size_of::<(u64, u64)>()),
        Frame::Crypto { data, .. } | Frame::Stream { data, .. } => data.capacity(),
        Frame::ConnectionClose { reason, .. } => reason.capacity(),
        Frame::NewConnectionId { cid, .. } => cid.capacity(),
        _ => 0,
    }
}

/// Includes the list's spare capacity and nested buffers.
fn frames_retained_payload_bytes(frames: &[Frame], capacity: usize) -> usize {
    capacity
        .saturating_mul(std::mem::size_of::<Frame>())
        .saturating_add(frames.iter().fold(0usize, |total, frame| {
            total.saturating_add(frame_retained_payload_bytes(frame))
        }))
}

fn stream_ranges_retained_bytes(ranges: &[Vec<(u64, u64)>; 4]) -> usize {
    ranges.iter().fold(0usize, |total, range| {
        total.saturating_add(
            range
                .capacity()
                .saturating_mul(std::mem::size_of::<(u64, u64)>()),
        )
    })
}

/// A conservative charge for HashMap's reserved buckets. `capacity` counts entries that fit without
/// reallocating, which is fewer than the buckets, so this takes twice entry plus control byte, plus
/// a small constant, to stay above the current SwissTable layout. An upper bound an attacker can
/// drive, not an RSS estimate.
fn hash_map_retained_bytes<K, V>(map: &HashMap<K, V>) -> usize {
    if map.capacity() == 0 {
        return 0;
    }
    map.capacity()
        .saturating_mul(std::mem::size_of::<(K, V)>().saturating_add(1))
        .saturating_mul(2)
        .saturating_add(64)
}

fn transport_params_retained_bytes(params: &TransportParams) -> usize {
    params
        .original_destination_connection_id
        .as_ref()
        .map_or(0, Vec::capacity)
        .saturating_add(
            params
                .initial_source_connection_id
                .as_ref()
                .map_or(0, Vec::capacity),
        )
        .saturating_add(
            params
                .retry_source_connection_id
                .as_ref()
                .map_or(0, Vec::capacity),
        )
        .saturating_add(
            params
                .preferred_address
                .as_ref()
                .map_or(0, |address| address.cid.capacity()),
        )
}

fn packet_keys_retained_bytes(keys: &PacketKeys) -> usize {
    keys.key
        .capacity()
        .saturating_add(keys.iv.capacity())
        .saturating_add(keys.hp.capacity())
}

impl Connection {
    /// Mutable payload bytes the connection holds in separate buffers, for the server listener's
    /// global budget. Fixed and count-based costs, such as the struct and map buckets, are covered
    /// by the listener's per-connection base charge.
    pub fn retained_payload_bytes(&self) -> usize {
        let mut total = self
            .tls_server
            .as_ref()
            .map_or(0, ServerHandshake::retained_payload_bytes)
            .saturating_add(transport_params_retained_bytes(&self.base_tp))
            .saturating_add(
                self.peer_tp
                    .as_ref()
                    .map_or(0, transport_params_retained_bytes),
            )
            .saturating_add(
                self.early_peer_tp
                    .as_ref()
                    .map_or(0, transport_params_retained_bytes),
            )
            .saturating_add(self.local_cid.capacity())
            .saturating_add(self.remote_cid.capacity())
            .saturating_add(self.initial_dcid.capacity())
            .saturating_add(self.peer_initial_scid.as_ref().map_or(0, Vec::capacity))
            .saturating_add(
                self.peer_cids
                    .capacity()
                    .saturating_mul(std::mem::size_of::<PeerCid>()),
            )
            .saturating_add(self.peer_cids.iter().fold(0usize, |sum, known| {
                sum.saturating_add(known.cid.capacity())
            }))
            .saturating_add(
                self.retiring_peer_cids
                    .capacity()
                    .saturating_mul(std::mem::size_of::<u64>()),
            )
            .saturating_add(
                self.peer_close
                    .as_ref()
                    .map_or(0, |close| close.reason.capacity()),
            )
            .saturating_add(self.alpn.as_ref().map_or(0, Vec::capacity))
            .saturating_add(
                self.client_auth_identity
                    .as_ref()
                    .map_or(0, String::capacity),
            )
            .saturating_add(
                self.out_datagrams
                    .capacity()
                    .saturating_mul(std::mem::size_of::<Vec<u8>>()),
            )
            .saturating_add(self.out_datagrams.iter().fold(0usize, |sum, datagram| {
                sum.saturating_add(datagram.capacity())
            }))
            .saturating_add(frames_retained_payload_bytes(
                &self.out_frames_app,
                self.out_frames_app.capacity(),
            ))
            .saturating_add(hash_map_retained_bytes(&self.streams))
            .saturating_add(
                self.reset_streams
                    .capacity()
                    .saturating_mul(std::mem::size_of::<(u64, u64)>()),
            )
            .saturating_add(stream_ranges_retained_bytes(&self.closed_recv_ranges))
            .saturating_add(
                self.completed_streams
                    .capacity()
                    .saturating_mul(std::mem::size_of::<(u64, Vec<u8>)>()),
            )
            .saturating_add(
                self.completed_streams
                    .iter()
                    .fold(0usize, |sum, (_, data)| sum.saturating_add(data.capacity())),
            )
            .saturating_add(hash_map_retained_bytes(&self.local_stream_max))
            .saturating_add(
                self.readable
                    .capacity()
                    .saturating_mul(std::mem::size_of::<(u64, Vec<u8>, bool)>()),
            )
            .saturating_add(self.readable.iter().fold(0usize, |sum, (_, data, _)| {
                sum.saturating_add(data.capacity())
            }))
            .saturating_add(hash_map_retained_bytes(&self.send_offsets))
            .saturating_add(
                self.pending_stream_sends
                    .capacity()
                    .saturating_mul(std::mem::size_of::<PendingStreamSend>()),
            )
            .saturating_add(
                self.pending_stream_sends
                    .iter()
                    .fold(0usize, |sum, pending| {
                        sum.saturating_add(pending.data.capacity())
                    }),
            )
            .saturating_add(stream_ranges_retained_bytes(&self.sealed_send_ranges))
            .saturating_add(stream_ranges_retained_bytes(&self.opened_send_ranges))
            .saturating_add(stream_ranges_retained_bytes(&self.closed_send_ranges))
            .saturating_add(stream_ranges_retained_bytes(&self.stopped_send_ranges))
            .saturating_add(hash_map_retained_bytes(&self.peer_stream_max))
            .saturating_add(self.retry_token.capacity())
            .saturating_add(self.retry_scid.as_ref().map_or(0, Vec::capacity))
            .saturating_add(self.initial_crypto.capacity())
            .saturating_add(self.app_send_secret.capacity())
            .saturating_add(self.app_recv_secret.capacity())
            .saturating_add(
                self.early_send_keys
                    .as_ref()
                    .map_or(0, |(_, keys)| packet_keys_retained_bytes(keys)),
            )
            .saturating_add(
                self.early_recv_keys
                    .as_ref()
                    .map_or(0, |(_, keys)| packet_keys_retained_bytes(keys)),
            )
            .saturating_add(frames_retained_payload_bytes(
                &self.out_frames_early,
                self.out_frames_early.capacity(),
            ))
            .saturating_add(frames_retained_payload_bytes(
                &self.early_backup,
                self.early_backup.capacity(),
            ))
            .saturating_add(
                self.close_period
                    .as_ref()
                    .map_or(0, ClosePeriod::retained_bytes),
            );

        for space in &self.spaces {
            total = total
                .saturating_add(
                    space
                        .recv_pns
                        .capacity()
                        .saturating_mul(std::mem::size_of::<u64>()),
                )
                .saturating_add(space.out_crypto.capacity())
                .saturating_add(space.crypto_asm.retained_payload_bytes())
                .saturating_add(space.crypto_ready.capacity())
                .saturating_add(
                    space
                        .send_keys
                        .as_ref()
                        .map_or(0, |(_, keys)| packet_keys_retained_bytes(keys)),
                )
                .saturating_add(
                    space
                        .recv_keys
                        .as_ref()
                        .map_or(0, |(_, keys)| packet_keys_retained_bytes(keys)),
                )
                .saturating_add(
                    space
                        .sent
                        .capacity()
                        .saturating_mul(std::mem::size_of::<SentPacket>()),
                )
                .saturating_add(frames_retained_payload_bytes(
                    &space.rtx,
                    space.rtx.capacity(),
                ));
            for packet in &space.sent {
                total = total.saturating_add(frames_retained_payload_bytes(
                    &packet.frames,
                    packet.frames.capacity(),
                ));
            }
        }
        for stream in self.streams.values() {
            total = total
                .saturating_add(stream.asm.retained_payload_bytes())
                .saturating_add(stream.buf.capacity());
        }
        total
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use crate::conn::testing::{client_cfg, pump, server_cfg};

    #[test]
    fn server_connection_keeps_tls_config_shared_through_initial() {
        let config = server_cfg(vec![b"doq".to_vec()]);
        let certificate = config.cert_chain[0].as_ptr();
        let mut server = Connection::new_server(
            config.clone(),
            b"SERVERID".to_vec(),
            TransportParams::server_defaults(),
        );
        assert!(Arc::ptr_eq(server.cfg_server.as_ref().unwrap(), &config));
        assert_eq!(
            server.cfg_server.as_ref().unwrap().cert_chain[0].as_ptr(),
            certificate
        );

        let mut client = Connection::new_client(
            client_cfg(vec![b"doq".to_vec()]),
            b"SERVERID".to_vec(),
            b"CLIENTID".to_vec(),
            TransportParams::server_defaults(),
        )
        .unwrap();
        let initial = client.next_datagram().unwrap();
        server.recv_datagram(&initial).unwrap();

        assert!(
            server.cfg_server.is_none(),
            "설정은 핸드셰이크 상태기로 이동합니다"
        );
        assert_eq!(
            Arc::strong_count(&config),
            2,
            "Initial 처리 뒤에도 공유 Arc 하나만 연결이 소유해야 합니다"
        );
    }

    #[test]
    /// Results read from outside must survive the release.
    fn server_releases_completed_tls_state_and_config_generation() {
        let config = server_cfg(vec![b"doq".to_vec()]);
        let mut server = Connection::new_server(
            config.clone(),
            b"SERVERID".to_vec(),
            TransportParams::server_defaults(),
        );
        let mut client = Connection::new_client(
            client_cfg(vec![b"doq".to_vec()]),
            b"SERVERID".to_vec(),
            b"CLIENTID".to_vec(),
            TransportParams::server_defaults(),
        )
        .unwrap();

        pump(&mut client, &mut server);

        assert!(server.is_handshake_complete());
        assert!(server.tls_server.is_none());
        assert_eq!(server.alpn(), Some(b"doq".as_slice()));
        assert!(!server.is_resumed());
        assert!(!server.early_data_accepted());
        assert_eq!(
            Arc::strong_count(&config),
            1,
            "핸드셰이크가 끝나면 연결이 TLS 설정 세대까지 놓아야 합니다"
        );
    }

    #[test]
    fn retained_memory_counts_capacity_after_clear() {
        let mut server = Connection::new_server(
            server_cfg(vec![b"doq".to_vec()]),
            b"SERVERID".to_vec(),
            TransportParams::server_defaults(),
        );
        let baseline = server.retained_payload_bytes();

        server.retry_token = vec![0; 4 * 1024];
        server.reset_streams = Vec::with_capacity(64);
        server.reset_streams.push((0, 0));
        let retained = server.retained_payload_bytes();
        let minimum_growth = server.retry_token.capacity().saturating_add(
            server
                .reset_streams
                .capacity()
                .saturating_mul(std::mem::size_of::<(u64, u64)>()),
        );
        assert!(retained >= baseline.saturating_add(minimum_growth));

        server.retry_token.clear();
        server.reset_streams.clear();
        assert_eq!(server.retained_payload_bytes(), retained);
    }
}
