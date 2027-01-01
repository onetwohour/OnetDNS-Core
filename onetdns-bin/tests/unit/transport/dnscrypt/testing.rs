use std::sync::Arc;

use onetdns_core::unix_now;
use onetdns_dnscrypt::client::{Certificate, Session as Sealer};
use onetdns_dnscrypt::relay::Relay;
use onetdns_dnscrypt::Provider;
use onetdns_proto::RecordType;
use onetdns_server::NativeServer;

use super::Server;
use crate::transport::testing::framed;

const PROVIDER: &str = "2.dnscrypt-cert.test";

pub(super) fn provider() -> Provider {
    Provider::generate(PROVIDER, 3_600)
}

pub(super) fn server(
    provider: &Provider,
    handler: Arc<NativeServer>,
    relay: Option<Relay>,
) -> Arc<Server> {
    Arc::new(Server {
        provider: provider.clone(),
        handler,
        relay: relay.map(Arc::new),
    })
}

pub(super) fn sealer(provider: &Provider) -> Sealer {
    let now = u32::try_from(unix_now()).unwrap();
    let key = provider.provider_public_key();
    Sealer::new(&Certificate::verify(&provider.cert_bytes(), &key, now).unwrap()).unwrap()
}

pub(super) fn query(name: &str) -> Vec<u8> {
    framed(7, name, RecordType::A).split_off(2)
}

pub(super) fn certificate_lookup() -> Vec<u8> {
    framed(9, PROVIDER, RecordType::TXT).split_off(2)
}
