use super::*;
use crate::settings::testing::saved_with_advisory;

#[test]
fn mtls_requires_tls_listener() {
    let toml = "tls_client_ca = \"ca.pem\"\n";
    assert!(saved_with_advisory(toml));
    assert!(!Config::default().tls_authenticated());

    let toml = concat!(
        "listen_dot = [\"127.0.0.1:853\"]\n",
        "tls_self_signed_host = \"dns.test\"\n",
        "tls_client_ca = \"ca.pem\"\n",
    );
    let cfg = Config::from_toml_str(toml).unwrap();
    assert!(cfg.tls_authenticated());
}
