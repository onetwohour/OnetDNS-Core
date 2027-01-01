use super::*;

use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::test_sockets::free_addr;

use crate::generation::testing::{control_request, Running};
use crate::update::launch::Requested;

#[test]
fn a_change_waits_until_a_handover_has_ended() {
    if !onetdns_core::test_process::in_child() {
        return onetdns_core::test_process::run_alone(
            "supervisor::worker::tests::a_change_waits_until_a_handover_has_ended",
        );
    }
    let control = free_addr();
    let dir = ScratchDir::new();
    let path = dir.join("onetdns.toml");
    let text = format!(
        "listen = [\"{}\"]\nworkers = 1\ncontrol_listen = \"{control}\"\n\
         control_token = \"hot-apply-test-token-0123456789\"\n",
        free_addr()
    );
    std::fs::write(&path, &text).unwrap();
    let cfg = onetdns_config::Config::from_toml_str(&text).unwrap();
    let generation = Running::serving(cfg, None, Some(path.clone()), Default::default());
    let change = || {
        let answer = control_request(control, "POST", "/v1/config/apply", "cache_size = 512\n");
        let saved = std::fs::read_to_string(&path).unwrap();
        (answer[..12].to_string(), saved != text)
    };

    HANDING_OVER.store(true, Ordering::Release);
    assert_eq!(change(), ("HTTP/1.1 409".to_string(), false));
    let read = control_request(control, "GET", "/v1/config/status", "");
    assert!(read.starts_with("HTTP/1.1 200"), "{read}");

    let requested = request_successor();
    assert!(matches!(requested, Requested::Unavailable(_)));
    assert_eq!(change(), ("HTTP/1.1 200".to_string(), true));
    generation.stop().unwrap();
}
