use super::*;
use crate::testing::written;
use onetdns_core::test_scratch::ScratchDir;

fn config(text: &str) -> Config {
    Config::from_toml_str(text).unwrap()
}

#[test]
fn a_subscription_edit_keeps_every_title_with_its_list() {
    let mut cfg = config(
        "blocklist_urls = [\"https://a.example\", \"https://b.example\", \"https://a.example\", \"https://c.example\"]\nblocklist_titles = [\"첫째\", \"둘째\", \"다시 첫째\"]\ndisabled_blocklist_urls = [\"https://a.example\"]\n",
    );
    assert!(subscribe(&mut cfg, "https://b.example", "둘").is_err());
    subscribe(&mut cfg, "https://d.example", "넷째").unwrap();
    unsubscribe(&mut cfg, "https://a.example").unwrap();
    assert_eq!(
        cfg.blocklist_urls,
        [
            "https://b.example",
            "https://c.example",
            "https://d.example"
        ]
    );
    assert_eq!(cfg.blocklist_titles, ["둘째", "", "넷째"]);
    assert!(cfg.disabled_blocklist_urls.is_empty());
    assert!(unsubscribe(&mut cfg, "https://a.example").is_err());

    unsubscribe(&mut cfg, "https://d.example").unwrap();
    assert_eq!(cfg.blocklist_titles, ["둘째"], "빈 제목이 남았습니다");
}

#[test]
fn a_list_there_is_no_memory_for_says_so_before_how_its_download_failed() {
    let mut status = Status {
        error: Some("timed out".to_string()),
        ..Status::default()
    };
    let shows = |status: &Status, error: &str| {
        let json = written(|out| write_list(out, "https://a.example", "", true, None, status));
        json.contains(&format!("\"error\":\"{error}\""))
    };
    assert!(shows(&status, "timed out"));
    status.left_out = Some("no room".to_string());
    assert!(shows(&status, "no room"));
}

#[test]
fn only_a_subscribed_list_without_a_copy_is_downloaded_when_enabled() {
    const KEPT: &str = "https://a.example";
    const NEW: &str = "https://b.example";
    let dir = ScratchDir::new();
    SourceStore::offline(&dir).save(&Source::blocklist(KEPT), "||ads.example^");
    let restarted = SourceStore::offline(&dir);
    let cfg = config(&format!("blocklist_urls = [\"{KEPT}\", \"{NEW}\"]\n"));
    let claim = |url| claim_missing(&cfg, &restarted, url);
    assert!(claim(KEPT).is_none());
    assert!(claim("https://c.example").is_none());
    let claimed = claim(NEW);
    assert!(claimed.is_some());
    assert!(claim(NEW).is_none(), "이미 받고 있는 목록을 다시 받습니다");
}

#[test]
fn a_subscription_is_disabled_once() {
    let mut cfg = config("blocklist_urls = [\"https://a.example\"]\n");
    for _ in 0..2 {
        set_enabled(&mut cfg, "https://a.example", false).unwrap();
    }
    assert_eq!(cfg.disabled_blocklist_urls, ["https://a.example"]);
    set_enabled(&mut cfg, "https://a.example", true).unwrap();
    assert!(cfg.disabled_blocklist_urls.is_empty());
    assert!(set_enabled(&mut cfg, "https://b.example", true).is_err());
}
