//! What the management API may edit: which zones, the file each is saved to, and record names
//! relative to a zone.

use onetdns_config::Config;

/// Presentation format.
pub(crate) fn zone_record_value(record: &onetdns_proto::Record) -> String {
    let line = onetdns_authority::record_to_master_line(record);
    line.trim_end()
        .splitn(5, ' ')
        .nth(4)
        .unwrap_or("")
        .to_string()
}

/// Names are absolute, with the trailing dot. The record delete API reads a name without the dot as
/// relative to the zone, so a listed name sent back without the dot would get the zone name
/// appended twice and never match.
pub(crate) fn zone_record_json(record: &onetdns_proto::Record) -> String {
    format!(
        "{{\"name\":{},\"type\":{},\"ttl\":{},\"value\":{}}}",
        onetdns_core::json::escape(&format!("{}.", record.name.to_ascii_lower())),
        onetdns_core::json::escape(&record.rtype.text()),
        record.ttl,
        onetdns_core::json::escape(&zone_record_value(record))
    )
}

/// Usable as a file name; rejects names that escape the directory.
fn safe_zone_key(origin: &str) -> Result<String, String> {
    let key = origin.trim_end_matches('.').to_ascii_lowercase();
    if key.is_empty() {
        return Err("The zone origin is empty".to_string());
    }
    let valid = key.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    if !valid {
        return Err(format!(
            "Invalid DNS zone name (path or disallowed characters): {origin}"
        ));
    }
    Ok(key)
}

pub(crate) struct ZoneApiTarget {
    pub(crate) key: String,
    /// None keeps the edit in memory only.
    pub(crate) path: Option<std::path::PathBuf>,
    /// Listed in `[[zones]]`, whose file every load reads.
    listed: bool,
}

/// Whether the current config lets the management API edit this zone. A secondary zone's content
/// belongs to the primary. Zones from external stores (DB, etcd, LMDB, catalog) revert to the
/// store's content on the next read, so only file-managed zones are edited.
///
/// The config is read on every call: a value held from boot would allow editing a later-added
/// secondary zone, and would write to the old zone directory after it changed. `verb` names the
/// action in error messages.
pub(crate) fn zone_api_target(
    cfg: &Config,
    store: &onetdns_authority::ZoneStore,
    origin: &str,
    verb: &str,
) -> Result<ZoneApiTarget, String> {
    let key = safe_zone_key(origin)?;
    let same = |configured: &str| {
        configured
            .trim()
            .trim_end_matches('.')
            .eq_ignore_ascii_case(&key)
    };
    if cfg.secondary.iter().any(|zone| same(&zone.origin)) {
        return Err(format!(
            "This API cannot {verb} a secondary DNS zone: {key}"
        ));
    }
    if cfg.catalog_serve.as_deref().is_some_and(same) {
        return Err(format!(
            "This API cannot {verb} the catalog DNS zone this server publishes: {key}"
        ));
    }
    let listed = cfg.zones.iter().find(|zone| same(&zone.origin));
    let file = listed.and_then(|zone| zone.file.clone());
    let dir_file = cfg
        .zones_dir
        .as_ref()
        .map(|dir| dir.join(format!("{key}.zone")));
    let file_backed = file.is_some() || dir_file.as_ref().is_some_and(|path| path.exists());
    let external = cfg.zones_db.is_some()
        || cfg.zones_etcd.is_some()
        || cfg.zones_postgres.is_some()
        || cfg.zones_mysql.is_some()
        || cfg.zones_lmdb.is_some()
        || !cfg.catalog.is_empty();
    let exists = onetdns_proto::Name::from_str(origin)
        .ok()
        .is_some_and(|name| store.zone_exact(&name).is_some());
    if exists && external && !file_backed {
        return Err(format!(
            "Zone {key} comes from an external store (database, etcd, LMDB, or catalog). A {verb} through this API would be undone on the next read, so change it in that store"
        ));
    }
    Ok(ZoneApiTarget {
        key,
        path: file.or(dir_file),
        listed: listed.is_some(),
    })
}

/// A zone listed in `[[zones]]` is refused: every load reads its file, so deleting the file would
/// stop the next load.
pub(crate) fn zone_delete_target(
    cfg: &Config,
    store: &onetdns_authority::ZoneStore,
    origin: &str,
) -> Result<ZoneApiTarget, String> {
    let target = zone_api_target(cfg, store, origin, "delete")?;
    if target.listed {
        return Err(format!(
            "This API cannot delete a DNS zone listed in [[zones]]; remove it from the configuration first: {}",
            target.key
        ));
    }
    Ok(target)
}

pub(crate) fn resolve_zone_name(s: &str, origin: &str) -> Option<onetdns_proto::Name> {
    let o = origin.trim_end_matches('.');
    if s == "@" {
        return onetdns_proto::Name::from_str(o).ok();
    }
    if s.ends_with('.') {
        onetdns_proto::Name::from_str(s).ok()
    } else {
        onetdns_proto::Name::from_str(&format!("{s}.{o}")).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use onetdns_core::test_scratch::ScratchDir;

    #[test]
    /// Escaping would let a zone name overwrite any file.
    fn safe_zone_key_rejects_path_traversal() {
        assert_eq!(safe_zone_key("Example.COM.").unwrap(), "example.com");
        assert_eq!(
            safe_zone_key("1.0.0.127.in-addr.arpa").unwrap(),
            "1.0.0.127.in-addr.arpa"
        );
        assert_eq!(
            safe_zone_key("xn--80ak6aa92e.com").unwrap(),
            "xn--80ak6aa92e.com"
        );

        for bad in [
            "/tmp/pwn",
            "..",
            "../../etc/passwd",
            "a/b",
            "a\\b",
            "c:\\windows\\temp\\x",
            "evil/../zone",
            "%2e%2e",
            "a/.zone",
            "",
            ".",
        ] {
            assert!(safe_zone_key(bad).is_err(), "{bad} 는 거부되어야 함");
        }
    }

    #[test]
    /// Later-added secondary zones and zones from external stores are refused, and edits go to the
    /// changed zone directory.
    fn zone_api_follows_live_config() {
        let dir = ScratchDir::new();
        let dir_text = dir.to_string_lossy().replace('\\', "/");
        let store = onetdns_authority::ZoneStore::from_iter([onetdns_authority::parse_zone(
            "$ORIGIN db.test.\n@ 300 IN SOA ns1 h 1 3600 600 86400 300\n@ 300 IN NS ns1\n",
            "db.test",
        )
        .unwrap()]);
        let cfg = Config::from_toml_str(&format!(
            "zones_dir = \"{dir_text}\"\nzones_db = \"{dir_text}/zones.sqlite\"\n\n[[secondary]]\norigin = \"sec.test\"\nprimary = \"192.0.2.53\"\n"
        ))
        .unwrap();

        assert!(zone_api_target(&cfg, &store, "sec.test", "수정").is_err());
        assert!(
            zone_api_target(&cfg, &store, "db.test", "수정").is_err(),
            "외부 저장소에서 온 영역은 고치면 되돌아간다"
        );
        let fresh = zone_api_target(&cfg, &store, "new.test", "수정").unwrap();
        assert_eq!(fresh.path, Some(dir.join("new.test.zone")));

        std::fs::write(dir.join("db.test.zone"), "").unwrap();
        assert!(
            zone_api_target(&cfg, &store, "db.test", "수정").is_ok(),
            "파일로 관리되는 영역은 고칠 수 있다"
        );
    }

    #[test]
    fn a_zone_listed_in_the_configuration_is_not_deleted_through_the_api() {
        let dir = ScratchDir::new();
        let file = dir
            .join("listed.test.zone")
            .to_string_lossy()
            .replace('\\', "/");
        let cfg = Config::from_toml_str(&format!(
            "[[zones]]\norigin = \"Listed.Test.\"\nfile = \"{file}\"\n"
        ))
        .unwrap();
        let store = onetdns_authority::ZoneStore::new();
        assert!(
            zone_delete_target(&cfg, &store, "listed.test").is_err(),
            "설정에 적힌 영역의 파일을 지우게 두면 다음 로드가 실패합니다"
        );
        assert!(
            zone_api_target(&cfg, &store, "listed.test", "수정").is_ok(),
            "설정에 적힌 영역의 레코드는 고칠 수 있어야 합니다"
        );
        assert!(zone_delete_target(&cfg, &store, "other.test").is_ok());
    }

    #[test]
    /// The publisher rebuilds the catalog from the zones the store holds, so an edit would be
    /// overwritten, and a deleted catalog is one the publisher no longer keeps current.
    fn the_published_catalog_is_not_edited_through_the_api() {
        let cfg = Config::from_toml_str("catalog_serve = \"Cat.Test.\"\n").unwrap();
        let store = onetdns_authority::ZoneStore::new();
        for verb in ["수정", "삭제"] {
            assert!(
                zone_api_target(&cfg, &store, "cat.test", verb).is_err(),
                "게시하는 카탈로그를 {verb}하게 두었습니다"
            );
        }
        assert!(zone_api_target(&cfg, &store, "other.test", "수정").is_ok());
    }

    #[test]
    /// The dashboard sends a listed name back as is in delete requests.
    fn listed_zone_record_name_resolves_to_the_same_owner() {
        use onetdns_proto::{DnsClass, Name, RData, Record, RecordType};
        for owner in ["api.d.test", "d.test"] {
            let record = Record {
                name: Name::from_str(owner).unwrap(),
                rtype: RecordType::A,
                class: DnsClass::IN,
                ttl: 300,
                rdata: RData::A(std::net::Ipv4Addr::new(192, 0, 2, 77)),
            };
            let json = onetdns_core::json::parse(&zone_record_json(&record)).unwrap();
            let listed = json.get("name").and_then(|v| v.as_str()).unwrap();
            let resolved = resolve_zone_name(listed, "d.test").unwrap();
            assert!(
                resolved.eq_ignore_case(&record.name),
                "목록 이름 {listed} 이 {} 로 읽혔습니다",
                resolved.to_ascii_lower()
            );
        }
    }

    #[test]
    /// The listed type goes back in delete requests too, so a type without a mnemonic keeps its
    /// number.
    fn a_listed_type_without_a_mnemonic_reads_back_as_itself() {
        use onetdns_proto::{DnsClass, Name, RData, Record, RecordType};
        let record = Record {
            name: Name::from_str("x.d.test").unwrap(),
            rtype: RecordType(65280),
            class: DnsClass::IN,
            ttl: 300,
            rdata: RData::Unknown(65280, vec![1, 2]),
        };
        let json = onetdns_core::json::parse(&zone_record_json(&record)).unwrap();
        let listed = json.get("type").and_then(|v| v.as_str()).unwrap();
        assert_eq!(
            RecordType::from_name(listed),
            Some(record.rtype),
            "목록의 유형 {listed} 이 같은 유형으로 읽히지 않습니다"
        );
    }

    #[test]
    fn resolve_zone_name_relative_absolute_apex() {
        use onetdns_proto::Name;
        let lc = |n: Name| n.to_ascii_lower();

        assert_eq!(
            lc(resolve_zone_name("www", "example.com").unwrap()),
            "www.example.com"
        );

        assert_eq!(
            lc(resolve_zone_name("ns.other.net.", "example.com").unwrap()),
            "ns.other.net"
        );

        assert_eq!(
            lc(resolve_zone_name("@", "example.com").unwrap()),
            "example.com"
        );

        assert_eq!(
            lc(resolve_zone_name("a", "example.com.").unwrap()),
            "a.example.com"
        );
    }
}
