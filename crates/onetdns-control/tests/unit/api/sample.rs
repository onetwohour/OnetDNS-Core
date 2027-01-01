use std::collections::HashMap;
use std::fmt::{self, Write};
use std::sync::{Arc, Mutex};

use onetdns_core::{json, ChangeError, MutexExt};

use super::{ISSUED_ID, ISSUED_TOKEN};
use crate::api::answer::result_resp;
use crate::api::controls::*;
use crate::api::{config_etag, ApiResponse};

type Text = Result<String, String>;
type Listing = Box<dyn Fn(&mut dyn Write) -> fmt::Result + Send + Sync>;

/// A server whose answers name what the API asked for.
pub(in crate::api) struct Sample {
    pub(in crate::api) lists: Mutex<(Vec<String>, Vec<String>)>,
    pub(in crate::api) zones: Mutex<HashMap<String, String>>,
    pub(in crate::api) zones_list: Listing,
    pub(in crate::api) config_file: Option<Arc<Mutex<String>>>,
    pub(in crate::api) parse_memory: fn(&str) -> usize,
    pub(in crate::api) policy: String,
    pub(in crate::api) user_create: Box<dyn Fn(&str, &str) -> Text + Send + Sync>,
    pub(in crate::api) reload: Box<dyn Fn() -> Text + Send + Sync>,
    pub(in crate::api) jobs_list: Box<dyn Fn() -> String + Send + Sync>,
    pub(in crate::api) voters: fn(&str) -> Result<String, ChangeError>,
    pub(in crate::api) has_leader: bool,
    pub(in crate::api) can_roll_back: bool,
}

impl Default for Sample {
    fn default() -> Self {
        Self {
            lists: Mutex::default(),
            zones: Mutex::default(),
            zones_list: Box::new(|out| out.write_str("[]")),
            config_file: None,
            parse_memory: |_| 0,
            policy: r#"{"action":"continue"}"#.into(),
            user_create: Box::new(|_, _| text(r#"{"created":true}"#)),
            reload: Box::new(|| text(r#"{"accepted":true}"#)),
            jobs_list: Box::new(|| r#"[{"id":1,"status":"done"}]"#.into()),
            voters: |_| Ok("{}".into()),
            has_leader: true,
            can_roll_back: false,
        }
    }
}

impl Sample {
    fn counts(&self) -> Result<ListCounts, String> {
        let lists = self.lists.lock_recover();
        Ok(ListCounts {
            block: lists.0.len(),
            allow: lists.1.len(),
        })
    }
}

fn text(answer: &str) -> Text {
    Ok(answer.into())
}

fn holding(body: &str, fields: &[&str], answer: &str) -> Text {
    let missing = fields
        .iter()
        .find(|field| !body.contains(&format!("\"{field}\"")));
    match missing {
        None => text(answer),
        Some(field) => Err(format!("`{field}` 항목을 입력해야 합니다")),
    }
}

fn valid(config: &str, answer: &str) -> Text {
    if config.contains("bad") {
        return Err("입력 형식이 올바르지 않습니다".into());
    }
    text(answer)
}

impl Controls for Sample {}

impl Accounts for Sample {
    fn tokens_list(&self, out: &mut dyn Write) -> fmt::Result {
        out.write_str(r#"{"tokens":[{"id":"ab12","role":"admin","masked":"abcdef…99"}]}"#)
    }

    fn token_add(&self, body: &str) -> Text {
        if body != "{}" && !body.contains("role") {
            return Err("JSON 요청 본문을 해석할 수 없습니다".into());
        }
        text(r#"{"created":true,"role":"readonly","token":"deadbeef","id":"ab12"}"#)
    }

    fn token_delete(&self, body: &str) -> Text {
        holding(body, &["id"], r#"{"removed":1}"#)
    }

    fn password_change(&self, _: &str, _: &str) -> Text {
        text(r#"{"changed":true}"#)
    }

    fn user_create(&self, name: &str, hash: &str) -> Text {
        (self.user_create)(name, hash)
    }
}

impl Clients for Sample {
    fn clients_list(&self, out: &mut dyn Write) -> fmt::Result {
        out.write_str("[]")
    }

    fn client_add(&self, body: &str, _: FilterApply) -> Text {
        holding(body, &["name"], r#"{"added":true,"reloading":true}"#)
    }

    fn client_remove(&self, name: &str, _: FilterApply) -> Text {
        if name != "kid" {
            return Err(format!("클라이언트를 찾을 수 없습니다: {name}"));
        }
        text(r#"{"removed":true,"reloading":true}"#)
    }

    fn client_update(&self, _: &str, _: FilterApply) -> Text {
        text(r#"{"updated":true}"#)
    }

    fn client_token_issue(&self, name: &str, _: FilterApply) -> Text {
        if name != "kid" {
            return Err("클라이언트를 찾을 수 없습니다".into());
        }
        Ok(format!(
            r#"{{"created":true,"name":"kid","token":"{ISSUED_TOKEN}","id":"{ISSUED_ID}"}}"#
        ))
    }

    fn client_token_revoke(&self, id: &str, _: FilterApply) -> Text {
        if id != ISSUED_ID {
            return Err("이 토큰을 나열한 클라이언트가 없습니다".into());
        }
        text(r#"{"removed":1}"#)
    }
}

impl ClientSetup for Sample {
    fn client_stamps(&self, _: &str) -> Text {
        text(r#"{"stamps":[]}"#)
    }

    fn client_apple_profile(&self, body: &str) -> Result<Vec<u8>, String> {
        if body.contains("signed.example") {
            Ok(vec![0x30, 0x80, 0xff, 0x00])
        } else if body.contains("\"doh\"") {
            Ok(br#"<plist version="1.0"></plist>"#.to_vec())
        } else {
            Err("`protocol` must be doh or dot".into())
        }
    }
}

impl Dhcp for Sample {
    fn dhcp_leases(&self, out: &mut dyn Write) -> fmt::Result {
        out.write_str(
            r#"{"v4":[{"ip":"192.168.1.100","identity":"id:0102","mac":"aa:bb:cc:dd:ee:ff","vendor":null,"hostname":"host1","expires":9999999999,"remaining":3600}],"v6":[]}"#,
        )
    }

    fn dhcp_lease_put(&self, body: &str) -> Result<String, ChangeError> {
        Ok(holding(
            body,
            &["identity", "mac", "ip"],
            r#"{"synced":1}"#,
        )?)
    }

    fn dhcp_static_list(&self, out: &mut dyn Write) -> fmt::Result {
        out.write_str(
            r#"{"available":true,"reservations":[{"identity":"mac:aabbccddeeff","ip":"192.168.1.200","hostname":"printer"}]}"#,
        )
    }

    fn dhcp_static_add(&self, body: &str) -> Result<String, ChangeError> {
        if body.contains("\"unsaved\"") {
            return Err(ChangeError::Failed("파일에 저장하지 못했습니다".into()));
        }
        Ok(holding(body, &["identity", "ip"], r#"{"added":true}"#)?)
    }

    fn dhcp_static_remove(&self, identity: &str) -> Result<String, ChangeError> {
        if identity != "mac:aabbccddeeff" {
            return Err(ChangeError::Missing(format!(
                "고정 할당 항목을 찾을 수 없습니다: {identity}"
            )));
        }
        Ok(text(r#"{"removed":true}"#)?)
    }
}

impl Filtering for Sample {
    fn rebuild_filter(&self) -> Result<ListCounts, String> {
        self.counts()
    }

    fn block_add(&self, rule: &str) -> Result<ListCounts, String> {
        self.lists.lock_recover().0.push(rule.into());
        self.counts()
    }

    fn allow_add(&self, _: &str) -> Result<ListCounts, String> {
        Ok(ListCounts { block: 0, allow: 0 })
    }

    fn service_set(&self, _: &str, _: bool, _: FilterApply) -> Result<ListCounts, String> {
        Ok(ListCounts { block: 0, allow: 0 })
    }

    fn safesearch_set(&self, _: bool) -> Result<(), String> {
        Ok(())
    }

    fn export(&self, out: &mut dyn Write) -> fmt::Result {
        let (block, allow) = &*self.lists.lock_recover();
        let (block, allow) = (json::strings(block), json::strings(allow));
        write!(out, r#"{{"block":{block},"allow":{allow}}}"#)
    }

    fn import(&self, body: &str) -> Result<ListCounts, String> {
        let backup = json::parse(body)?;
        let block = backup.get("block").and_then(|block| block.as_array());
        let block = block.into_iter().flatten();
        let block = block.filter_map(|rule| rule.as_str().map(String::from));
        self.lists.lock_recover().0 = block.collect();
        self.counts()
    }

    fn rewrites_list(&self, out: &mut dyn Write) -> fmt::Result {
        out.write_str(r#"{"rewrites":[{"domain":"router.lan","answer":"192.168.1.1"}]}"#)
    }

    fn rewrite_add(&self, body: &str, _: FilterApply) -> Text {
        holding(body, &["domain"], r#"{"added":true}"#)
    }

    fn rewrite_delete(&self, _: &str, _: FilterApply) -> Text {
        text(r#"{"removed":1}"#)
    }

    fn services_catalog(&self, out: &mut dyn Write) -> fmt::Result {
        out.write_str(
            r#"{"count":1,"services":[{"id":"youtube","name":"YouTube","group":"streaming","rule_count":5,"blocked":false}]}"#,
        )
    }

    fn access_list(&self, out: &mut dyn Write) -> fmt::Result {
        out.write_str(
            r#"{"allowed":["10.0.0.0/8"],"blocked":[],"dropped":[],"unlisted":"deny","refused_domains":[]}"#,
        )
    }

    fn filter_report(&self) -> String {
        r#"{"rules_total":3,"rules_applied":2,"rules_skipped":1}"#.into()
    }

    fn filter_top_rules(&self) -> String {
        r#"{"enabled":true,"top":[{"rule":"ads.example.com","kind":"block","client":null,"hits":3}]}"#
            .into()
    }

    fn filter_sources(&self, out: &mut dyn Write) -> fmt::Result {
        out.write_str(r#"{"hits_enabled":true,"sources":[{"source":"listA","rules":1,"hits":2}]}"#)
    }

    fn filter_rules_list(&self, out: &mut dyn Write) -> fmt::Result {
        out.write_str(r#"{"block":[],"allow":[],"refused_domains":[]}"#)
    }

    fn filter_rule_mutate(&self, _: &str, _: bool, apply: FilterApply) -> Text {
        let background = apply == FilterApply::Background;
        Ok(format!(r#"{{"updated":true,"background":{background}}}"#))
    }

    fn filter_apply_status(&self) -> String {
        r#"{"pending":true,"error":null}"#.into()
    }
}

impl Runtime for Sample {
    fn cache_flush(&self) -> String {
        r#"{"flushed":42}"#.into()
    }

    fn policy_simulate(&self, _: &str) -> String {
        self.policy.clone()
    }

    fn resolve_probe(&self, _: &str) -> Text {
        Err("DNS 수신 주소가 없습니다".into())
    }

    fn explain(&self, body: &str) -> String {
        if !body.contains("\"qname\"") {
            return r#"{"error":"qname is required"}"#.into();
        }
        r#"{"decision":"block","rcode":"NXDOMAIN","filter_stage":"block","backend":"forward","dnssec":false}"#
            .into()
    }

    fn listeners_status(&self) -> String {
        "[]".into()
    }

    fn plugins_metrics(&self) -> String {
        "[]".into()
    }

    fn metrics_extra(&self, out: &mut dyn Write) -> fmt::Result {
        out.write_str("onetdns_transport_errors_total{transport=\"doh\",stage=\"accept\"} 3\n")
    }

    fn jobs_list(&self) -> String {
        (self.jobs_list)()
    }

    fn job_get(&self, id: u64) -> Text {
        if id != 1 {
            return Err("작업을 찾을 수 없습니다".into());
        }
        text(r#"{"id":1,"status":"done"}"#)
    }

    fn cluster_status(&self) -> String {
        crate::api::cluster_status_without_raft("standalone", "unknown", 0, None, "")
    }

    fn cluster_propose(&self, body: &str) -> Text {
        if !body.contains('{') {
            return Err("Raft 고가용성 기능이 설정되어 있지 않습니다".into());
        }
        text(r#"{"proposed":true,"index":1}"#)
    }

    fn cluster_voters(&self, body: &str) -> Result<String, ChangeError> {
        (self.voters)(body)
    }

    fn cluster_write(
        &self,
        _: &str,
        _: &str,
        _: &str,
        dispatch: &mut dyn FnMut() -> ApiResponse,
    ) -> ApiResponse {
        if self.has_leader {
            return dispatch();
        }
        (
            "503 Service Unavailable",
            "application/json",
            r#"{"error":"cluster"}"#.into(),
        )
    }
}

impl Settings for Sample {
    fn config_validate(&self, toml: &str) -> Result<(), String> {
        valid(toml, "").map(drop)
    }

    fn config_diff(&self, _: &str) -> Text {
        text(r#"{"added":[],"removed":[],"changed":[]}"#)
    }

    fn config_set_diff(&self, _: &str) -> Text {
        text(r#"{"added":[],"removed":[],"changed":[]}"#)
    }

    fn config_apply(&self, toml: &str) -> Text {
        if let Some(file) = &self.config_file {
            file.lock_recover().push_str(toml);
        }
        valid(toml, r#"{"applied":true,"restart_required":true}"#)
    }

    fn config_set(&self, body: &str, _: FilterApply) -> Text {
        valid(body, r#"{"applied":true,"reloading":true}"#)
    }

    fn config_parse_memory(&self, fragment: &str) -> usize {
        (self.parse_memory)(fragment)
    }

    fn config_schema(&self, out: &mut dyn Write) -> fmt::Result {
        out.write_str(r#"{"keys":["prefetch","cache_size"]}"#)
    }

    fn config_rollback(&self) -> Text {
        text(r#"{"rolled_back":true}"#)
    }

    fn config_desired(&self, out: &mut dyn Write) -> Option<String> {
        self.config_effective(out).unwrap();
        self.config_etag()
    }

    fn config_etag(&self) -> Option<String> {
        let file = self.config_file.as_ref()?;
        Some(config_etag(&file.lock_recover()))
    }

    fn config_effective(&self, out: &mut dyn Write) -> fmt::Result {
        out.write_str(r#"{"mode":"personal"}"#)
    }

    fn config_status(&self) -> String {
        r#"{"in_sync":true,"changed_keys":[]}"#.into()
    }

    fn config_reload(&self) -> Text {
        (self.reload)()
    }
}

impl Subscriptions for Sample {
    fn subscriptions_list(&self, out: &mut dyn Write) -> fmt::Result {
        out.write_str(r#"{"urls":["https://x/list.txt"],"count":1,"block_domains":0}"#)
    }

    fn subscription_add(self: Arc<Self>, body: &str) -> ApiResponse {
        if body.trim().is_empty() {
            return result_resp(Err("URL을 입력해야 합니다".into()));
        }
        result_resp(text(r#"{"added":true}"#))
    }

    fn subscription_remove(&self, _: &str, _: FilterApply) -> Text {
        text(r#"{"removed":true}"#)
    }

    fn subscription_update(self: Arc<Self>, _: &str, _: FilterApply) -> Text {
        text(r#"{"updated":true}"#)
    }

    fn subscription_refresh(self: Arc<Self>, _: &str, _: FilterApply) -> ApiResponse {
        result_resp(text(r#"{"id":1}"#))
    }

    fn job_refresh(self: Arc<Self>) -> ApiResponse {
        result_resp(text(r#"{"id":2,"status":"running"}"#))
    }
}

impl System for Sample {
    fn net_adapters(&self) -> Text {
        text(r#"{"adapters":[],"platform":"test"}"#)
    }

    fn firewall_set(&self, _: &str) -> Text {
        text(r#"{"ok":true}"#)
    }

    fn dns_client_set(&self, _: &str) -> Text {
        text(r#"{"ok":true}"#)
    }

    fn dns_client_restore(&self, _: &str) -> Text {
        text(r#"{"ok":true}"#)
    }

    fn boot_service_status(&self) -> String {
        r#"{"supported":false,"installed":false,"running":false}"#.into()
    }

    fn boot_service_set(&self, _: &str) -> Text {
        Err("부팅 서비스 등록은 Windows에서만 됩니다".into())
    }

    fn update_status(&self) -> String {
        r#"{"participating":true,"result":"available","new_version":"9.9.9"}"#.into()
    }

    fn update_check(&self) -> Text {
        text(r#"{"id":1,"status":"running"}"#)
    }

    fn update_apply(&self, version: &str) -> Text {
        if version != "9.9.9" {
            return Err(format!("The last check found version 9.9.9, not {version}"));
        }
        text(r#"{"id":2,"status":"running"}"#)
    }

    fn update_rollback(&self) -> Text {
        if !self.can_roll_back {
            return Err("There is no committed update to roll back".into());
        }
        text(r#"{"id":3,"status":"running"}"#)
    }
}

impl Tls for Sample {
    fn tls_status(&self) -> String {
        r#"{"configured":true,"doh_listeners":1}"#.into()
    }

    fn tls_validate(&self) -> Text {
        text(r#"{"valid":true,"chain_len":1}"#)
    }

    fn tls_configure(&self, body: &str) -> Text {
        if !body.contains("private_key") && !body.contains("key_path") {
            return Err("인증서와 개인키를 모두 입력해야 합니다".into());
        }
        text(r#"{"configured":true,"reloading":true}"#)
    }

    fn tls_revocation_check(&self, body: &str) -> Text {
        let answer = r#"{"ocsp":"good","crl":"unavailable","revoked":false}"#;
        holding(body, &["certificate_chain"], answer)
    }

    fn acme_issue(&self, body: &str) -> Text {
        if !body.contains("account_only") {
            return Err("ACME 디렉터리 주소를 입력해야 합니다".into());
        }
        text(r#"{"account":"https://acme/acct/1","issued":false}"#)
    }
}

impl Upstreams for Sample {
    fn upstreams_list(&self, out: &mut dyn Write) -> fmt::Result {
        out.write_str("[]")
    }

    fn authority_encryption(&self, out: &mut dyn Write) -> fmt::Result {
        out.write_str("[]")
    }

    fn upstream_test(&self, body: &str) -> Text {
        holding(body, &["addr"], r#"{"ok":true,"latency_ms":4}"#)
    }

    fn upstream_add(&self, entry: &str) -> Text {
        if entry.is_empty() {
            return Err("추가할 업스트림 DNS 서버 주소가 비어 있습니다".into());
        }
        text(r#"{"added":true,"reloading":true}"#)
    }

    fn upstream_remove(&self, _: &str) -> Text {
        text(r#"{"removed":true,"reloading":true}"#)
    }
}

impl Zones for Sample {
    fn zones_list(&self, out: &mut dyn Write) -> fmt::Result {
        (self.zones_list)(out)
    }

    fn zone_get(&self, origin: &str, out: &mut dyn Write) -> Result<fmt::Result, String> {
        let zones = self.zones.lock_recover();
        let zone = zones.get(origin);
        let zone = zone.ok_or_else(|| format!("DNS 영역을 찾을 수 없습니다: {origin}"))?;
        let zone = json::escape(zone);
        Ok(write!(out, r#"{{"origin":"{origin}","zone":{zone}}}"#))
    }

    fn zone_put(&self, origin: &str, text: &str, only_new: bool) -> Result<String, ChangeError> {
        if text.contains("bad") {
            return Err("DNS 영역 데이터 형식이 올바르지 않습니다".into());
        }
        let mut zones = self.zones.lock_recover();
        if only_new && zones.contains_key(origin) {
            return Err(ChangeError::Exists(format!(
                "이미 있는 DNS 영역입니다: {origin}"
            )));
        }
        zones.insert(origin.into(), text.into());
        Ok(format!(r#"{{"origin":"{origin}","persisted":false}}"#))
    }

    fn zone_delete(&self, origin: &str) -> Result<String, ChangeError> {
        if origin == "listed.test" {
            return Err(ChangeError::Refused(format!(
                "설정에 적힌 DNS 영역입니다: {origin}"
            )));
        }
        match self.zones.lock_recover().remove(origin) {
            Some(_) => Ok(r#"{"deleted":true}"#.into()),
            None => Err(ChangeError::Missing(format!(
                "DNS 영역을 찾을 수 없습니다: {origin}"
            ))),
        }
    }

    fn zone_record_add(&self, origin: &str, text: &str) -> Result<String, ChangeError> {
        if text.trim().is_empty() {
            return Err("빈 본문".into());
        }
        let mut zones = self.zones.lock_recover();
        zones.entry(origin.into()).or_default().push_str(text);
        Ok(format!(r#"{{"origin":"{origin}","added":true}}"#))
    }

    fn zone_record_delete(&self, origin: &str, _: &str) -> Result<String, ChangeError> {
        Ok(format!(r#"{{"origin":"{origin}","deleted":1}}"#))
    }

    fn zone_dnssec(&self, origin: &str) -> Text {
        Ok(format!(
            r#"{{"origin":"{origin}","signed":true,"dnskeys":[],"ds":null}}"#
        ))
    }
}
