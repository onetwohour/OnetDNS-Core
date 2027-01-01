mod accounts;
mod client_setup;
mod clients;
mod config;
mod dhcp;
mod filter;
mod jobs;
mod query_explain;
mod runtime;
mod subscriptions;
mod system;
mod tls;
mod upstreams;
mod zones;

pub(crate) use accounts::issue_setup_code;
pub(crate) use jobs::JobRegistry;

use std::fmt::{self, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use onetdns_config::Config;
use onetdns_control::{ApiResponse, Controls, FilterApply};
use onetdns_core::json::{array, escape, nullable, strings};
use onetdns_core::signal::Signal;
use onetdns_core::{MutexExt, SnapshotCell};

use crate::atomic_file::atomic_write_private;
use crate::cluster::cluster_routed_write;
use crate::config::auto::gen_token;
use crate::config::preflight::runtime_preflight;
use crate::config::{apply_config_edit_smart, ConfigApplyResult, HotConfigApply};
use crate::filters::runtime::FilterState;
use crate::generation::ConfigTextSlot;
use crate::native::config::qtype_numbers;
use crate::transport::{listeners::ListenerSlot, TlsSlots};
use crate::zones::ZoneState;
use crate::{cache, config::keys, native, os, os::mac, resolver::upstream, tls_material::revoke};

pub(crate) struct ControlDeps {
    pub(crate) zones: ZoneState,
    pub(crate) filters: FilterState,
    pub(crate) runtime_cfg: Arc<SnapshotCell<Config>>,
    pub(crate) config_path: Option<PathBuf>,
    pub(crate) cfg_text: Option<onetdns_core::SecretString>,
    pub(crate) reload: Arc<Signal>,
    pub(crate) config_prev: ConfigTextSlot,
    pub(crate) applied_config_text: ConfigTextSlot,
    pub(crate) start_failure: crate::generation::StartFailureSlot,
    pub(crate) status_memo: crate::config::StatusMemo,
    pub(crate) hot_config_apply: HotConfigApply,
    pub(crate) hot_config_apply_background: HotConfigApply,
    pub(crate) policy_engine: Arc<native::GatedSwap<onetdns_policy::PolicyEngine>>,
    pub(crate) blocklist_resolver: onetdns_http::HostResolver,
    pub(crate) dhcp_slot: Arc<Mutex<Option<Arc<Mutex<onetdns_edge::dhcp::LeasePool>>>>>,
    pub(crate) dhcp6_slot: Arc<Mutex<Option<Arc<Mutex<onetdns_edge::dhcp6::Lease6Pool>>>>>,
    pub(crate) vendor_db: Arc<SnapshotCell<mac::VendorDb>>,
    pub(crate) cache_slot: Arc<cache::CacheSlot>,
    /// Weak, so it does not outlive this generation.
    pub(crate) query_handler: Arc<std::sync::OnceLock<std::sync::Weak<native::NativeServer>>>,
    pub(crate) forward_slot: native::ForwardSlot,
    pub(crate) listeners: ListenerSlot,
    pub(crate) tls_slot_handle: Arc<Mutex<Option<Arc<TlsSlots>>>>,
    pub(crate) jobs: Arc<JobRegistry>,
    pub(crate) service_threads: Arc<Mutex<Vec<std::thread::JoinHandle<()>>>>,
    /// Ends downloads and ACME issuance started from the API.
    pub(crate) shutdown: Arc<Signal>,
}

impl ControlDeps {
    fn edit_config(
        &self,
        edit: impl FnOnce(&str) -> Result<String, String>,
    ) -> Result<ConfigApplyResult, String> {
        self.edit_config_with(FilterApply::Wait, edit)
    }

    fn edit_config_with(
        &self,
        filter_apply: FilterApply,
        edit: impl FnOnce(&str) -> Result<String, String>,
    ) -> Result<ConfigApplyResult, String> {
        let hot_apply = match filter_apply {
            FilterApply::Wait => &self.hot_config_apply,
            FilterApply::Background => &self.hot_config_apply_background,
        };
        apply_config_edit_smart(
            &self.config_path,
            &self.config_prev,
            &self.applied_config_text,
            &self.reload,
            hot_apply,
            edit,
        )
    }
}

impl Controls for ControlDeps {}
