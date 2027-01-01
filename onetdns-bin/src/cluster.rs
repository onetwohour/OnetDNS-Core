use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use onetdns_cluster::transport::{
    ApplyError, Peer, ProposalError, RaftHandle, RaftServer, StateMachine,
};
use onetdns_cluster::{RaftNode, VoterChange};
use onetdns_config::write_lock::{config_write_lock, ConfigWriteGuard};
use onetdns_config::{effects, Config, RaftPeer};
use onetdns_core::json::{self, escape, nullable, Field, Json};
use onetdns_core::memory::{Holder, Share};
use onetdns_core::signal::Signal;
use onetdns_core::tcp::INITIAL_TIMEOUT;
use onetdns_core::{to_hex, ChangeError, MutexExt};
use sha2::{Digest, Sha256};

use crate::apply::{
    apply_config_edit_smart_locked, changed_config_keys, ConfigApplyMode, EditOrigin,
    HotConfigApply,
};
use crate::config::edit::{
    copy_config_keys, edit_config_keys, json_to_raft_toml_literal, materialize_mode_acl_patch,
    toml_value_to_json, MAX_RAFT_VALUE_DEPTH,
};
use crate::config::{write_config_text, ConfigTextSlot};

#[derive(Clone, PartialEq, Eq)]
struct RaftRuntimeIdentity {
    node_id: u64,
    listen: SocketAddr,
    peers: HashMap<u64, Peer>,
    node_seed: [u8; 32],
    next_node_seed: Option<[u8; 32]>,
    secret_digest: [u8; 32],
    state_path: PathBuf,
}

impl RaftRuntimeIdentity {
    fn of(cfg: &Config, config_path: Option<&Path>) -> Result<Self, String> {
        let node_id = cfg.cluster_node_id;
        let peers = cfg.raft_peers().map_err(|error| error.to_string())?;
        let peers = peers.into_iter().map(|peer| {
            let RaftPeer {
                id,
                address,
                public_key,
            } = peer;
            let peer = Peer {
                address,
                public_key,
            };
            (id, peer)
        });
        let (node_seed, next_node_seed) =
            cfg.raft_node_seeds().map_err(|error| error.to_string())?;
        let config_path = config_path.unwrap_or(Path::new("onetdns")).display();
        Ok(Self {
            node_id,
            listen: cfg.raft_listen().map_err(|error| error.to_string())?,
            peers: peers.collect(),
            node_seed,
            next_node_seed,
            secret_digest: Sha256::digest(cfg.cluster_raft_secret.as_bytes()).into(),
            state_path: format!("{config_path}.raft-{node_id}.state").into(),
        })
    }

    fn recover(&self, state_bytes: usize) -> Result<(RaftNode, RaftConfigSnapshot), String> {
        let node = RaftNode::new_persistent(
            self.node_id,
            self.peers.keys().copied().collect(),
            onetdns_cluster::Config::new(state_bytes, onetdns_cluster::PART_BYTES),
            self.state_path.clone(),
        )
        .map_err(|error| {
            format!(
                "Could not recover Raft state from disk ({}): {error}",
                self.state_path.display()
            )
        })?;
        let mut state = match node.snapshot() {
            Some(snapshot) => {
                RaftConfigSnapshot::of(&decode_raft_config_snapshot(snapshot.state())?)?
            }
            None => RaftConfigSnapshot::default(),
        };
        for change in node.applied_changes() {
            let patch = decode_raft_command_patch(&change.data)?;
            state.merge(RaftConfigSnapshot::of(&patch)?);
        }
        Ok((node, state))
    }
}

#[derive(Clone)]
struct RaftGenerationApply {
    reload: Arc<Signal>,
    hot_apply: HotConfigApply,
}

struct RaftApplyContext {
    path: Option<PathBuf>,
    prev: ConfigTextSlot,
    applied: ConfigTextSlot,
    generation: Mutex<RaftGenerationApply>,
    state: Mutex<RaftConfigSnapshot>,
    stopping: Signal,
}

impl RaftApplyContext {
    fn new(
        path: Option<PathBuf>,
        prev: ConfigTextSlot,
        applied: ConfigTextSlot,
        generation: RaftGenerationApply,
        state: RaftConfigSnapshot,
    ) -> Self {
        Self {
            path,
            prev,
            applied,
            generation: Mutex::new(generation),
            state: Mutex::new(state),
            stopping: Signal::default(),
        }
    }

    /// Whoever stops Raft may hold the config write lock while it waits for this thread.
    fn stop_waiting(&self) {
        self.stopping.raise();
        config_write_lock().wake();
    }

    fn write_lock(&self) -> Result<ConfigWriteGuard<'static>, ApplyError> {
        config_write_lock()
            .lock_unless(&self.stopping)
            .ok_or(ApplyError::Stopping)
    }

    /// `expected_text` is None when the caller already holds the config write lock.
    fn install_generation(
        &self,
        expected_text: Option<&str>,
        generation: RaftGenerationApply,
    ) -> Result<bool, String> {
        let _write_guard = expected_text.map(|_| config_write_lock().lock());
        let changed_during_start = match (self.path.as_deref(), expected_text) {
            (Some(path), Some(expected)) => {
                let current = onetdns_core::SecretString::from(
                    Config::read_text(path).map_err(|error| error.to_string())?,
                );
                current.as_str() != expected
            }
            _ => false,
        };
        *self.generation.lock_recover() = generation.clone();
        if changed_during_start {
            generation.reload.raise();
        }
        Ok(changed_during_start)
    }

    fn reverted(&self, before: &str, after: &str, current: &str) -> Result<String, String> {
        let agreed = self.state.lock_recover();
        let keys = changed_config_keys(before, after)?;
        let patch = keys
            .iter()
            .filter_map(|key| Some((key.as_str().into(), agreed.values.get(key)?.as_slice())))
            .map(|(key, value)| Ok((key, decode_raft_snapshot_value(value, &mut 0, 0)?)))
            .collect::<Result<Vec<_>, String>>()?;
        let own: Vec<&str> = keys
            .iter()
            .filter(|key| !agreed.values.contains_key(*key))
            .map(String::as_str)
            .collect();
        copy_config_keys(&raft_patch_edit(current, &patch)?, before, &own)
    }

    /// The last run stopped before the cluster took or refused this request.
    fn revert_pending(&self) -> Result<(), String> {
        let Some(path) = self.path.as_deref() else {
            return Ok(());
        };
        let record = RequestRecord::path(path);
        let before = match std::fs::read_to_string(&record) {
            Ok(before) => before,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(format!("{}: {error}", record.display())),
        };
        let _write_guard = config_write_lock().lock();
        let current = Config::read_text(path).map_err(|error| error.to_string())?;
        let reverted = self.reverted(&before, &current, &current)?;
        if reverted != current {
            write_config_text(path, &reverted)?;
        }
        std::fs::remove_file(&record).map_err(|error| format!("{}: {error}", record.display()))
    }

    /// Also restores the rollback text, or the rollback API would reapply the change.
    fn revert_request(
        &self,
        before: &str,
        after: Option<&str>,
        previous_slot: Option<onetdns_core::SecretString>,
    ) -> Result<(), String> {
        let _write_guard = config_write_lock().lock();
        let generation = self.generation.lock_recover().clone();
        let result = apply_config_edit_smart_locked(
            &self.path,
            &self.prev,
            &self.applied,
            &generation.reload,
            &generation.hot_apply,
            EditOrigin::Cluster,
            |current: &str| self.reverted(before, after.unwrap_or(current), current),
        );
        *self.prev.lock_recover() = previous_slot;
        match result {
            Ok(result) => match result.mode {
                ConfigApplyMode::NotRunning(error) => Err(format!(
                    "This node could not run the reverted configuration, so the change keeps serving here: {error}"
                )),
                _ => Ok(()),
            },
            Err(error) => Err(format!(
                "Reverting this node's configuration file also failed: {error}"
            )),
        }
    }

    fn apply_command(&self, data: &[u8]) -> Result<(), ApplyError> {
        let patch = decode_raft_command_patch(data)?;
        let change = RaftConfigSnapshot::of(&patch)?;
        let _write_guard = self.write_lock()?;
        apply_raft_patch_locked(self, &patch)?;
        self.state.lock_recover().merge(change);
        Ok(())
    }

    /// Applying writes values in its own form, which can be longer than the request's.
    fn after(&self, entry: &[u8]) -> Result<(Config, usize), String> {
        let patch = decode_raft_command_patch(entry)?;
        let change = RaftConfigSnapshot::of(&patch)?;
        let snapshot_bytes = self.state.lock_recover().len_after(&change);
        let path = self
            .path
            .as_deref()
            .ok_or("There is no configuration file for a Raft change to apply to")?;
        let current =
            onetdns_core::SecretString::from(Config::read_text(path).map_err(|e| e.to_string())?);
        let edited = onetdns_core::SecretString::from(raft_patch_edit(&current, &patch)?);
        let config = Config::from_toml_str(&edited)
            .map_err(|e| format!("The changed configuration is invalid: {e}"))?;
        Ok((config, snapshot_bytes))
    }
}

struct ReplicatedConfig {
    context: Arc<RaftApplyContext>,
}

impl StateMachine for ReplicatedConfig {
    fn apply(&mut self, entry: &[u8]) -> Result<(), ApplyError> {
        self.context.apply_command(entry)
    }

    fn snapshot(&self) -> Result<Vec<u8>, String> {
        self.context.state.lock_recover().encode()
    }

    fn install(&mut self, snapshot: &[u8]) -> Result<(), ApplyError> {
        let patch = decode_raft_config_snapshot(snapshot)?;
        let next = RaftConfigSnapshot::of(&patch)?;
        let _write_guard = self.context.write_lock()?;
        if !patch.is_empty() {
            apply_raft_patch_locked(&self.context, &patch)?;
        }
        *self.context.state.lock_recover() = next;
        Ok(())
    }
}

struct RaftRuntime {
    identity: RaftRuntimeIdentity,
    apply: Arc<RaftApplyContext>,
    handle: RaftHandle,
    /// Its state may grow to the whole of it at any time.
    _memory: Share,
}

impl RaftRuntime {
    fn stop(self) {
        self.apply.stop_waiting();
        self.handle.shutdown();
    }
}

type RaftSlot = Mutex<Option<RaftRuntime>>;

static RAFT: RaftSlot = Mutex::new(None);

pub fn raft_handle() -> Option<RaftHandle> {
    RAFT.lock_recover()
        .as_ref()
        .map(|runtime| runtime.handle.clone())
}

pub(crate) fn stop_raft() {
    stop(&RAFT);
}

/// So a listener of `next` can open the port before the node starts elsewhere.
pub(crate) fn release_port(next: &Config) {
    release_port_in(&RAFT, next);
}

fn release_port_in(slot: &RaftSlot, next: &Config) {
    let held = slot
        .lock_recover()
        .as_ref()
        .map(|runtime| runtime.identity.listen);
    if held.is_some_and(|held| next.takes_tcp_port(held)) {
        stop(slot);
    }
}

fn stop(slot: &RaftSlot) {
    let runtime = slot.lock_recover().take();
    if let Some(runtime) = runtime {
        runtime.stop();
    }
}

pub(crate) struct RaftProcessCleanup;

impl Drop for RaftProcessCleanup {
    fn drop(&mut self) {
        stop_raft();
    }
}

fn ensure_raft_runtime(
    slot: &RaftSlot,
    cfg: &Config,
    expected_text: Option<&str>,
    path: Option<PathBuf>,
    prev: ConfigTextSlot,
    applied: ConfigTextSlot,
    generation: RaftGenerationApply,
) -> Result<(), String> {
    if !cfg.cluster_raft || cfg.cluster_node_id == 0 {
        stop(slot);
        return Ok(());
    }
    let identity = RaftRuntimeIdentity::of(cfg, path.as_deref())?;
    if let Some(apply) = running_as(slot, &identity) {
        let changed_during_start = apply.install_generation(expected_text, generation)?;
        onetdns_core::info!(
            event = "raft.consensus_reused",
            node = identity.node_id,
            changed_during_start,
            "Keeping the running Raft node for the new configuration"
        );
        return Ok(());
    }

    stop(slot);

    let memory = Holder::ClusterState.budget();
    let (node, state) = identity.recover(memory.limit())?;
    let context = RaftApplyContext::new(path, prev, applied, generation.clone(), state);
    let context = Arc::new(context);
    // Hot apply holds the lock, and only a stopped process leaves a request pending.
    if expected_text.is_some() {
        if let Err(error) = context.revert_pending() {
            onetdns_core::error!(event = "raft.pending_revert_failed", %error, "Could not revert a management request the last run stopped in before Raft took it; this node keeps it until the key changes again");
        }
    }
    let changed_during_start = context.install_generation(expected_text, generation)?;
    let handle = serve_raft(&identity, &cfg.cluster_raft_secret, node, context.clone())?;
    let claimed = Share::new(memory.clone());
    claimed.charge(0, memory.limit());
    onetdns_core::info!(event = "raft.consensus_started",
        node = identity.node_id,
        listen = %identity.listen,
        peers = cfg.cluster_raft_peers.len(),
        changed_during_start,
        "Starting Raft cluster consensus (leader election and log replication)"
    );
    *slot.lock_recover() = Some(RaftRuntime {
        identity,
        apply: context,
        handle,
        _memory: claimed,
    });
    Ok(())
}

/// A kept leader stays leader, which saves the cluster an election.
fn running_as(slot: &RaftSlot, identity: &RaftRuntimeIdentity) -> Option<Arc<RaftApplyContext>> {
    let running = slot.lock_recover();
    let same = running
        .as_ref()
        .filter(|running| running.identity == *identity);
    same.map(|running| running.apply.clone())
}

fn serve_raft(
    identity: &RaftRuntimeIdentity,
    secret: &str,
    node: RaftNode,
    context: Arc<RaftApplyContext>,
) -> Result<RaftHandle, String> {
    let listen = identity.listen;
    let listener = onetdns_core::listen::tcp(listen)
        .map_err(|error| format!("Could not open the Raft listening address {listen}: {error}"))?;
    let server = RaftServer {
        version: onetdns_core::VERSION,
        listener,
        peers: identity.peers.clone(),
        node,
        tick: Duration::from_millis(50),
        secret: secret.as_bytes(),
        seed: &identity.node_seed,
        next_seed: identity.next_node_seed.as_ref(),
    };
    let handle = server.spawn(ReplicatedConfig { context });
    handle.map_err(|error| format!("Could not start Raft: {error}"))
}

pub(crate) type RaftRestart =
    Arc<dyn Fn(&Config, Option<&str>) -> Result<(), String> + Send + Sync>;

pub(crate) fn raft_restart(
    path: Option<PathBuf>,
    prev: ConfigTextSlot,
    applied: ConfigTextSlot,
    reload: Arc<Signal>,
    hot_apply: HotConfigApply,
) -> RaftRestart {
    let generation = RaftGenerationApply { reload, hot_apply };
    Arc::new(
        move |next: &Config, expected_text: Option<&str>| -> Result<(), String> {
            ensure_raft_runtime(
                &RAFT,
                next,
                expected_text,
                path.clone(),
                prev.clone(),
                applied.clone(),
                generation.clone(),
            )
        },
    )
}

/// Replicating per-node settings would give every node the same secret.
fn validate_raft_patch_scope(patch: &[Field]) -> Result<(), String> {
    for (key, _) in patch {
        if effects::node_local(key) {
            return Err(format!(
                "{key} is a per-node setting and cannot be replicated through Raft; set it on each node"
            ));
        }
        if !effects::shared(key) {
            return Err(format!("{key:?} is not a setting the cluster shares"));
        }
    }
    Ok(())
}

fn cluster_follower_must_reject(path: &str, body: &str) -> bool {
    match path {
        "/v1/block"
        | "/v1/allow"
        | "/v1/restore"
        | "/v1/services"
        | "/v1/safesearch"
        | "/v1/rewrites"
        | "/v1/filter/rules"
        | "/v1/filter/subscriptions"
        | "/v1/clients"
        | "/v1/clients/tokens"
        | "/v1/upstreams"
        | "/v1/config/rollback" => true,
        "/v1/config/set" => match json::parse(body) {
            Ok(Json::Obj(fields)) => fields.iter().any(|(key, _)| !effects::node_local(key)),
            _ => false,
        },
        "/v1/config/apply" => match onetdns_config::toml::parse(body) {
            Ok(onetdns_config::toml::Value::Table(fields)) => {
                fields.keys().any(|key| !effects::node_local(key))
            }
            _ => false,
        },
        _ => false,
    }
}

fn cluster_proposal_lock() -> &'static Mutex<()> {
    static LOCK: std::sync::OnceLock<Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn cluster_write_error(status: &'static str, message: String) -> onetdns_control::ApiResponse {
    (
        status,
        "application/json",
        format!("{{\"error\":{}}}", onetdns_core::json::escape(&message)),
    )
}

fn cluster_not_leader_message(leader: Option<u64>) -> String {
    match leader {
        Some(id) => format!(
            "This node is not the Raft leader, so cluster-wide settings cannot be changed here; make the change on the dashboard of node {id}, the current leader"
        ),
        None => "The cluster has no Raft leader, so cluster-wide settings cannot be changed; a majority of its nodes must be connected to elect one".to_string(),
    }
}

fn cluster_config_changes(before: &str, after: &str) -> Result<Vec<Field<'static>>, String> {
    let keys: Vec<String> = changed_config_keys(before, after)?
        .into_iter()
        .filter(|key| !effects::node_local(key))
        .collect();
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    let parsed = onetdns_config::toml::parse(after)?;
    keys.into_iter()
        .map(|key| {
            let value = match parsed.get(&key) {
                Some(value) => toml_value_to_json(value)?,
                None => Json::Null,
            };
            Ok((key.into(), value))
        })
        .collect()
}

/// Handles first and compares the file, which covers every way a request edits it.
pub(crate) fn cluster_routed_write(
    method: &str,
    path: &str,
    body: &str,
    dispatch: &mut dyn FnMut() -> onetdns_control::ApiResponse,
) -> onetdns_control::ApiResponse {
    let runtime = RAFT
        .lock_recover()
        .as_ref()
        .map(|runtime| (runtime.handle.clone(), runtime.apply.clone()));
    let Some((handle, context)) = runtime else {
        return dispatch();
    };
    let Some(config_path) = context.path.clone() else {
        return dispatch();
    };
    let leader = handle.is_leader();
    if !leader && cluster_follower_must_reject(path, body) {
        return cluster_write_error("409 Conflict", cluster_not_leader_message(handle.leader()));
    }

    let _proposal = cluster_proposal_lock().lock_recover();
    let read = |when: &str| {
        Config::read_text(&config_path)
            .map(onetdns_core::SecretString::from)
            .map_err(|error| format!("Could not read the configuration file {when}: {error}"))
    };
    let before = match read("before handling the request") {
        Ok(text) => text,
        Err(error) => return cluster_write_error("503 Service Unavailable", error),
    };
    let pending = match RequestRecord::record(&config_path, &before) {
        Ok(pending) => pending,
        Err(error) => return cluster_write_error("503 Service Unavailable", error),
    };
    let previous_slot = context.prev.lock_recover().clone();
    let response = dispatch();
    if !response.0.starts_with('2') {
        return response;
    }
    let after = read("after handling the request");
    let changes = after
        .as_ref()
        .map_err(Clone::clone)
        .and_then(|after| cluster_config_changes(&before, after));
    let (status, message) = match changes {
        Ok(changes) if changes.is_empty() => return response,
        Ok(_) if !leader => ("409 Conflict", cluster_not_leader_message(handle.leader())),
        Ok(changes) => {
            let command = raft_command(changes);
            // Reverted even when the outcome is unknown: a late commit writes it here again.
            match handle.propose(&command, |entry| {
                context.after(entry).map(|(_, snapshot_bytes)| snapshot_bytes)
            }) {
                Ok(_) => return response,
                Err(ProposalError::Refused(reason)) => (
                    "409 Conflict",
                    format!("The Raft cluster cannot take this change, so it was reverted: {reason}"),
                ),
                Err(ProposalError::Undetermined(error)) => (
                    "503 Service Unavailable",
                    format!("Could not yet confirm that the Raft cluster agreed on this change, so it was reverted on this node ({error}). If a majority of nodes connect and agree, it will be applied to every node; otherwise it will not be applied. Check the configuration again shortly"),
                ),
                Err(error) => (
                    "503 Service Unavailable",
                    format!("The Raft cluster did not agree on the change, so it was reverted on this node too: {error}"),
                ),
            }
        }
        Err(error) => (
            "503 Service Unavailable",
            format!("Could not submit the change to the Raft cluster, so it was reverted: {error}"),
        ),
    };
    let message = match context.revert_request(&before, after.as_deref().ok(), previous_slot) {
        Ok(()) => message,
        Err(error) => {
            pending.keep();
            format!("{message}. {error}")
        }
    };
    onetdns_core::warn!(
        event = "raft.write_rejected",
        method = %method,
        path = %path,
        reason = %message,
        "Rolled back a management request that Raft did not commit"
    );
    cluster_write_error(status, message)
}

struct RequestRecord(Option<PathBuf>);

impl RequestRecord {
    fn path(config: &std::path::Path) -> PathBuf {
        let mut path = config.as_os_str().to_owned();
        path.push(".raft-pending");
        PathBuf::from(path)
    }

    /// The text holds secrets.
    fn record(config: &std::path::Path, before: &str) -> Result<Self, String> {
        let path = Self::path(config);
        onetdns_core::fs::atomic_write_private(&path, before.as_bytes()).map_err(|error| {
            format!(
                "Could not record the configuration before the request in {}: {error}",
                path.display()
            )
        })?;
        Ok(Self(Some(path)))
    }

    /// For the next start: the file may still hold the request.
    fn keep(mut self) {
        self.0 = None;
    }
}

impl Drop for RequestRecord {
    fn drop(&mut self) {
        let Some(path) = &self.0 else {
            return;
        };
        if let Err(error) = std::fs::remove_file(path) {
            onetdns_core::warn!(event = "raft.pending_record_kept", path = %path.display(), %error, "Could not remove the record of a settled management request; the next start reverts what it changed");
        }
    }
}

const RAFT_CONFIG_SNAPSHOT_MAGIC: &[u8; 12] = b"ONETCFGSNAP1";

/// A later release adds values after them (`raft::skip_later_values`).
#[derive(Default)]
struct RaftConfigSnapshot {
    values: BTreeMap<String, Vec<u8>>,
}

impl RaftConfigSnapshot {
    fn of(patch: &[Field]) -> Result<Self, String> {
        let values = patch.iter().map(|(key, value)| {
            let mut encoded = Vec::new();
            encode_raft_snapshot_value(value, &mut encoded, 0)?;
            Ok((key.to_string(), encoded))
        });
        Ok(Self {
            values: values.collect::<Result<_, String>>()?,
        })
    }

    fn merge(&mut self, change: Self) {
        self.values.extend(change.values);
    }

    fn len_after(&self, change: &Self) -> usize {
        let kept = self.values.iter();
        let kept = kept.filter(|(key, _)| !change.values.contains_key(*key));
        let entries = kept.chain(&change.values);
        let entries = entries.map(|(key, value)| size_of::<u16>() + key.len() + value.len());
        RAFT_CONFIG_SNAPSHOT_MAGIC.len() + size_of::<u32>() + entries.sum::<usize>()
    }

    fn encode(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(self.len_after(&Self::default()));
        out.extend_from_slice(RAFT_CONFIG_SNAPSHOT_MAGIC);
        out.extend_from_slice(&(self.values.len() as u32).to_be_bytes());
        for (key, value) in &self.values {
            let len = u16::try_from(key.len())
                .map_err(|_| "Raft configuration snapshot key is too long")?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(key.as_bytes());
            out.extend_from_slice(value);
        }
        Ok(out)
    }
}

fn decode_raft_config_snapshot(bytes: &[u8]) -> Result<Vec<Field<'_>>, String> {
    if !bytes.starts_with(RAFT_CONFIG_SNAPSHOT_MAGIC) {
        return Err("Raft configuration snapshot has an invalid header".into());
    }
    let mut pos = RAFT_CONFIG_SNAPSHOT_MAGIC.len();
    let count = raft_snapshot_take_u32(bytes, &mut pos)? as usize;
    let mut values = BTreeMap::new();
    for _ in 0..count {
        let key_len = raft_snapshot_take_u16(bytes, &mut pos)? as usize;
        let key = std::str::from_utf8(raft_snapshot_take(bytes, &mut pos, key_len)?)
            .map_err(|_| "Raft configuration snapshot key is not UTF-8")?;
        let value = decode_raft_snapshot_value(bytes, &mut pos, 0)?;
        if !matches!(value, Json::Null) {
            json_to_raft_toml_literal(&value, 0)?;
        }
        if values.insert(key.into(), value).is_some() {
            return Err("Raft configuration snapshot has a duplicate key".into());
        }
    }
    onetdns_cluster::raft::skip_later_values(&bytes[pos..], "Raft configuration snapshot")?;
    let patch: Vec<_> = values.into_iter().collect();
    validate_raft_patch_scope(&patch)?;
    Ok(patch)
}

/// A top-level null records agreement to delete the key.
fn encode_raft_snapshot_value(value: &Json, out: &mut Vec<u8>, depth: usize) -> Result<(), String> {
    if depth > MAX_RAFT_VALUE_DEPTH {
        return Err("Raft configuration snapshot value is nested too deeply".into());
    }
    match value {
        Json::Null if depth == 0 => out.push(0),
        Json::Bool(false) => out.push(1),
        Json::Bool(true) => out.push(2),
        Json::Num(number) if number.is_finite() => {
            out.push(3);
            out.extend_from_slice(&number.to_bits().to_be_bytes());
        }
        Json::Str(text) => {
            out.push(4);
            let len = u32::try_from(text.len())
                .map_err(|_| "Raft configuration snapshot string is too large")?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(text.as_bytes());
        }
        Json::Arr(items) => {
            out.push(5);
            let count = u32::try_from(items.len())
                .map_err(|_| "Raft configuration snapshot array is too large")?;
            out.extend_from_slice(&count.to_be_bytes());
            for item in items {
                encode_raft_snapshot_value(item, out, depth + 1)?;
            }
        }
        Json::Obj(fields) => {
            out.push(6);
            let count = u32::try_from(fields.len())
                .map_err(|_| "Raft configuration snapshot table is too large")?;
            out.extend_from_slice(&count.to_be_bytes());
            for (key, value) in fields {
                let len = u16::try_from(key.len())
                    .map_err(|_| "Raft configuration snapshot table key is too long")?;
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(key.as_bytes());
                encode_raft_snapshot_value(value, out, depth + 1)?;
            }
        }
        _ => return Err("Raft configuration snapshot has an unsupported value type".into()),
    }
    Ok(())
}

fn decode_raft_snapshot_value<'a>(
    bytes: &'a [u8],
    pos: &mut usize,
    depth: usize,
) -> Result<Json<'a>, String> {
    if depth > MAX_RAFT_VALUE_DEPTH {
        return Err("Raft configuration snapshot value is nested too deeply".into());
    }
    let tag = *raft_snapshot_take(bytes, pos, 1)?
        .first()
        .ok_or("Raft configuration snapshot value has no tag")?;
    match tag {
        0 if depth == 0 => Ok(Json::Null),
        1 => Ok(Json::Bool(false)),
        2 => Ok(Json::Bool(true)),
        3 => {
            let bits = u64::from_be_bytes(
                raft_snapshot_take(bytes, pos, 8)?
                    .try_into()
                    .map_err(|_| "Raft configuration snapshot number is not 8 bytes long")?,
            );
            let number = f64::from_bits(bits);
            number
                .is_finite()
                .then_some(Json::Num(number))
                .ok_or_else(|| "Raft configuration snapshot number is not finite".into())
        }
        4 => {
            let len = raft_snapshot_take_u32(bytes, pos)? as usize;
            let text = std::str::from_utf8(raft_snapshot_take(bytes, pos, len)?)
                .map_err(|_| "Raft configuration snapshot string is not UTF-8")?;
            Ok(Json::Str(text.into()))
        }
        // Not checked: every item takes at least a byte of the snapshot.
        5 => {
            let count = raft_snapshot_take_u32(bytes, pos)? as usize;
            let mut items = Vec::with_capacity(count.min(1_024));
            for _ in 0..count {
                items.push(decode_raft_snapshot_value(bytes, pos, depth + 1)?);
            }
            Ok(Json::Arr(items))
        }
        6 => {
            let count = raft_snapshot_take_u32(bytes, pos)? as usize;
            let mut fields = Vec::with_capacity(count.min(1_024));
            let mut seen = std::collections::HashSet::new();
            for _ in 0..count {
                let len = raft_snapshot_take_u16(bytes, pos)? as usize;
                let key = std::str::from_utf8(raft_snapshot_take(bytes, pos, len)?)
                    .map_err(|_| "Raft configuration snapshot table key is not UTF-8")?;
                if !seen.insert(key) {
                    return Err("Raft configuration snapshot table has a duplicate key".into());
                }
                let value = decode_raft_snapshot_value(bytes, pos, depth + 1)?;
                fields.push((key.into(), value));
            }
            Ok(Json::Obj(fields))
        }
        _ => Err("Raft configuration snapshot value has an invalid tag".into()),
    }
}

fn raft_snapshot_take<'a>(
    bytes: &'a [u8],
    pos: &mut usize,
    len: usize,
) -> Result<&'a [u8], String> {
    let end = pos
        .checked_add(len)
        .ok_or("Raft configuration snapshot offset is out of range")?;
    let value = bytes
        .get(*pos..end)
        .ok_or("Raft configuration snapshot is truncated")?;
    *pos = end;
    Ok(value)
}

fn raft_snapshot_take_u16(bytes: &[u8], pos: &mut usize) -> Result<u16, String> {
    Ok(u16::from_be_bytes(
        raft_snapshot_take(bytes, pos, 2)?
            .try_into()
            .map_err(|_| "Could not read a 16-bit integer from the Raft configuration snapshot")?,
    ))
}

fn raft_snapshot_take_u32(bytes: &[u8], pos: &mut usize) -> Result<u32, String> {
    Ok(u32::from_be_bytes(
        raft_snapshot_take(bytes, pos, 4)?
            .try_into()
            .map_err(|_| "Could not read a 32-bit integer from the Raft configuration snapshot")?,
    ))
}

fn take_patch(json: Json<'_>) -> Option<Vec<Field<'_>>> {
    let Json::Obj(fields) = json else {
        return None;
    };
    match fields.into_iter().find(|(key, _)| key == "patch")? {
        (_, Json::Obj(patch)) => Some(patch),
        _ => None,
    }
}

fn raft_command(patch: Vec<Field>) -> Vec<u8> {
    format!(r#"{{"patch":{}}}"#, Json::Obj(patch)).into_bytes()
}

/// Unknown fields are skipped; a command old versions must not skip omits `patch`.
fn decode_raft_command_patch(data: &[u8]) -> Result<Vec<Field<'_>>, String> {
    let text = std::str::from_utf8(data)
        .map_err(|error| format!("Raft command is not valid UTF-8: {error}"))?;
    let json =
        json::parse(text).map_err(|error| format!("Raft command JSON is invalid: {error}"))?;
    let mut patch = take_patch(json).ok_or("The Raft configuration change has no patch object")?;
    if patch.is_empty() {
        return Err("The Raft configuration change names no setting".into());
    }
    validate_raft_patch_scope(&patch)?;
    materialize_mode_acl_patch(&mut patch)?;
    Ok(patch)
}

fn raft_patch_edit(text: &str, patch: &[Field]) -> Result<String, String> {
    let edits = patch
        .iter()
        .map(|(key, value)| {
            let literal = match value {
                // Deletes the key; an empty value would not restore the default.
                Json::Null => None,
                value => Some(json_to_raft_toml_literal(value, 0)?),
            };
            Ok((&**key, literal))
        })
        .collect::<Result<Vec<_>, String>>()?;
    edit_config_keys(text, &edits)
}

/// An entry that fails to apply stops Raft on every node, so it must apply here first.
pub(crate) fn propose_config_patch(body: &str) -> Result<u64, String> {
    let command = raft_command(decode_raft_command_patch(body.as_bytes())?);
    let (handle, context) = RAFT
        .lock_recover()
        .as_ref()
        .map(|runtime| (runtime.handle.clone(), runtime.apply.clone()))
        .ok_or("Raft is not configured")?;
    let _proposal = cluster_proposal_lock().lock_recover();
    Ok(handle.propose(&command, |entry| {
        let (config, snapshot_bytes) = context.after(entry)?;
        crate::apply::preflight::runtime_preflight(&config)
            .map_err(|e| format!("The changed configuration is invalid: {e}"))?;
        Ok(snapshot_bytes)
    })?)
}

pub(crate) fn change_voters(body: &str) -> Result<u64, ChangeError> {
    let change = voter_change(body).map_err(ChangeError::Invalid)?;
    let running = RAFT
        .lock_recover()
        .as_ref()
        .map(|runtime| runtime.handle.clone());
    let handle = running.ok_or_else(|| ChangeError::Refused("Raft is not configured".into()))?;
    handle.change_voters(change).map_err(|error| match error {
        ProposalError::Undetermined(reason) => ChangeError::Failed(reason),
        error => ChangeError::Refused(error.to_string()),
    })
}

fn voter_change(body: &str) -> Result<VoterChange, String> {
    let body = onetdns_core::json::parse(body)
        .map_err(|error| format!("Invalid JSON request body: {error}"))?;
    let node = |key| body.get(key).and_then(Json::as_u64).filter(|id| *id != 0);
    match (node("add"), node("remove")) {
        (Some(id), None) => Ok(VoterChange::Add(id)),
        (None, Some(id)) => Ok(VoterChange::Remove(id)),
        _ => Err("Give either `add` or `remove` with a node number".into()),
    }
}

fn apply_raft_patch_locked(context: &RaftApplyContext, patch: &[Field]) -> Result<(), String> {
    let generation = context.generation.lock_recover().clone();
    let mode = apply_config_edit_smart_locked(
        &context.path,
        &context.prev,
        &context.applied,
        &generation.reload,
        &generation.hot_apply,
        EditOrigin::Cluster,
        |text: &str| raft_patch_edit(text, patch),
    )?
    .mode;
    match mode {
        ConfigApplyMode::NotRunning(error) => onetdns_core::error!(
            event = "raft.config_not_running",
            keys = patch.len(),
            %error,
            "Saved configuration replicated through Raft, but this node could not run it; the configuration that ran last keeps serving"
        ),
        mode => onetdns_core::info!(
            event = "raft.config_applied",
            keys = patch.len(),
            mode = mode.as_str(),
            "Applied configuration replicated through Raft"
        ),
    }
    Ok(())
}

/// Spliced into the text: parsed, node numbers would pass through f64 and round.
pub(crate) fn with_raft_identity(status: &str, config: &Config) -> String {
    let public_key = config.raft_node_seeds().ok().map(|(seed, next)| {
        to_hex(&onetdns_cluster::transport::node_public_key(
            &next.unwrap_or(seed),
        ))
    });
    let peer_entry = match (&public_key, &config.cluster_raft_listen) {
        (Some(key), Some(listen)) => Some(format!("{}@{listen}#{key}", config.cluster_node_id)),
        _ => None,
    };
    let Some(fields) = status.trim_end().strip_suffix('}') else {
        return status.to_string();
    };
    let comma = if fields.trim_end().ends_with('{') {
        ""
    } else {
        ","
    };
    format!(
        "{fields}{comma}\"identity\":{{\"node_id\":{},\"public_key\":{},\"peer_entry\":{}}}}}",
        config.cluster_node_id,
        nullable(public_key.map(escape)),
        nullable(peer_entry.map(escape))
    )
}

pub(crate) fn standalone_cluster_status_json(backend: &str, listeners: usize) -> String {
    onetdns_control::cluster_status_without_raft(
        "standalone",
        backend,
        listeners,
        Some(onetdns_core::VERSION),
        "",
    )
}

pub(crate) fn peer_cluster_status_json(
    peers: &[String],
    backend: &str,
    listeners: usize,
    resolver: &onetdns_http::HostResolver,
) -> String {
    let probes: Vec<_> = peers
        .iter()
        .map(|url| {
            let probe_url = url.clone();
            let resolver = resolver.clone();
            let spawned = std::thread::Builder::new()
                .name("cluster-probe".into())
                .spawn(move || {
                    let base = probe_url.trim_end_matches('/');
                    let started = std::time::Instant::now();
                    let url = format!("{base}/healthz");
                    let healthy = onetdns_http::get(&url, Some(2 * INITIAL_TIMEOUT))
                        .resolver(resolver)
                        .call()
                        .is_ok_and(|response| {
                            response.status == 200
                                && response.into_bytes().is_ok_and(|body| *body == *b"ok")
                        });
                    (healthy, started.elapsed())
                });
            if let Err(error) = &spawned {
                onetdns_core::warn!(
                    event = "cluster.peer_probe_spawn_failed",
                    peer = %url,
                    error = %error,
                    "Could not start the peer health probe thread"
                );
            }
            (url, spawned.ok())
        })
        .collect();

    let items: Vec<String> = probes
        .into_iter()
        .map(|(url, handle)| {

            let outcome = handle.and_then(|handle| handle.join().ok());
            let healthy = outcome.map(|(healthy, _)| healthy).unwrap_or(false);
            let rtt = match outcome {
                Some((true, elapsed)) => elapsed.as_millis().to_string(),
                _ => "null".to_string(),
            };
            format!(
                "{{\"id\":null,\"url\":{},\"healthy\":{healthy},\"role\":\"member\",\"rtt_ms\":{rtt},\"match_index\":null,\"majority_without\":null,\"version\":null}}",
                onetdns_core::json::escape(url)
            )
        })
        .collect();
    onetdns_control::cluster_status_without_raft(
        "member",
        backend,
        listeners,
        Some(onetdns_core::VERSION),
        &items.join(","),
    )
}

#[cfg(test)]
#[path = "../tests/unit/cluster.rs"]
mod tests;
