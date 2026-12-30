//! Raft cluster runtime and config writes routed through the cluster.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use onetdns_cluster::transport::{ApplyError, Peer, RaftHandle, RaftServer, StateMachine};
use onetdns_config::{Config, RaftPeer};
use onetdns_core::{to_hex, MutexExt};
use sha2::{Digest, Sha256};

use crate::config::edit::{
    copy_config_keys, edit_config_keys, json_to_raft_toml_literal, materialize_mode_acl_patch,
    toml_value_to_json, MAX_RAFT_VALUE_DEPTH,
};
use crate::config::keys;
use crate::config::{
    apply_config_edit_smart_locked, changed_config_keys, config_write_lock, write_config_text,
    ConfigApplyMode, ConfigWriteGuard, EditOrigin, HotConfigApply,
};
use crate::generation::ConfigTextSlot;

#[derive(Clone, PartialEq, Eq)]
struct RaftRuntimeIdentity {
    node_id: u64,
    listen: SocketAddr,
    peers: HashMap<u64, Peer>,
    /// Must differ per node.
    node_seed: [u8; 32],
    next_node_seed: Option<[u8; 32]>,
    /// Fingerprint of the cluster secret, for spotting config changes.
    secret_digest: [u8; 32],
    /// Where the consensus state persists.
    state_path: PathBuf,
}

#[derive(Clone)]
struct RaftGenerationApply {
    /// Set to make the config reload.
    reload: Arc<std::sync::atomic::AtomicBool>,
    hot_apply: HotConfigApply,
}

/// Applies Raft log entries and keeps the state they build; its generation part is replaced at
/// each generation.
struct RaftApplyContext {
    path: Option<PathBuf>,
    /// For rollback.
    prev: ConfigTextSlot,
    /// The last config text that applied successfully.
    applied: ConfigTextSlot,
    generation: Mutex<RaftGenerationApply>,
    /// What the applied entries agreed on; a proposal is checked against it.
    state: Mutex<RaftConfigSnapshot>,
    /// Set when this node's Raft stops; see [`Self::stop_waiting`].
    stopping: std::sync::atomic::AtomicBool,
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
            stopping: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Makes the apply thread give up a wait for the config write lock, and so the entry it was
    /// applying: whoever stops Raft may hold that lock while it waits for the thread to end.
    fn stop_waiting(&self) {
        self.stopping
            .store(true, std::sync::atomic::Ordering::Release);
        config_write_lock().wake();
    }

    /// The config write lock, unless this node's Raft stops while it waits.
    fn write_lock(&self) -> Result<ConfigWriteGuard<'static>, ApplyError> {
        config_write_lock()
            .lock_unless(&self.stopping)
            .ok_or(ApplyError::Stopping)
    }

    /// A new generation checks whether the config file changed while it started, and if so marks a
    /// reload. The comparison and the swap happen under one config write lock: applying reads the
    /// generation under the same lock, so releasing it between them would let a change arriving in
    /// between reach only the old generation and escape the file comparison too.
    ///
    /// `expected_text`: the config text this generation read. None means the caller already holds
    /// the config write lock, as hot apply does: it calls with the lock held and the current file
    /// contents, so locking again here would deadlock, and comparing against the boot text would
    /// see the file changed since boot and restart the whole service.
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
            crate::threads::raise(&generation.reload);
        }
        Ok(changed_during_start)
    }

    /// `current` with each key that differs between `before` and `after` set back: to the value the
    /// cluster agreed on, or to its value in `before` where the cluster never set one.
    fn reverted(&self, before: &str, after: &str, current: &str) -> Result<String, String> {
        let agreed = self.state.lock_recover();
        let keys = changed_config_keys(before, after)?;
        let patch: Vec<_> = keys
            .iter()
            .filter_map(|key| Some((key.clone(), agreed.values.get(key)?.clone())))
            .collect();
        let own: Vec<&str> = keys
            .iter()
            .filter(|key| !agreed.values.contains_key(*key))
            .map(String::as_str)
            .collect();
        copy_config_keys(&raft_patch_edit(current, &patch)?, before, &own)
    }

    /// Reverts the request [`RequestRecord`] recorded, when the last run stopped before the
    /// cluster took or refused it. Runs as a generation starts, before it compares the file with
    /// the text it read, so the change reloads the generation.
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
            write_config_text(path, &reverted, &current)?;
        }
        std::fs::remove_file(&record).map_err(|error| format!("{}: {error}", record.display()))
    }

    /// Undoes a request the cluster did not take: each key it changed goes back to the value the
    /// cluster agreed on, or to its value before the request where the cluster never set one.
    /// `after`: the file as the request left it, when that could be read. `previous_slot`: the
    /// rollback text from before the request; restoring it too keeps the config rollback API from
    /// reapplying the change.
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

    /// The file and the state change under one config write lock, so a revert never sees one
    /// without the other.
    fn apply_command(&self, data: &[u8]) -> Result<(), ApplyError> {
        let patch = decode_raft_command_patch(data)?;
        let _write_guard = self.write_lock()?;
        apply_raft_patch_locked(self, &patch)?;
        self.state.lock_recover().merge(patch);
        Ok(())
    }

    /// Refuses an entry that would not apply here or would leave a state the snapshot cannot hold;
    /// otherwise the config it would leave this node with. Applying writes values in its own form,
    /// which can be longer than the form a request wrote, so the leader's own file is checked too.
    fn config_after(&self, entry: &[u8]) -> Result<Config, String> {
        let patch = decode_raft_command_patch(entry)?;
        self.state.lock_recover().check_change(&patch)?;
        let path = self
            .path
            .as_deref()
            .ok_or("There is no configuration file for a Raft change to apply to")?;
        let current =
            onetdns_core::SecretString::from(Config::read_text(path).map_err(|e| e.to_string())?);
        let edited = onetdns_core::SecretString::from(raft_patch_edit(&current, &patch)?);
        Config::from_toml_str(&edited)
            .map_err(|e| format!("The changed configuration is invalid: {e}"))
    }
}

/// The config keys the cluster agreed on, applied to this node's config file.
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
        let next = RaftConfigSnapshot::decode(snapshot)?;
        let _write_guard = self.context.write_lock()?;
        if !next.values.is_empty() {
            apply_raft_patch_locked(&self.context, &next.patch())?;
        }
        *self.context.state.lock_recover() = next;
        Ok(())
    }
}

struct RaftRuntime {
    identity: RaftRuntimeIdentity,
    apply: Arc<RaftApplyContext>,
    handle: RaftHandle,
}

impl RaftRuntime {
    fn stop(self) {
        self.apply.stop_waiting();
        self.handle.shutdown();
    }
}

type RaftSlot = Mutex<Option<RaftRuntime>>;

/// The cluster node this process runs.
static RAFT: RaftSlot = Mutex::new(None);

/// None when not running.
pub fn raft_handle() -> Option<RaftHandle> {
    RAFT.lock_recover()
        .as_ref()
        .map(|runtime| runtime.handle.clone())
}

pub(crate) fn stop_raft() {
    stop(&RAFT);
}

/// Stops the running node when a DNS listener or the dashboard of `next` takes its port, so they
/// can open before it starts again where `next` puts it.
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

/// Stops the cluster node at process exit.
pub(crate) struct RaftProcessCleanup;

impl Drop for RaftProcessCleanup {
    fn drop(&mut self) {
        stop_raft();
    }
}

/// Starts the cluster node `cfg` asks for, keeps the one running when it is the same node, and
/// stops it when `cfg` asks for none. A kept leader stays leader, so a new generation does not
/// cost the cluster an election.
#[expect(clippy::too_many_lines)]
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
    let listen = cfg.raft_listen().map_err(|error| error.to_string())?;
    let mut peers = HashMap::new();
    for peer in cfg.raft_peers().map_err(|error| error.to_string())? {
        let RaftPeer {
            id,
            address,
            public_key,
        } = peer;
        peers.insert(
            id,
            Peer {
                address,
                public_key,
            },
        );
    }
    let (node_seed, next_node_seed) = cfg.raft_node_seeds().map_err(|error| error.to_string())?;
    let state_path = path
        .as_ref()
        .map(|config_path| {
            std::path::PathBuf::from(format!(
                "{}.raft-{}.state",
                config_path.display(),
                cfg.cluster_node_id
            ))
        })
        .unwrap_or_else(|| {
            std::path::PathBuf::from(format!("onetdns.raft-{}.state", cfg.cluster_node_id))
        });
    let identity = RaftRuntimeIdentity {
        node_id: cfg.cluster_node_id,
        listen,
        peers: peers.clone(),
        node_seed,
        next_node_seed,
        secret_digest: Sha256::digest(cfg.cluster_raft_secret.as_bytes()).into(),
        state_path: state_path.clone(),
    };

    {
        let running = slot.lock_recover();
        if let Some(runtime) = running
            .as_ref()
            .filter(|runtime| runtime.identity == identity)
        {
            let apply = runtime.apply.clone();
            drop(running);
            let changed_during_start = apply.install_generation(expected_text, generation)?;
            onetdns_core::info!(
                event = "raft.consensus_reused",
                node = cfg.cluster_node_id,
                changed_during_start,
                "Keeping the running Raft node for the new configuration"
            );
            return Ok(());
        }
    }

    stop(slot);

    let node = onetdns_cluster::RaftNode::new_persistent(
        cfg.cluster_node_id,
        peers.keys().copied().collect(),
        onetdns_cluster::Config::new(MAX_RAFT_COMMAND_BYTES),
        state_path.clone(),
    )
    .map_err(|error| {
        format!(
            "Could not recover Raft state from disk ({}): {error}",
            state_path.display()
        )
    })?;
    let mut state = match node.snapshot() {
        Some(snapshot) => RaftConfigSnapshot::decode(&snapshot.data)?,
        None => RaftConfigSnapshot::default(),
    };
    for entry in node.applied_entries_after_snapshot() {
        if !entry.data.is_empty() {
            state.merge(decode_raft_command_patch(&entry.data)?);
        }
    }
    let context = Arc::new(RaftApplyContext::new(
        path.clone(),
        prev,
        applied,
        generation.clone(),
        state,
    ));
    // Hot apply holds the config write lock, and only a stopped process leaves a request pending.
    if expected_text.is_some() {
        if let Err(error) = context.revert_pending() {
            onetdns_core::error!(event = "raft.pending_revert_failed", %error, "Could not revert a management request the last run stopped in before Raft took it; this node keeps it until the key changes again");
        }
    }
    let changed_during_start = context.install_generation(expected_text, generation)?;
    let listener = onetdns_core::listen::tcp(listen)
        .map_err(|error| format!("Could not open the Raft listening address {listen}: {error}"))?;
    let handle = RaftServer {
        version: crate::update::VERSION,
        listener,
        peers,
        node,
        tick: Duration::from_millis(50),
        secret: cfg.cluster_raft_secret.as_bytes(),
        seed: &node_seed,
        next_seed: next_node_seed.as_ref(),
    }
    .spawn(ReplicatedConfig {
        context: context.clone(),
    })
    .map_err(|error| format!("Could not start Raft: {error}"))?;
    *slot.lock_recover() = Some(RaftRuntime {
        identity,
        apply: context,
        handle,
    });
    onetdns_core::info!(event = "raft.consensus_started",
        node = cfg.cluster_node_id,
        listen = %listen,
        peers = cfg.cluster_raft_peers.len(),
        changed_during_start,
        "Starting Raft cluster consensus (leader election and log replication)"
    );
    Ok(())
}

/// Brings the cluster node in line with the config, as [`ensure_raft_runtime`] does. The second
/// argument is the raw text to check against the agreed config: a generation start passes the text
/// that opened the generation, and a hot-apply restart has none.
pub(crate) type RaftRestart =
    Arc<dyn Fn(&Config, Option<&str>) -> Result<(), String> + Send + Sync>;

pub(crate) fn raft_restart(
    path: Option<PathBuf>,
    prev: ConfigTextSlot,
    applied: ConfigTextSlot,
    reload: Arc<std::sync::atomic::AtomicBool>,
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

/// Rejects per-node settings: replicating them would give every node the same secret or overlapping
/// identities. Anything but the exact name of a shared setting is rejected too, since a key that is
/// not a setting name can carry text that sets a per-node one.
pub(crate) fn validate_raft_patch_scope(value: &onetdns_core::json::Json) -> Result<(), String> {
    let onetdns_core::json::Json::Obj(pairs) = value else {
        return Err("A configuration change sent through Raft must be a JSON object".to_string());
    };
    for (key, _) in pairs {
        if keys::node_local(key) {
            return Err(format!(
                "{key} is a per-node setting and cannot be replicated through Raft; set it on each node"
            ));
        }
        if !keys::shared(key) {
            return Err(format!("{key:?} is not a setting the cluster shares"));
        }
    }
    Ok(())
}

/// Requests that change cluster-shared config. Config edits are judged by the keys in the body, so
/// an edit touching only per-node settings passes on a follower. A body that does not parse is not
/// rejected here; request handling answers it with a body error.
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
        "/v1/config/set" => match onetdns_core::json::parse(body) {
            Ok(onetdns_core::json::Json::Obj(fields)) => {
                fields.iter().any(|(key, _)| !keys::node_local(key))
            }
            _ => false,
        },
        "/v1/config/apply" => match onetdns_config::toml::parse(body) {
            Ok(onetdns_config::toml::Value::Table(fields)) => {
                fields.keys().any(|key| !keys::node_local(key))
            }
            _ => false,
        },
        _ => false,
    }
}

/// Serializes cluster proposals; separate from the config write lock.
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

/// Names the leader when known.
fn cluster_not_leader_message(leader: Option<u64>) -> String {
    match leader {
        Some(id) => format!(
            "This node is not the Raft leader, so cluster-wide settings cannot be changed here; make the change on the dashboard of node {id}, the current leader"
        ),
        None => "The cluster has no Raft leader, so cluster-wide settings cannot be changed; a majority of its nodes must be connected to elect one".to_string(),
    }
}

/// Shared settings that differ between the two config texts, with their new values; a removed key's
/// value is null. Empty when nothing changed.
fn cluster_config_changes(
    before: &str,
    after: &str,
) -> Result<Vec<(String, onetdns_core::json::Json)>, String> {
    let keys: Vec<String> = changed_config_keys(before, after)?
        .into_iter()
        .filter(|key| !keys::node_local(key))
        .collect();
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    let parsed = onetdns_config::toml::parse(after)?;
    keys.into_iter()
        .map(|key| {
            let value = match parsed.get(&key) {
                Some(value) => toml_value_to_json(value)?,
                None => onetdns_core::json::Json::Null,
            };
            Ok((key, value))
        })
        .collect()
}

/// Routes a state-changing management request through Raft. The leader handles the request first
/// and, if shared config changed, proposes the new values; when the proposal fails, the keys the
/// request changed revert and the request fails. Handling first lets every request take one path:
/// requests edit the config file in different ways, and comparing the file before and after covers
/// them all.
///
/// A follower rejects requests that change shared config before handling them. If one not caught in
/// advance changed shared config anyway, it is reverted and rejected, since a value changed on a
/// follower would be overwritten at the next commit and the nodes would diverge.
///
/// The proposal waits for the commit without the config write lock, because applying a committed
/// entry takes that lock; the proposal lock keeps proposals in order.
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
            let command = raft_command(onetdns_core::json::Json::Obj(changes));
            // Even when the outcome is unknown, this node's change is reverted: if it commits
            // later, applying writes it to this node again and all nodes agree; if it is dropped,
            // the reverted state is right.
            match handle.propose(command, |entry| {
                context.config_after(entry).map(drop)
            }) {
                Ok(_) => return response,
                Err(onetdns_cluster::transport::ProposalError::Refused(reason)) => (
                    "409 Conflict",
                    format!("The Raft cluster cannot take this change, so it was reverted: {reason}"),
                ),
                Err(onetdns_cluster::transport::ProposalError::Undetermined(error)) => (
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

/// The config text from before a management request, next to the config file until the cluster
/// takes or refuses the request: a node that stops in between reverts the request when it starts
/// again ([`RaftApplyContext::revert_pending`]).
struct RequestRecord(Option<PathBuf>);

impl RequestRecord {
    fn path(config: &std::path::Path) -> PathBuf {
        let mut path = config.as_os_str().to_owned();
        path.push(".raft-pending");
        PathBuf::from(path)
    }

    /// The text holds the config's secrets, so only this account may read it.
    fn record(config: &std::path::Path, before: &str) -> Result<Self, String> {
        let path = Self::path(config);
        crate::atomic_file::atomic_write_private(&path, before.as_bytes()).map_err(|error| {
            format!(
                "Could not record the configuration before the request in {}: {error}",
                path.display()
            )
        })?;
        Ok(Self(Some(path)))
    }

    /// Leaves the record for the next start: the file may still hold the request.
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

/// The agreed config keys. A later release adds values after them instead of changing their
/// format (`onetdns_cluster::raft::skip_later_values`).
#[derive(Default)]
struct RaftConfigSnapshot {
    values: std::collections::BTreeMap<String, onetdns_core::json::Json>,
}

impl RaftConfigSnapshot {
    /// Later entries win.
    fn merge(&mut self, patch: Vec<(String, onetdns_core::json::Json)>) {
        self.values.extend(patch);
    }

    /// Refuses a change after which the state could not be snapshotted.
    fn check_change(&self, patch: &[(String, onetdns_core::json::Json)]) -> Result<(), String> {
        let mut next = Self {
            values: self.values.clone(),
        };
        next.merge(patch.to_vec());
        next.encode().map(drop)
    }

    /// An empty state encodes too: a log of only new leaders' empty entries still comes due for a
    /// snapshot.
    fn encode(&self) -> Result<Vec<u8>, String> {
        if self.values.len() > MAX_RAFT_KEYS {
            return Err("Raft configuration snapshot has too many entries".into());
        }
        let mut out = Vec::new();
        out.extend_from_slice(RAFT_CONFIG_SNAPSHOT_MAGIC);
        out.extend_from_slice(&(self.values.len() as u32).to_be_bytes());
        for (key, value) in &self.values {
            let len = u16::try_from(key.len())
                .map_err(|_| "Raft configuration snapshot key is too long")?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(key.as_bytes());
            encode_raft_snapshot_value(value, &mut out, 0)?;
            if out.len() > onetdns_cluster::raft::MAX_SNAPSHOT_BYTES {
                return Err("Raft configuration snapshot exceeds the size limit".into());
            }
        }
        Ok(out)
    }

    fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > onetdns_cluster::raft::MAX_SNAPSHOT_BYTES
            || bytes.get(..RAFT_CONFIG_SNAPSHOT_MAGIC.len())
                != Some(RAFT_CONFIG_SNAPSHOT_MAGIC.as_slice())
        {
            return Err("Raft configuration snapshot has an invalid header".into());
        }
        let mut pos = RAFT_CONFIG_SNAPSHOT_MAGIC.len();
        let count = raft_snapshot_take_u32(bytes, &mut pos)? as usize;
        if count > MAX_RAFT_KEYS {
            return Err("Raft configuration snapshot has too many entries".into());
        }
        let mut values = std::collections::BTreeMap::new();
        for _ in 0..count {
            let key_len = raft_snapshot_take_u16(bytes, &mut pos)? as usize;
            let key = std::str::from_utf8(raft_snapshot_take(bytes, &mut pos, key_len)?)
                .map_err(|_| "Raft configuration snapshot key is not UTF-8")?
                .to_string();
            let value = decode_raft_snapshot_value(bytes, &mut pos, 0)?;
            if values.insert(key, value).is_some() {
                return Err("Raft configuration snapshot has a duplicate key".into());
            }
        }
        onetdns_cluster::raft::skip_later_values(&bytes[pos..], "Raft configuration snapshot")?;
        let patch = onetdns_core::json::Json::Obj(
            values
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
        );
        validate_raft_patch_scope(&patch)?;
        for value in values.values() {
            if !matches!(value, onetdns_core::json::Json::Null) {
                json_to_raft_toml_literal(value, 0)?;
            }
        }
        Ok(Self { values })
    }

    fn patch(&self) -> Vec<(String, onetdns_core::json::Json)> {
        self.values
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect()
    }
}

/// A top-level null is kept, since it records agreement to delete the key. Arrays and tables nest
/// as in the config file, up to a depth limit.
fn encode_raft_snapshot_value(
    value: &onetdns_core::json::Json,
    out: &mut Vec<u8>,
    depth: usize,
) -> Result<(), String> {
    use onetdns_core::json::Json;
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

fn decode_raft_snapshot_value(
    bytes: &[u8],
    pos: &mut usize,
    depth: usize,
) -> Result<onetdns_core::json::Json, String> {
    use onetdns_core::json::Json;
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
            Ok(Json::Str(text.to_string()))
        }
        // Counts are not checked: every item takes at least a byte of the bounded snapshot.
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
            let mut fields: Vec<(String, Json)> = Vec::with_capacity(count.min(1_024));
            let mut seen = std::collections::HashSet::new();
            for _ in 0..count {
                let len = raft_snapshot_take_u16(bytes, pos)? as usize;
                let key = std::str::from_utf8(raft_snapshot_take(bytes, pos, len)?)
                    .map_err(|_| "Raft configuration snapshot table key is not UTF-8")?;
                if !seen.insert(key) {
                    return Err("Raft configuration snapshot table has a duplicate key".into());
                }
                let value = decode_raft_snapshot_value(bytes, pos, depth + 1)?;
                fields.push((key.to_string(), value));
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

/// The patch of a `/v1/cluster/propose` body, whose other fields the router has refused.
pub(crate) fn parse_cluster_proposal(body: &str) -> Result<onetdns_core::json::Json, String> {
    let json = onetdns_core::json::parse(body)
        .map_err(|error| format!("Could not parse the JSON request body: {error}"))?;
    let Some(patch @ onetdns_core::json::Json::Obj(entries)) = json.get("patch") else {
        return Err("A Raft configuration change must contain a patch object".into());
    };
    if entries.is_empty() || entries.len() > MAX_RAFT_KEYS {
        return Err("A Raft configuration change has too many or too few entries".into());
    }
    Ok(patch.clone())
}

/// A change names each shared setting at most once: JSON refuses a repeated key and the scope
/// check any other name. The agreed state merges changes by key, so it holds no more.
const MAX_RAFT_KEYS: usize = keys::SHARED.count;

/// Room for a change to shared settings that writes at most `MAX_CHANGE_BYTES`, wrapped as the log
/// entry `raft_command` writes.
const MAX_RAFT_COMMAND_BYTES: usize =
    crate::config::edit::max_patch_bytes(&keys::SHARED) + r#"{"patch":}"#.len();

/// The entry a patch goes into the log as, in the form `MAX_RAFT_COMMAND_BYTES` counts.
fn raft_command(patch: onetdns_core::json::Json) -> Vec<u8> {
    onetdns_core::json::Json::Obj(vec![("patch".to_string(), patch)])
        .to_text()
        .into_bytes()
}

/// Fields next to `patch` that this version does not know are skipped. A command older versions
/// must not skip goes without `patch`, so they refuse it.
fn decode_raft_command_patch(
    data: &[u8],
) -> Result<Vec<(String, onetdns_core::json::Json)>, String> {
    let text = std::str::from_utf8(data)
        .map_err(|error| format!("Raft command is not valid UTF-8: {error}"))?;
    let json = onetdns_core::json::parse_with_limit(text, MAX_RAFT_COMMAND_BYTES)
        .map_err(|error| format!("Raft command JSON is invalid: {error}"))?;
    let patch_value = json
        .get("patch")
        .ok_or_else(|| "The Raft configuration change has no patch object".to_string())?;
    let onetdns_core::json::Json::Obj(patch) = patch_value else {
        return Err("The Raft configuration change has no patch object".into());
    };
    // Counted before the scope check, so a long patch costs no key lookups.
    if patch.is_empty() || patch.len() > MAX_RAFT_KEYS {
        return Err("A Raft configuration change has too many or too few entries".into());
    }
    validate_raft_patch_scope(patch_value)?;
    let mut patch = patch.clone();
    materialize_mode_acl_patch(&mut patch)?;
    Ok(patch)
}

fn raft_patch_edit(
    text: &str,
    patch: &[(String, onetdns_core::json::Json)],
) -> Result<String, String> {
    let edits = patch
        .iter()
        .map(|(key, value)| {
            let literal = match value {
                // null is agreement to delete the key; writing an empty value would not restore
                // the default.
                onetdns_core::json::Json::Null => None,
                value => Some(json_to_raft_toml_literal(value, 0)?),
            };
            Ok((key.as_str(), literal))
        })
        .collect::<Result<Vec<_>, String>>()?;
    edit_config_keys(text, &edits)
}

/// Handles `/v1/cluster/propose`. Every node applies a committed entry, and one that fails to
/// apply stops Raft on each of them, so the patch must apply here before it is proposed. No request
/// handler has checked these values, so the runtime checks run too.
pub(crate) fn propose_config_patch(body: &str) -> Result<u64, String> {
    let command = raft_command(parse_cluster_proposal(body)?);
    let (handle, context) = RAFT
        .lock_recover()
        .as_ref()
        .map(|runtime| (runtime.handle.clone(), runtime.apply.clone()))
        .ok_or("Raft is not configured")?;
    let _proposal = cluster_proposal_lock().lock_recover();
    Ok(handle.propose(command, |entry| {
        crate::config::preflight::runtime_preflight(&context.config_after(entry)?)
            .map_err(|e| format!("The changed configuration is invalid: {e}"))
    })?)
}

/// With the config write lock already held.
fn apply_raft_patch_locked(
    context: &RaftApplyContext,
    patch: &[(String, onetdns_core::json::Json)],
) -> Result<(), String> {
    if patch.is_empty() || patch.len() > MAX_RAFT_KEYS {
        return Err("Raft configuration state has too many or too few entries".into());
    }
    validate_raft_patch_scope(&onetdns_core::json::Json::Obj(patch.to_vec()))?;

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

/// Adds this node's Raft identity to the cluster status JSON: the public key the other nodes should
/// list, the next key's during a key change, and the ready-to-paste entry for their
/// `cluster_raft_peers`. Shown even before Raft is on as long as a signing key exists, since nodes
/// must know each other's public keys before turning it on. null without a signing key or with a
/// malformed one.
///
/// Added to the text: parsed, the node numbers in `status` would pass through f64 and round.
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
    let text = |value: Option<String>| {
        value.map_or_else(
            || "null".to_string(),
            |value| onetdns_core::json::escape(&value),
        )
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
        text(public_key),
        text(peer_entry)
    )
}

pub(crate) fn standalone_cluster_status_json(backend: &str, listeners: usize) -> String {
    onetdns_control::cluster_status_without_raft(
        "standalone",
        backend,
        listeners,
        Some(crate::update::VERSION),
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
                    let healthy = onetdns_http::get(&url, Some(Duration::from_secs(2)))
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
        Some(crate::update::VERSION),
        &items.join(","),
    )
}

#[cfg(test)]
#[path = "../tests/unit/cluster.rs"]
mod tests;
