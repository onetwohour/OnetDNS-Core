# Clustering — configuration reference

[All configuration topics](README.md) · [Configuration guide](../configuration.md) · [Examples](../examples.md)

## Configuration propagation

Cluster settings control coordination between OnetDNS instances; they do not themselves replace DNS listeners or forwarders. When enabling clustering, document the identity, peer addresses, persistent state and expected failure behavior of every member. Verify changes from one node and observe consistency on peers; do not assume an untested multi-node configuration behaves like a standalone server.

## Options in this chapter

- [Clustering and Raft](#clustering-and-raft)

## Clustering and Raft

### `cluster_peers`

**Type:** array  
**Default:** `[]`

**TOML:**

```toml
cluster_peers = ["https://node2.example.com:8553"]
```

Management addresses of other nodes whose status is shown and with which DHCP leases are shared when running several nodes without Raft. The management token is sent, so use an https:// address unless the node is on the same machine.

### `cluster_raft`

**Type:** boolean  
**Default:** `false`

**TOML:**

```toml
cluster_raft = false
```

Nodes agree on changes and apply the same settings. Settings can be changed only on the leader node, while settings that differ per node, such as listen addresses and certificates, are changed on each node.

A node that cannot run an agreed change, for example because the change conflicts with that node's own settings or something it needs is missing there, still saves the change, keeps serving with the settings that ran last and logs `raft.config_not_running` with the reason. [`GET /v1/config/status`](../API.md#get-v1configstatus) reports it as well. Fix the cause before restarting that node, since it starts only with settings it can run.

### `cluster_node_id`

**Type:** integer  
**Default:** `0`

**TOML:**

```toml
cluster_node_id = 1
```

Numeric ID that identifies this node in the Raft cluster.

### `cluster_raft_listen`

**Type:** string  
**Default:** not set

**TOML:**

```toml
cluster_raft_listen = "0.0.0.0:7001"
```

Address that accepts connections from other Raft nodes.

### `cluster_raft_peers`

**Type:** array  
**Default:** `[]`

**TOML:**

```toml
cluster_raft_peers = ["2@192.0.2.20:7002#0000000000000000000000000000000000000000000000000000000000000000"]
# Replace the 64-zero hexadecimal sample with the peer's real Ed25519 public key.
```

Other nodes taking part in Raft, written as node-number@address:port#public-key. Each node's Cluster screen shows its entry ready to copy.

This list says how to reach a node. Which nodes vote, and so count toward the majority, is agreed on by the cluster and kept on every node. The first leader needs the vote of every listed node, so start all of them the first time. After that, any majority is enough.

To add a node:

1. Add its entry to `cluster_raft_peers` on every node, so that all of them list the same nodes.
2. Start the new node. It copies what the cluster agreed on, but does not vote yet.
3. On the leader, add it to the voting nodes on the Cluster screen or with [`POST /v1/cluster/voters`](../API.md#post-v1clustervoters).

To remove a node, remove it from the voting nodes on the leader first, and then delete its entry on the other nodes. To replace a node, add the new one and then remove the old one. The cluster takes one change at a time, and refuses one that would leave too few voting nodes running.

If more than half of the voting nodes are gone for good, the rest cannot agree on anything, not even on removing them. Start a new cluster from the nodes left: stop them, delete each one's Raft state files (next to the configuration file, ending in `.raft-<node number>.state` and `.raft-<node number>.state.wal`), list only these nodes in `cluster_raft_peers`, and start them all. The settings stay in each node's configuration file; make sure they are the same on all of them first.

### `cluster_raft_secret`

**Type:** string  
**Default:** `""` (empty)

**TOML:**

```toml
cluster_raft_secret = "REPLACE_WITH_CLUSTER_SHARED_SECRET"
```

Shared secret that authenticates and encrypts traffic between Raft nodes. Use the same value on every node.

### `cluster_raft_node_key`

**Type:** string  
**Default:** `""` (empty)

**TOML:**

```toml
cluster_raft_node_key = "REPLACE_WITH_NODE_PRIVATE_KEY"
# Must be valid private key material; the placeholder will not work.
```

Ed25519 private key this node uses to prove its identity, written as 64 hexadecimal digits. Any 32 random bytes work, such as the output of `openssl rand -hex 32`. Must differ on every node.

### `cluster_raft_next_node_key`

**Type:** string  
**Default:** `""` (empty)

**TOML:**

```toml
cluster_raft_next_node_key = "REPLACE_WITH_NEXT_NODE_PRIVATE_KEY"
# Must be valid private key material; the placeholder will not work.
```

The key this node moves to, written like [`cluster_raft_node_key`](#cluster_raft_node_key). While it is set, the node signs its Raft traffic with both keys, so other nodes accept it whichever of the two they list, and the Cluster screen shows its entry with the new public key.

To change a node's key:

1. Set `cluster_raft_next_node_key` on that node.
2. On every other node, replace that node's entry in [`cluster_raft_peers`](#cluster_raft_peers) with the entry its Cluster screen now shows.
3. On that node, set `cluster_raft_node_key` to the new key, then remove `cluster_raft_next_node_key`.

Nodes that still list the old key refuse a node that signs with the new key alone and log `raft.peer_key_unlisted`.
