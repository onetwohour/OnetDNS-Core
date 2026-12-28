//! The OpenAPI document of the control API.

use std::sync::OnceLock;

use onetdns_core::json::{self, Json};

// Adding a path means updating this and regenerating docs/API.md.
const SPEC: &str = r##"{
  "openapi": "3.1.0",
  "info": {
    "title": "OnetDNS Management API",
    "version": "1",
    "description": "OnetDNS management API. Authenticate with a Bearer token or a cookie session. The admin role can change settings; the read-only role can only view and run diagnostics. Setting changes and authentication or authorization failures are recorded in /v1/audit."
  },
  "components": {
    "securitySchemes": {
      "bearer": { "type": "http", "scheme": "bearer" }
    }
  },
  "security": [ { "bearer": [] } ],
  "tags": [
    { "name": "Service", "description": "Liveness and readiness probes and this OpenAPI document. They need no authentication." },
    { "name": "Authentication", "description": "Sign-in sessions, the first admin account, passwords, and API tokens." },
    { "name": "Statistics and logs", "description": "Query statistics, recent queries, the dashboard stream, Prometheus metrics, and the audit log." },
    { "name": "Configuration", "description": "Read, validate, compare, and change the config file and the running config." },
    { "name": "Filtering", "description": "Block and allow rules, blocklist subscriptions, blocked services, safe search, rewrites, access lists, and filter reports." },
    { "name": "Clients", "description": "Per-client policies, and the path tokens that tell DoH clients apart." },
    { "name": "Resolution", "description": "Listen addresses, upstream DNS servers, the response cache, and query diagnostics." },
    { "name": "TLS", "description": "Certificates for encrypted DNS: status, validation, replacement, revocation checks, and ACME issuance." },
    { "name": "Client setup", "description": "DNS stamps and Apple configuration profiles that point clients at this server." },
    { "name": "Zones", "description": "Authoritative zones, their records, and their DNSSEC status." },
    { "name": "DHCP", "description": "DHCP leases and static assignments." },
    { "name": "Cluster", "description": "Cluster node status and Raft config proposals." },
    { "name": "Jobs", "description": "Background jobs. Requests that take long return a job ID to poll here." },
    { "name": "System", "description": "Changes to the host this server runs on: network adapters, firewall rules, the boot service, and the OS DNS client." },
    { "name": "Updates", "description": "Self-update of this node: release checks, installation, and rollback." }
  ],
  "paths": {
    "/healthz": { "get": { "tags": ["Service"], "summary": "Process liveness check", "security": [], "responses": { "200": { "description": "ok" } } } },
    "/openapi.json": { "get": { "tags": ["Service"], "summary": "This OpenAPI spec", "security": [], "responses": { "200": { "description": "OpenAPI 3.1 document" } } } },
    "/v1/auth": { "get": { "tags": ["Authentication"], "summary": "Current authentication state and role", "description": "The control token is for the API only and is never turned into a session cookie. Web console sessions are issued only by /v1/login.", "security": [], "responses": { "200": { "description": "{login_enabled,authenticated,role,user,setup_code_file,route}" } } } },
    "/v1/setup": { "post": { "tags": ["Authentication"], "summary": "Create the first admin account", "description": "Available only while no account exists. Returns 409 once any account exists.", "security": [], "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "user": { "type": "string" }, "password": { "type": "string", "minLength": 15 }, "code": { "type": "string" } }, "required": ["user", "password", "code"], "additionalProperties": false } } } }, "responses": { "200": { "description": "Session cookie and {ok,user,role}" }, "400": { "description": "Username or password does not meet the rules" }, "409": { "description": "An account already exists" } } } },
    "/v1/login": { "post": { "tags": ["Authentication"], "summary": "Sign in with username and password", "security": [], "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "user": { "type": "string" }, "password": { "type": "string" } }, "required": ["user", "password"], "additionalProperties": false } } } }, "responses": { "200": { "description": "Session cookie and {authenticated,role,user}" }, "401": { "description": "Credentials do not match" }, "423": { "description": "100 wrong passwords in a row locked the password; only a new one signs in" }, "429": { "description": "Wrong passwords from this network; {retry_after} seconds until the next attempt, also in Retry-After" }, "503": { "description": "Too many password checks running" } } } },
    "/v1/logout": { "post": { "tags": ["Authentication"], "summary": "End the current sign-in session", "security": [], "responses": { "200": { "description": "{ok:true}" } } } },
    "/v1/stats": { "get": { "tags": ["Statistics and logs"], "summary": "Stats and recent DNS queries", "responses": { "200": { "description": "Cumulative stats and recent queries" }, "401": { "description": "Not authenticated" } } } },
    "/v1/metrics": { "get": { "tags": ["Statistics and logs"], "summary": "Dashboard stats", "responses": { "200": { "description": "{metrics:{...}}" } } } },
    "/v1/queries": { "get": { "tags": ["Statistics and logs"], "summary": "Recent DNS queries", "responses": { "200": { "description": "{recent:[...]}" } } } },
    "/v1/stats/history/{range}": { "get": { "tags": ["Statistics and logs"], "summary": "Total and blocked queries over the last range seconds", "parameters": [ { "name": "range", "in": "path", "required": true, "schema": { "type": "integer", "enum": [60,300,3600,86400,604800] } } ], "responses": { "200": { "description": "{range_secs, bucket_secs, now_ms, points:[{ts_ms, queries, blocked, avg_latency_ms, cache_hit_pct}]}, oldest first. Each point counts bucket_secs from ts_ms on, the last one only up to now_ms, and the first lies before the range. An average is null when nothing was measured" }, "400": { "description": "Unsupported range" } } } },
    "/v1/top": { "get": { "tags": ["Statistics and logs"], "summary": "Most queried domains, blocked entries, and clients", "responses": { "200": { "description": "Top entries by query count" } } } },
    "/v1/audit": { "get": { "tags": ["Statistics and logs"], "summary": "Management actions and access denials", "responses": { "200": { "description": "Recent requests from authenticated callers in entries, and requests that failed to authenticate in unauthenticated" } } } },
    "/v1/backup": { "get": { "tags": ["Filtering"], "summary": "Back up user filter data: block and allow rules, blocked services, refused domains, safe search", "responses": { "200": { "description": "{block,allow,services,refused_domains,safe_search}" } } } },
    "/v1/dashboard/ws": { "get": { "tags": ["Statistics and logs"], "summary": "Dashboard WebSocket", "description": "Sends query events, stats, top entries, and job status over one connection. Uses the onetdns.v1 subprotocol; pass resume.<event_id>.<ts_ms> of the last event read to resume after reconnecting.", "responses": { "101": { "description": "WebSocket connection" } } } },
    "/metrics": { "get": { "tags": ["Statistics and logs"], "summary": "Prometheus exposition", "responses": { "200": { "description": "text/plain 0.0.4" } } } },
    "/v1/reload": { "post": { "tags": ["Filtering"], "summary": "Reload blocklists from the current settings", "responses": { "200": { "description": "{block,allow}" }, "403": { "description": "This action requires the admin role" } } } },
    "/v1/block": { "post": { "tags": ["Filtering"], "summary": "Add a blocked domain", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "domain": { "type": "string" } }, "required": ["domain"], "additionalProperties": false } } } }, "responses": { "200": { "description": "{block,allow}" } } } },
    "/v1/allow": { "post": { "tags": ["Filtering"], "summary": "Add an allowed domain", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "domain": { "type": "string" } }, "required": ["domain"], "additionalProperties": false } } } }, "responses": { "200": { "description": "{block,allow}" } } } },
    "/v1/restore": { "post": { "tags": ["Filtering"], "summary": "Restore a user filter data backup (replaces everything)", "requestBody": { "content": { "application/json": { "schema": { "type": "object" } } } }, "responses": { "200": { "description": "{block,allow}" }, "400": { "description": "Invalid input" } } } },
    "/v1/safesearch": { "post": { "tags": ["Filtering"], "summary": "Change the safe search setting", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "enable": { "type": "boolean" } }, "required": ["enable"], "additionalProperties": false } } } }, "responses": { "200": { "description": "{safe_search}" }, "400": { "description": "Could not save the config file" } } } },
    "/v1/password": { "post": { "tags": ["Authentication"], "summary": "Change the signed-in user's password and revoke all of that user's sessions", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "current_password": { "type": "string" }, "new_password": { "type": "string", "minLength": 15 } }, "required": ["current_password","new_password"], "additionalProperties": false } } } }, "responses": { "200": { "description": "{changed,reloading}" }, "403": { "description": "Current password does not match" }, "423": { "description": "100 wrong passwords in a row locked the password" }, "429": { "description": "Wrong passwords from this network; {retry_after} seconds until the next attempt" }, "503": { "description": "Too many password checks running" } } } },
    "/v1/querylog/search": { "get": { "tags": ["Statistics and logs"], "summary": "Search logged queries, newest first", "description": "Reads the query log directory, or the recent query log while the directory is off. Conditions combine with AND; an empty value is ignored. A page that reaches the read limit ends early: pass next_before as before to continue.", "parameters": [
      { "name": "q", "in": "query", "description": "Text in the name, client, client policy, answers, or rule, ignoring case", "schema": { "type": "string" } },
      { "name": "domain", "in": "query", "description": "This name and names below it", "schema": { "type": "string" } },
      { "name": "client", "in": "query", "description": "Client address or CIDR range", "schema": { "type": "string" } },
      { "name": "client_id", "in": "query", "description": "Client ID, ignoring case; a MAC address may use colons or hyphens", "schema": { "type": "string" } },
      { "name": "profile", "in": "query", "description": "Name of the client policy the query matched, as written", "schema": { "type": "string" } },
      { "name": "profile_by", "in": "query", "description": "What matched the client policy: addr (the source address), mtls (a client certificate), token (a DoH path token), mac (the neighbor table), dhcp (the DHCPv4 lease the server gave the source address), or edns-mac (the MAC address a relay in `edns_mac_trusted` put in the query)", "schema": { "type": "string" } },
      { "name": "action", "in": "query", "description": "Comma-separated: resolved, blocked, rewritten, denied, throttled, servfail, refused", "schema": { "type": "string" } },
      { "name": "transport", "in": "query", "description": "Comma-separated: do53-udp, do53-tcp, dot, doh, doh3, doq, dnscrypt", "schema": { "type": "string" } },
      { "name": "rcode", "in": "query", "description": "Response code name, such as NXDOMAIN", "schema": { "type": "string" } },
      { "name": "qtype", "in": "query", "description": "Query type name, such as AAAA", "schema": { "type": "string" } },
      { "name": "upstream", "in": "query", "description": "Text in the upstream name, ignoring case", "schema": { "type": "string" } },
      { "name": "flags", "in": "query", "description": "Comma-separated flags that must be set: cache_hit, secure, truncated, authenticated, edns, do, cd, rd, authoritative", "schema": { "type": "string" } },
      { "name": "not_flags", "in": "query", "description": "Comma-separated flags that must not be set", "schema": { "type": "string" } },
      { "name": "since", "in": "query", "description": "Unix time in milliseconds, inclusive", "schema": { "type": "integer" } },
      { "name": "until", "in": "query", "description": "Unix time in milliseconds, exclusive", "schema": { "type": "integer" } },
      { "name": "before", "in": "query", "description": "Only IDs below this: next_before from the previous page", "schema": { "type": "integer" } },
      { "name": "limit", "in": "query", "description": "From 1 to 1000; 100 when not given", "schema": { "type": "integer" } }
    ], "responses": { "200": { "description": "{queries,next_before,unreadable_blocks,stored_bytes}" }, "400": { "description": "{error}" } } } },
    "/v1/querylog/clear": { "post": { "tags": ["Statistics and logs"], "summary": "Delete every logged query, the ones on disk too", "responses": { "200": { "description": "{cleared,before}; the deleted queries were all numbered below before" } } } },
    "/v1/config/validate": { "post": { "tags": ["Configuration"], "summary": "Check whether a TOML fragment is valid when merged into the current config. The actual config is not changed", "requestBody": { "content": { "text/plain": { "schema": { "type": "string" } } } }, "responses": { "200": { "description": "{valid:true}" }, "400": { "description": "{valid:false,error}" } } } },
    "/v1/config/diff": { "post": { "tags": ["Configuration"], "summary": "Compare a TOML fragment with the current config file and show which entries change and how they are applied", "requestBody": { "content": { "text/plain": { "schema": { "type": "string" } } } }, "responses": { "200": { "description": "{added[],removed[],changed[],effective_changed[],hot_reload[],service_restart[],restart_required}" }, "400": { "description": "Returns the error when the proposed config is invalid" } } } },
    "/v1/config/apply": { "post": { "tags": ["Configuration"], "summary": "Apply a config fragment (admin only): changes only the given top-level entries and keeps the rest. Filters, access control, rate limits, the query log, and upstream DNS server addresses apply without interrupting service", "requestBody": { "content": { "text/plain": { "schema": { "type": "string" } } } }, "responses": { "200": { "description": "{applied,mode,restart_required,reloading,changed}" }, "400": { "description": "Returns the error when the input is invalid or the config file cannot be used" } } } },
    "/v1/config/rollback": { "post": { "tags": ["Configuration"], "summary": "Roll back to the state before the last config apply (admin only)", "responses": { "200": { "description": "{rolled_back,restart_required}" }, "409": { "description": "Returns an error when there is no previous config" } } } },
    "/v1/policies/simulate": { "post": { "tags": ["Resolution"], "summary": "Preview the policy and filter result for a DNS query", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "client": { "type": "string" }, "client_id": { "type": "string" }, "qname": { "type": "string" }, "qtype": { "type": "string" } }, "required": ["qname"], "additionalProperties": false } } } }, "responses": { "200": { "description": "{policy,filter,filter_stage,filter_matched,filter_list,decision}" } } } },
    "/v1/explain": { "post": { "tags": ["Resolution"], "summary": "Preview the decision for a DNS query: explains the policy, filter, response code, and handling without sending a real query or changing the cache", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "client": { "type": "string" }, "client_id": { "type": "string" }, "qname": { "type": "string" }, "qtype": { "type": "string" } }, "required": ["qname"], "additionalProperties": false } } } }, "responses": { "200": { "description": "{client,client_id,transport,qname,qtype,decision,rcode,policy,filter,filter_stage,filter_matched,filter_list,client_safe_search,matched,backend,route,dnssec,resolution,note}" } } } },
    "/readyz": { "get": { "tags": ["Service"], "summary": "DNS service readiness check", "security": [], "responses": { "200": { "description": "ready" }, "503": { "description": "not ready" } } } },
    "/v1/cluster/nodes": { "get": { "tags": ["Cluster"], "summary": "Cluster node status. With consensus enabled, includes role, term, leader, and apply position", "responses": { "200": { "description": "{self:{id,role,backend,listeners,leader,term,commit_index,last_applied,last_index,snapshot_index,retained_log_entries,voters,majority_without,fatal,healthy,version},peers:[{id,url,healthy,role,rtt_ms,match_index,majority_without,version}],identity:{node_id,public_key,peer_entry}}. identity.public_key is the public half of cluster_raft_next_node_key while it is set and of cluster_raft_node_key otherwise, and peer_entry is the entry to add as-is to cluster_raft_peers on other nodes. Both are null without a signing key. self.voters lists the Raft node IDs this node runs with, itself included. On the leader, peers[].match_index is the last log entry known to be on that node, and majority_without says whether the nodes left after removing that node, or this one on self, still have a running majority; both are null on other nodes. self.version is this node's OnetDNS version. peers[].version is the version in the last authenticated cluster message from that node, null until one arrives. Nodes ignore cluster messages from nodes that run a different version" } } } },
    "/v1/cluster/propose": { "post": { "tags": ["Cluster"], "summary": "Propose a config change to the Raft leader (admin only): replicates {patch:{key:value}} to every node and applies it. A null value removes the entry. Node-local settings are rejected, and so is a patch that would not apply to the leader's configuration or would leave the shared settings too large for a Raft snapshot; nothing is replicated then. With Raft enabled, other config-changing management requests are also accepted only on the leader and replicated the same way; followers reject them with 409, and the leader reverts one with 409 when it would leave the shared settings too large for a snapshot", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "patch": { "type": "object" } }, "required": ["patch"], "additionalProperties": false } } } }, "responses": { "200": { "description": "{committed,applied,index}" }, "400": { "description": "{error}" } } } },
    "/v1/listeners": { "get": { "tags": ["Resolution"], "summary": "Active DNS listen addresses and per-transport status", "responses": { "200": { "description": "{listeners:[...]}" } } } },
    "/v1/system/network-adapters": { "get": { "tags": ["System"], "summary": "List host network adapters", "responses": { "200": { "description": "Adapter JSON" }, "400": { "description": "Could not retrieve the information" } } } },
    "/v1/system/firewall": { "post": { "tags": ["System"], "summary": "Open a port in the host firewall for UDP, TCP, or both, or remove the rule for that port (admin only)", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "port": { "type": "integer" }, "udp": { "type": "boolean" }, "tcp": { "type": "boolean" }, "action": { "type": "string", "enum": ["allow", "remove"] } }, "required": ["port"], "additionalProperties": false } } } }, "responses": { "200": { "description": "Result" }, "400": { "description": "Could not apply the change" } } } },
    "/v1/resolve": { "post": { "tags": ["Resolution"], "summary": "Send one real query to this server", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "qname": { "type": "string" }, "qtype": { "type": "string" } }, "required": ["qname"], "additionalProperties": false } } } }, "responses": { "200": { "description": "{qname,qtype,client,transport,server,rcode,authentic_data,truncated,elapsed_ms,answers[],authorities[]}" }, "400": { "description": "Could not send the query" } } } },
    "/v1/system/service": { "get": { "tags": ["System"], "summary": "Boot service registration status", "responses": { "200": { "description": "{supported,installed,running}" } } }, "post": { "tags": ["System"], "summary": "Install or remove the boot service (admin only)", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "action": { "type": "string", "enum": ["install", "uninstall"] } }, "required": ["action"], "additionalProperties": false } } } }, "responses": { "200": { "description": "Result" }, "400": { "description": "Could not apply" } } } },
    "/v1/system/dns-client": { "post": { "tags": ["System"], "summary": "Change the OS DNS client settings (admin only)", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "adapter": { "type": "string" }, "servers": { "type": "array", "items": { "type": "string" } } }, "required": ["adapter", "servers"], "additionalProperties": false } } } }, "responses": { "200": { "description": "Result" }, "400": { "description": "Could not apply the change" } } } },
    "/v1/system/dns-client/restore": { "post": { "tags": ["System"], "summary": "Restore the OS DNS client settings (admin only)", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "adapter": { "type": "string" } }, "required": ["adapter"], "additionalProperties": false } } } }, "responses": { "200": { "description": "Restore result" }, "400": { "description": "Could not restore" } } } },
    "/v1/system/update": { "get": { "tags": ["Updates"], "summary": "Self-update status of this node: its version, whether this build updates itself and why not, how a new version is started, the last release check, the update record, the version a rollback would reinstall, and whether other Raft nodes share its settings", "responses": { "200": { "description": "{version,target,participating,reason,launch,handoff,release_check,channel,task,checked_at,result,new_version,release_url,detail,record,rollback,clustered}" } } } },
    "/v1/system/update/check": { "post": { "tags": ["Updates"], "summary": "Start a job that checks GitHub for a newer release (admin only)", "responses": { "200": { "description": "{id,status}" }, "409": { "description": "{error}" } } } },
    "/v1/system/update/apply": { "post": { "tags": ["Updates"], "summary": "Start a job that installs the release found by the last check and starts it (admin only). version must be the version the last check found", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "version": { "type": "string" } }, "required": ["version"], "additionalProperties": false } } } }, "responses": { "200": { "description": "{id,status}" }, "400": { "description": "{error}" }, "409": { "description": "{error}" } } } },
    "/v1/system/update/rollback": { "post": { "tags": ["Updates"], "summary": "Start a job that reinstalls the version replaced by the last committed update and starts it (admin only)", "responses": { "200": { "description": "{id,status}" }, "409": { "description": "{error}" } } } },
    "/v1/zones": { "get": { "tags": ["Zones"], "summary": "Authoritative zones. source is where a zone comes from: config (a file [[zones]] names), directory (a file in zones_dir), memory (created here without zones_dir, gone after a restart), transfer (its primary), catalog (the catalog this server publishes) or external (a database, etcd or LMDB). Only zones from config, directory and memory can be changed here", "responses": { "200": { "description": "[{origin,source,serial,records,record_items:[{name,type,ttl,value}]}]" } } } },
    "/v1/zones/{origin}": {
      "get": { "tags": ["Zones"], "summary": "Authoritative zone with structured records", "responses": { "200": { "description": "{origin,source,serial,record_count,records:[{name,type,ttl,value}]}" }, "404": { "description": "{error}" } } },
      "put": { "tags": ["Zones"], "summary": "Create or replace an authoritative DNS zone (admin only; body is an RFC 1035 zone file). With If-None-Match: *, only creates. changed is false when the zone already held this data, which leaves its serial as it is", "requestBody": { "content": { "text/plain": { "schema": { "type": "string" } } } }, "responses": { "200": { "description": "{origin,serial,records,changed,persisted,signed,served}" }, "400": { "description": "{error}: invalid DNS zone data" }, "403": { "description": "This action requires the admin role" }, "409": { "description": "{error}: the zone cannot be changed here, or its file was changed outside the server" }, "412": { "description": "{error}: the zone exists and the request was only to create it" }, "500": { "description": "{error}: could not save" } } },
      "delete": { "tags": ["Zones"], "summary": "Delete an authoritative DNS zone and its file (admin only). A zone listed in [[zones]] is removed in the configuration instead", "responses": { "200": { "description": "{deleted,file_removed}" }, "404": { "description": "{error}" }, "409": { "description": "{error}: the zone cannot be deleted here, or its file was changed outside the server" }, "500": { "description": "{error}: could not delete the file" } } }
    },
    "/v1/zones/{origin}/dnssec": { "get": { "tags": ["Zones"], "summary": "Zone DNSSEC status: whether the zone is signed, whether this server signs it (managed), whether its SOA and DNSKEY signatures verify now (valid), every DNSKEY the zone publishes, and the DS for the parent. A key published ahead of a rollover has signing false", "responses": { "200": { "description": "{origin,signed,managed,valid,dnskeys:[{key_tag,flags,algorithm,role,signing}],ds:{key_tag,algorithm,digest_type,digest}}" }, "404": { "description": "{error}" } } } },
    "/v1/zones/{origin}/records": {
      "post": { "tags": ["Zones"], "summary": "Add DNS records written as in a zone file (admin only): saves, re-signs with DNSSEC, and sends NOTIFY. A record without a TTL takes that of the RRset it joins; a smaller one applies to the whole RRset. changed is false when the zone already held the records", "requestBody": { "content": { "text/plain": { "schema": { "type": "string" } } } }, "responses": { "200": { "description": "{origin,serial,records,changed,persisted,signed}" }, "400": { "description": "{error}: invalid DNS record" }, "404": { "description": "{error}: no such zone" }, "409": { "description": "{error}: the zone cannot be changed here, or its file was changed outside the server" }, "500": { "description": "{error}: could not save" } } },
      "delete": { "tags": ["Zones"], "summary": "Delete DNS records (admin only): with value, deletes only records whose value, read as in a zone file, is the same", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "name": { "type": "string" }, "type": { "type": "string" }, "value": { "type": "string" } }, "required": ["name","type"], "additionalProperties": false } } } }, "responses": { "200": { "description": "{deleted,origin,serial,persisted}" }, "400": { "description": "{error}: invalid name, type or value" }, "404": { "description": "{error}: no such zone or record" }, "409": { "description": "{error}: the zone cannot be changed here, or its file was changed outside the server" }, "500": { "description": "{error}: could not save" } } }
    },
    "/v1/config/effective": { "get": { "tags": ["Configuration"], "summary": "The config the server is actually running: defaults merged in, sensitive values masked. Direct edits to the config file are not included until applied", "responses": { "200": { "description": "Running config (JSON)" } } } },
    "/v1/config": { "get": { "tags": ["Configuration"], "summary": "Values saved in the config file, including changes not yet applied to the server. Returns error details when the file cannot be read or parsed. The ETag header tags the file; send it back in If-Match to make a change only while the file is unchanged", "responses": { "200": { "description": "Saved config values or a file error (JSON)" } } } },
    "/v1/config/status": { "get": { "tags": ["Configuration"], "summary": "Check whether the config file matches the running config and show entries not yet applied. service_restart lists the entries whose change restarts the DNS service when the file is applied; conditional_hot_reload_keys lists the settings that can restart it under the current configuration. etag is the ETag of GET /v1/config, or null without a readable file", "responses": { "200": { "description": "{in_sync,source,etag,changed_keys[],service_restart[],restart_required,conditional_hot_reload_keys[],start_error,error?}" } } } },
    "/v1/config/reload": { "post": { "tags": ["Configuration"], "summary": "Validate config file changes and apply them to the running server (admin only)", "responses": { "200": { "description": "{accepted,mode,restart_required,reloading,changed}" }, "400": { "description": "{error}: config file is missing or invalid" } } } },
    "/v1/config/set": { "post": { "tags": ["Configuration"], "summary": "Change settings (admin only): merges the values into the TOML file, validates, and saves. Hot-reloadable entries apply without dropping connections; others restart the DNS service. Nested entries use their dedicated APIs", "requestBody": { "content": { "application/json": { "schema": { "type": "object" } } } }, "responses": { "200": { "description": "{applied,mode,restart_required,reloading,changed,keys}" }, "400": { "description": "{error}: unknown key or invalid value" } } } },
    "/v1/config/set/diff": { "post": { "tags": ["Configuration"], "summary": "Show which entries a /v1/config/set request with this body would change and how they would be applied, without changing anything (admin only)", "requestBody": { "content": { "application/json": { "schema": { "type": "object" } } } }, "responses": { "200": { "description": "{added[],removed[],changed[],effective_changed[],hot_reload[],service_restart[],restart_required}" }, "400": { "description": "{error}: unknown key or invalid value" } } } },
    "/v1/config/schema": { "get": { "tags": ["Configuration"], "summary": "Settings that /v1/config/set can change, with their types and descriptions", "responses": { "200": { "description": "{keys:[...],count}" } } } },
    "/v1/upstreams/test": { "post": { "tags": ["Resolution"], "summary": "Test an upstream DNS server (admin only): sends a test query and reports reachability, latency, and response code", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "addr": { "type": "string" } }, "required": ["addr"], "additionalProperties": false } } } }, "responses": { "200": { "description": "{ok,addr,latency_ms?,rcode?,answers?,error?}: latency_ms and answers when ok; error otherwise, with rcode when the server answered" }, "400": { "description": "{error}" } } } },
    "/v1/cache/flush": { "post": { "tags": ["Resolution"], "summary": "Flush this server's response caches, not the shared Redis cache (admin only). Returns the number of entries removed", "responses": { "200": { "description": "{flushed}" } } } },
    "/v1/tokens": { "get": { "tags": ["Authentication"], "summary": "Management API tokens. Token values are masked; only the role and a stable ID are returned", "responses": { "200": { "description": "{tokens:[{id,role,masked}]}" } } }, "post": { "tags": ["Authentication"], "summary": "Issue a management API token (admin only). The token is read-only unless role is admin. The full token value is returned only once, in this response", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "role": { "type": "string", "enum": ["admin", "readonly"] } }, "additionalProperties": false } } } }, "responses": { "200": { "description": "{created,role,token,id}" }, "400": { "description": "{error}" } } }, "delete": { "tags": ["Authentication"], "summary": "Revoke a management API token (admin only). The primary control token from the config file cannot be deleted", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "id": { "type": "string" } }, "required": ["id"], "additionalProperties": false } } } }, "responses": { "200": { "description": "{removed}" }, "404": { "description": "{error}" } } } },
    "/v1/rewrites": { "get": { "tags": ["Filtering"], "summary": "DNS rewrite rules", "responses": { "200": { "description": "{rewrites:[{domain,answer}]}" } } }, "post": { "tags": ["Filtering"], "summary": "Add or replace a DNS rewrite rule (admin only)", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "domain": { "type": "string" }, "answer": { "type": "string" } }, "required": ["domain", "answer"], "additionalProperties": false } } } }, "responses": { "200": { "description": "{added,domain,mode,restart_required,reloading,changed}" }, "400": { "description": "{error}" } } }, "delete": { "tags": ["Filtering"], "summary": "Delete a DNS rewrite rule (admin only)", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "domain": { "type": "string" } }, "required": ["domain"], "additionalProperties": false } } } }, "responses": { "200": { "description": "{removed,domain,mode,restart_required,reloading,changed}" }, "404": { "description": "{error}" } } } },
    "/v1/services": {
      "get": { "tags": ["Filtering"], "summary": "Blockable services and whether each is blocked", "responses": { "200": { "description": "{count,services:[{id,name,group,rule_count,blocked}]}" } } },
      "post": { "tags": ["Filtering"], "summary": "Change service blocking", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "service": { "type": "string" }, "enable": { "type": "boolean" } }, "required": ["service","enable"], "additionalProperties": false } } } }, "responses": { "200": { "description": "{block,allow}" } } }
    },
    "/v1/access": { "get": { "tags": ["Filtering"], "summary": "Allowed, blocked, and silently dropped networks, what happens to clients that match no access rule (allow, deny, or drop), and domains answered with REFUSED. Use the config API to change them", "responses": { "200": { "description": "{allowed,blocked,dropped,unlisted,refused_domains}" } } } },
    "/v1/tls": { "get": { "tags": ["TLS"], "summary": "Where the TLS certificate comes from (files or self_signed), the certificate and private key paths, and encrypted DNS listener status", "responses": { "200": { "description": "{configured,source,cert,key,doh_listeners,dot_listeners}" } } } },
    "/v1/tls/validate": { "post": { "tags": ["TLS"], "summary": "Validate the certificate the encrypted DNS listeners serve, or the configured files when none is served: private key, chain, and validity period (admin only). Trust path and hostname are not checked", "responses": { "200": { "description": "{material_valid,key_matches,valid:false,trusted:false,hostname_checked:false,chain_len}" }, "400": { "description": "{error}" } } } },
    "/v1/tls/configure": { "post": { "tags": ["TLS"], "summary": "Replace the TLS certificate and private key (admin only): accepts PEM bodies or file paths, checks the format and that the key matches, saves them, and restarts the encrypted DNS listeners. PEM bodies go to cert_path and key_path, tls_cert and tls_key, or next to the config file, in that order. Removes tls_self_signed_host", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "certificate_chain": { "type": "string" }, "private_key": { "type": "string" }, "cert_path": { "type": "string" }, "key_path": { "type": "string" } }, "additionalProperties": false } } } }, "responses": { "200": { "description": "{configured,chain_len,reloading,cert,key}" }, "400": { "description": "{error}" } } } },
    "/v1/tls/revocation-check": { "post": { "tags": ["TLS"], "summary": "Check OCSP and CRL revocation status of a certificate chain (admin only). Fetches from the URLs in the certificate and verifies signatures", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "certificate_chain": { "type": "string" } }, "required": ["certificate_chain"], "additionalProperties": false } } } }, "responses": { "200": { "description": "{ocsp,crl,ocsp_urls,crl_urls,revoked}" }, "400": { "description": "{error}" } } } },
    "/v1/client-setup/stamps": { "post": { "tags": ["Client setup"], "summary": "DNS stamps (sdns://) for the open listeners, one per protocol, address, and port (admin only). Plain DNS and DNSCrypt stamps use `address`, or the IP the listener is bound to; a listener on a loopback address keeps it. DoH, DoT, and DoQ stamps need a name the served certificate covers, by default `ddr_name` or the first name in the certificate. A chain this machine does not trust is pinned by the hash of its topmost certificate. With `token`, a path token a client entry lists, only DoH stamps are made, each carrying the token after the DoH path. A DoH entry also has the `url` that browsers and operating systems take; other entries have none", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "address": { "type": "string" }, "hostname": { "type": "string" }, "token": { "type": "string" } }, "additionalProperties": false } } } }, "responses": { "200": { "description": "{address,hostname,certificate:{trusted,changes_on_restart},stamps:[{protocol,port,address,stamp,url}]}" }, "400": { "description": "{error}" } } } },
    "/v1/client-setup/apple-profile": { "post": { "tags": ["Client setup"], "summary": "Apple configuration profile (.mobileconfig) that sets the system DNS to this server over DoH or DoT (admin only). It carries the root certificate when this machine does not trust the chain, and with `ssids` it applies only on those Wi-Fi networks. A chain this machine trusts signs it so devices show it as verified; with any other chain it stays unsigned. Refused when Apple devices would reject the certificate or when the certificate changes at every start. With `token`, a path token a client entry lists, a DoH profile carries the token after the DoH path; a DoT profile cannot", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "protocol": { "type": "string", "enum": ["doh", "dot"] }, "address": { "type": "string" }, "hostname": { "type": "string" }, "ssids": { "type": "array", "items": { "type": "string" } }, "token": { "type": "string" } }, "required": ["protocol"], "additionalProperties": false } } } }, "responses": { "200": { "description": "application/x-apple-aspen-config: plist, or when signed, CMS SignedData (DER) carrying it" }, "400": { "description": "{error}" } } } },
    "/v1/acme/issue": { "post": { "tags": ["TLS"], "summary": "Issue an ACME certificate or register an account (admin only). Answers HTTP-01 and DNS-01 challenges automatically. Missing fields come from the config, with Let's Encrypt as the default directory, and the values used are saved to it. The certificate goes to acme_cert_file, tls_cert, or next to the config file", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "directory": { "type": "string" }, "domains": { "type": "array" }, "contact": { "type": "string" }, "challenge": { "type": "string" }, "account_only": { "type": "boolean" } }, "additionalProperties": false } } } }, "responses": { "200": { "description": "{account,issued,cert_file,key_file}" }, "400": { "description": "{error}" } } } },
    "/v1/plugins": { "get": { "tags": ["Filtering"], "summary": "WASM plugin metrics", "responses": { "200": { "description": "[{name,eval,error,block,latency_us}]" } } } },
    "/v1/filter/report": { "get": { "tags": ["Filtering"], "summary": "Filter rule load results and why rules were skipped", "responses": { "200": { "description": "{rules_total,rules_applied,rules_skipped,skip_reasons}" } } } },
    "/v1/filter/top-rules": { "get": { "tags": ["Filtering"], "summary": "Top N rules by hits (when track_rule_hits is enabled)", "responses": { "200": { "description": "{enabled,top:[{rule,kind,client,hits}]}. kind is block, allow, rewrite, rpz or local_zone. A regex rule is written as /pattern/. client is the client entry the rule stands in, or null" } } } },
    "/v1/filter/sources": { "get": { "tags": ["Filtering"], "summary": "Rule count and cumulative hits per block or allow list", "responses": { "200": { "description": "{hits_enabled,sources:[{source,kind,rules,hits}]}. kind is url, file, or inline for the rules of no list" } } } },
    "/v1/filter/subscriptions": {
      "get": { "tags": ["Filtering"], "summary": "Subscriptions with title, enabled state, and rule count. Built-in lists enabled by safe browsing and parental control are included with a preset value; they are turned on and off only by those settings and cannot be deleted or disabled here", "responses": { "200": { "description": "{lists:[{url,title,enabled,rules,updated_unix,preset?,error?}],count,block_domains}. preset is safe_browsing or parental_control, and error says why the last download failed. A list without a usable copy has 0 rules" } } },
      "post": { "tags": ["Filtering"], "summary": "Add a blocklist subscription (admin only). The list is downloaded first and is not saved if the download fails. With background, the download and save run as a job; follow it at /v1/jobs/{id} and then the filter rebuild at /v1/filter/apply", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "url": { "type": "string" }, "title": { "type": "string" }, "enabled": { "type": "boolean" }, "background": { "type": "boolean" } }, "required": ["url"], "additionalProperties": false } } } }, "responses": { "200": { "description": "{added,mode,restart_required,reloading,changed}, or {id,status} with background" }, "400": { "description": "{error}" }, "409": { "description": "{error}: the list is being downloaded already, or this node is not the cluster leader" }, "503": { "description": "{error}" } } },
      "patch": { "tags": ["Filtering"], "summary": "Enable or disable a blocklist subscription (admin only). Enabling a list that was never downloaded downloads it first; with `Prefer: respond-async`, a job does that", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "url": { "type": "string" }, "enabled": { "type": "boolean" } }, "required": ["url", "enabled"], "additionalProperties": false } } } }, "responses": { "200": { "description": "{updated,enabled,mode,restart_required,reloading,changed,job?}. job is the id of the download" }, "400": { "description": "{error}" } } },
      "delete": { "tags": ["Filtering"], "summary": "Delete a blocklist subscription (admin only)", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "url": { "type": "string" } }, "required": ["url"], "additionalProperties": false } } } }, "responses": { "200": { "description": "{removed,mode,restart_required,reloading,changed}" }, "404": { "description": "{error}" } } }
    },
    "/v1/filter/subscriptions/refresh": { "post": { "tags": ["Filtering"], "summary": "Refresh the given blocklist subscription (admin only). With `Prefer: respond-async`, the download runs as a job", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "url": { "type": "string" } }, "required": ["url"], "additionalProperties": false } } } }, "responses": { "200": { "description": "{refreshed:true}, or {id,status} with Prefer: respond-async" }, "400": { "description": "{error}" }, "409": { "description": "{error}: the list is being downloaded already" }, "503": { "description": "{error}: too many jobs are running" } } } },
    "/v1/filter/apply": { "get": { "tags": ["Filtering"], "summary": "Whether changes saved with Prefer: respond-async have reached the running filter", "responses": { "200": { "description": "{pending,error,failed_ms?}. error says why the last rebuild failed, and failed_ms when" } } } },
    "/v1/filter/rules": { "get": { "tags": ["Filtering"], "summary": "User block and allow rules, and domains answered with REFUSED", "responses": { "200": { "description": "{block,allow,refused_domains}" } } }, "post": { "tags": ["Filtering"], "summary": "Add a filter rule (admin only)", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "kind": { "type": "string", "enum": ["block", "allow", "refused_domain"] }, "rule": { "type": "string" } }, "required": ["kind", "rule"], "additionalProperties": false } } } }, "responses": { "200": { "description": "{updated,mode,restart_required,reloading,changed}" }, "400": { "description": "{error}" } } }, "delete": { "tags": ["Filtering"], "summary": "Delete a filter rule (admin only)", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "kind": { "type": "string", "enum": ["block", "allow", "refused_domain"] }, "rule": { "type": "string" } }, "required": ["kind", "rule"], "additionalProperties": false } } } }, "responses": { "200": { "description": "{updated,mode,restart_required,reloading,changed}" }, "400": { "description": "{error}" } } } },
    "/v1/clients": { "get": { "tags": ["Clients"], "summary": "Per-client policies. `routing` marks a policy that decides where some client's queries go: removing it, or changing its addresses, client IDs, or MAC addresses, restarts the DNS service. `mac_candidates` pairs each random MAC address the client lists whose DHCP lease ended with the random address no client lists that now holds the host name that lease had: likely the same device under a new address, though any device can ask for a name. `PATCH /v1/clients` writes the new address in place of the old", "responses": { "200": { "description": "[{name,nets,client_ids,mac,tags,block_rules,disable_filtering,routing,mac_candidates:[{mac,new_mac,hostname,left_at}]}]" } } }, "post": { "tags": ["Clients"], "summary": "Add a client policy (admin only): ordinary block and allow policies apply without dropping connections; a client with its own upstream DNS servers restarts the DNS service", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "name": { "type": "string" }, "ids": { "type": "array", "items": { "type": "string" } }, "client_ids": { "type": "array", "items": { "type": "string" } }, "mac": { "type": "array", "items": { "type": "string" } }, "tags": { "type": "array", "items": { "type": "string" } }, "block": { "type": "array", "items": { "type": "string" } }, "allow": { "type": "array", "items": { "type": "string" } }, "blocked_services": { "type": "array", "items": { "type": "string" } }, "disable_filtering": { "type": "boolean" }, "safe_search": { "type": "boolean" } }, "required": ["name"], "additionalProperties": false } } } }, "responses": { "200": { "description": "{added,reloading}" }, "400": { "description": "{error}" } } }, "patch": { "tags": ["Clients"], "summary": "Change a client (admin only): turn its filtering on or off, or write `new_mac` in place of `mac`, a MAC address it lists, as when one of its `mac_candidates` is confirmed. One request may do both", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "name": { "type": "string" }, "disable_filtering": { "type": "boolean" }, "mac": { "type": "string" }, "new_mac": { "type": "string" } }, "required": ["name"], "additionalProperties": false } } } }, "responses": { "200": { "description": "{updated,name,disable_filtering?,mac?,new_mac?,reloading}" } } }, "delete": { "tags": ["Clients"], "summary": "Delete a client policy (admin only)", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "name": { "type": "string" } }, "required": ["name"], "additionalProperties": false } } } }, "responses": { "200": { "description": "{removed,reloading}" }, "400": { "description": "{error}" } } } },
    "/v1/clients/tokens": { "post": { "tags": ["Clients"], "summary": "Issue a path token to a client (admin only). A DoH or DoH3 client that puts the token after the DoH path, as in /dns-query/{token}, is that client. The token is returned only once, in this response; the client entry lists only `id`, the identity of the token, in its client_ids", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "name": { "type": "string" } }, "required": ["name"], "additionalProperties": false } } } }, "responses": { "200": { "description": "{created,name,token,id,reloading}" }, "400": { "description": "{error}" } } }, "delete": { "tags": ["Clients"], "summary": "Revoke a path token (admin only): its identity leaves every client entry, so the server refuses the token", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "id": { "type": "string" } }, "required": ["id"], "additionalProperties": false } } } }, "responses": { "200": { "description": "{removed,reloading}" }, "404": { "description": "{error}" } } } },
    "/v1/upstreams": { "get": { "tags": ["Resolution"], "summary": "Upstream DNS servers", "responses": { "200": { "description": "[{id,addr,queries?,ok?,fail?,ewma_ms?}]" } } }, "post": { "tags": ["Resolution"], "summary": "Add an upstream DNS server (admin only; applies without dropping connections)", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "addr": { "type": "string" } }, "required": ["addr"], "additionalProperties": false } } } }, "responses": { "200": { "description": "{added,mode,restart_required}" }, "400": { "description": "{error}" } } }, "delete": { "tags": ["Resolution"], "summary": "Delete an upstream DNS server (admin only; applies without dropping connections)", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "addr": { "type": "string" } }, "required": ["addr"], "additionalProperties": false } } } }, "responses": { "200": { "description": "{removed,mode,restart_required}" }, "400": { "description": "{error}" } } } },
    "/v1/upstreams/authority-encryption": { "get": { "tags": ["Resolution"], "summary": "Authoritative servers that recursion asks over DoT or DoQ", "responses": { "200": { "description": "[{addr,protocol}]" } } } },
    "/v1/jobs": { "get": { "tags": ["Jobs"], "summary": "Background jobs", "responses": { "200": { "description": "[{id,kind,status,created,finished,result}]" } } } },
    "/v1/jobs/refresh": { "post": { "tags": ["Jobs"], "summary": "Start a blocklist refresh job (admin only)", "responses": { "200": { "description": "{id,status}" }, "409": { "description": "{error}: every list is being downloaded already" }, "503": { "description": "{error}: too many jobs are running" } } } },
    "/v1/jobs/{id}": { "get": { "tags": ["Jobs"], "summary": "Status of one job (polling)", "responses": { "200": { "description": "{id,kind,status,...}" }, "404": { "description": "{error}" } } } },
    "/v1/dhcp/leases": { "get": { "tags": ["DHCP"], "summary": "Active DHCP leases. IPv4 entries include the binding identity, last MAC, the vendor and hostname when known, and `random`: whether the device made the MAC up, which is locally administered and in no vendor block the server knows", "responses": { "200": { "description": "{v4_running,v6_running,v4:[{ip,identity,mac,vendor,random,hostname,expires,remaining,infinite}],v6:[{ip,duid,iaid,expires,remaining,infinite}]}. `v4_running` and `v6_running` say whether the DHCPv4 and DHCPv6 servers run, so an empty list tells a server with no leases from a stopped one" } } }, "post": { "tags": ["DHCP"], "summary": "Apply DHCP bindings sent by a peer node in a high-availability setup (admin only). Accepts one object or an array. `changed` is the Unix millisecond of the change that made a binding, and only a binding newer than the one held here applies; a lease that ended early has `ended` and no mac, ip or hostname. Rejects the whole request if any entry is malformed", "requestBody": { "content": { "application/json": { "schema": { "oneOf": [{ "type": "object" }, { "type": "array", "items": { "type": "object" } }], "example": [{ "identity": "id:0102", "mac": "aa:bb:cc:dd:ee:ff", "ip": "192.168.1.100", "expiry": "1900000000", "changed": "1899996400000", "hostname": "host1" }, { "identity": "mac:aabbccddee01", "expiry": "1900000000", "changed": "1899998200000", "ended": true }] } } } }, "responses": { "200": { "description": "{synced}" }, "400": { "description": "{error}" }, "409": { "description": "{error}. Nothing was applied" } } } },
    "/v1/dhcp/static": { "get": { "tags": ["DHCP"], "summary": "DHCP static assignments (fixed IP per mac:<hex> or id:<hex> identity)", "responses": { "200": { "description": "{available,reservations:[{identity,ip,hostname}]}. available is false when no DHCPv4 pool is running; adds and deletes are then rejected" } } }, "post": { "tags": ["DHCP"], "summary": "Add or change a DHCP static assignment (admin only). hostname is one DNS label of up to 63 bytes. Applies to the pool immediately and saves to file", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "identity": { "type": "string" }, "ip": { "type": "string" }, "hostname": { "type": "string" } }, "required": ["identity", "ip"], "additionalProperties": false } } } }, "responses": { "200": { "description": "{added,identity,ip}" }, "400": { "description": "{error}" }, "500": { "description": "{error}. Nothing was changed" } } }, "delete": { "tags": ["DHCP"], "summary": "Delete a DHCP static assignment (admin only)", "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": { "identity": { "type": "string" } }, "required": ["identity"], "additionalProperties": false } } } }, "responses": { "200": { "description": "{removed,identity}" }, "400": { "description": "{error}" }, "404": { "description": "{error}" }, "500": { "description": "{error}. Nothing was changed" } } } }
  }
}"##;

/// The longest path in the document. Before authentication a path only tells which route was
/// tried, so the audit log keeps no more of it.
pub(super) const LONGEST_PATH: usize = 34;

/// Served without authentication.
pub(super) fn openapi_json() -> String {
    SPEC.to_string()
}

/// Object fields in written order; empty when missing or not an object.
pub(super) fn fields(value: Option<&Json>) -> &[(String, Json)] {
    match value {
        Some(Json::Obj(fields)) => fields,
        _ => &[],
    }
}

struct Operation {
    /// Uppercase.
    method: String,
    /// Path template.
    path: String,
    /// The only fields its JSON body may hold, when its schema closes them.
    closed: Option<Vec<String>>,
}

impl Operation {
    fn serves(&self, method: &str, path: &str) -> bool {
        self.method == method && fills_template(&self.path, path)
    }
}

/// In document order.
fn operations() -> &'static [Operation] {
    static OPERATIONS: OnceLock<Vec<Operation>> = OnceLock::new();
    OPERATIONS.get_or_init(|| {
        let spec = json::parse(SPEC).expect("the OpenAPI document is JSON");
        let mut operations = Vec::new();
        for (path, item) in fields(spec.get("paths")) {
            for (method, operation) in fields(Some(item)) {
                let closed = ["requestBody", "content", "application/json", "schema"]
                    .iter()
                    .try_fold(operation, |value, key| value.get(key))
                    .filter(|schema| {
                        matches!(schema.get("additionalProperties"), Some(Json::Bool(false)))
                    })
                    .map(|schema| {
                        fields(schema.get("properties"))
                            .iter()
                            .map(|(name, _)| name.clone())
                            .collect()
                    });
                operations.push(Operation {
                    method: method.to_ascii_uppercase(),
                    path: path.clone(),
                    closed,
                });
            }
        }
        operations
    })
}

/// The place in the document of the first operation that serves the request.
pub(super) fn operation(method: &str, path: &str) -> Option<usize> {
    operations()
        .iter()
        .position(|operation| operation.serves(method, path))
}

/// The first field of a JSON body that its operation's schema does not list, when the schema
/// closes its fields.
pub(super) fn unlisted_field(method: &str, path: &str, body: &str) -> Option<String> {
    let closed = operations()
        .iter()
        .filter(|operation| operation.serves(method, path))
        .find_map(|operation| operation.closed.as_ref())?;
    let Ok(Json::Obj(fields)) = json::parse(body) else {
        return None;
    };
    fields
        .into_iter()
        .map(|(name, _)| name)
        .find(|name| !closed.contains(name))
}

/// True when `path` is `template` with each `{name}` segment filled.
fn fills_template(template: &str, path: &str) -> bool {
    let mut segments = path.split('/');
    template.split('/').all(|expected| {
        segments.next().is_some_and(|segment| {
            segment == expected || (expected.starts_with('{') && !segment.is_empty())
        })
    }) && segments.next().is_none()
}

#[cfg(test)]
mod reference;

#[cfg(test)]
mod tests {
    use super::*;
    use onetdns_core::json;

    use crate::api::testing::{call, production_source, test_state};

    #[test]
    fn longest_path_is_the_longest_in_the_document() {
        let spec = json::parse(SPEC).unwrap();
        let paths = fields(spec.get("paths"));
        let longest = paths.iter().map(|(path, _)| path.len()).max();
        assert_eq!(longest, Some(LONGEST_PATH));
    }

    #[test]
    fn openapi_is_public() {
        let st = test_state("adm", "ro");
        let (code, body) = call(&st, "GET", "/openapi.json", "", "");
        assert_eq!(code, 200);
        assert!(body.contains("\"openapi\""));
        assert!(body.contains("/v1/backup"));
    }

    #[test]
    /// A mismatch would advertise APIs that do not exist.
    fn openapi_covers_all_control_routes() {
        use std::collections::BTreeSet;

        let mut implemented = BTreeSet::new();
        for line in production_source().lines() {
            for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
                let marker = format!("(\"{method}\", \"");
                let Some(start) = line.find(&marker) else {
                    continue;
                };
                let rest = &line[start + marker.len()..];
                let Some(end) = rest.find('"') else {
                    continue;
                };
                let path = &rest[..end];
                if path.starts_with('/') {
                    implemented.insert((method.to_ascii_lowercase(), path.to_string()));
                }
            }
        }
        for (method, path) in [
            ("get", "/v1/stats/history/{range}"),
            ("get", "/v1/jobs/{id}"),
            ("get", "/v1/zones/{origin}"),
            ("put", "/v1/zones/{origin}"),
            ("delete", "/v1/zones/{origin}"),
            ("get", "/v1/zones/{origin}/dnssec"),
            ("post", "/v1/zones/{origin}/records"),
            ("delete", "/v1/zones/{origin}/records"),
        ] {
            implemented.insert((method.to_string(), path.to_string()));
        }

        let parsed = json::parse(&openapi_json()).expect("OpenAPI JSON must parse");
        let paths = match parsed.get("paths") {
            Some(json::Json::Obj(paths)) => paths,
            _ => panic!("OpenAPI paths object missing"),
        };
        let mut documented = BTreeSet::new();
        for (path, item) in paths {
            let json::Json::Obj(methods) = item else {
                panic!("OpenAPI path item must be an object");
            };
            for (method, _) in methods {
                if matches!(method.as_str(), "get" | "post" | "put" | "patch" | "delete") {
                    documented.insert((method.clone(), path.clone()));
                }
            }
        }
        assert_eq!(implemented, documented);
    }

    #[test]
    /// A client that follows the spec must not send a password the server refuses.
    fn password_fields_state_the_minimum_the_server_enforces() {
        let parsed = json::parse(&openapi_json()).expect("OpenAPI JSON must parse");
        for (path, field) in [("/v1/setup", "password"), ("/v1/password", "new_password")] {
            let min = [
                "paths",
                path,
                "post",
                "requestBody",
                "content",
                "application/json",
                "schema",
                "properties",
                field,
                "minLength",
            ]
            .iter()
            .try_fold(&parsed, |value, key| value.get(key))
            .and_then(json::Json::as_u64);
            let enforced = crate::password::MIN_PASSWORD_CHARS as u64;
            assert_eq!(min, Some(enforced), "{path} {field}");
        }
    }

    #[test]
    /// API.md states the rule once for all bodies, so every body that lists its fields closes them.
    fn every_body_that_lists_its_fields_closes_them() {
        let parsed = json::parse(&openapi_json()).expect("OpenAPI JSON must parse");
        let mut listed = 0;
        for (path, item) in fields(parsed.get("paths")) {
            for (method, operation) in fields(Some(item)) {
                let content = ["requestBody", "content"]
                    .iter()
                    .try_fold(operation, |value, key| value.get(key));
                for (media, body) in fields(content) {
                    let schema = body.get("schema");
                    if fields(schema.and_then(|schema| schema.get("properties"))).is_empty() {
                        continue;
                    }
                    listed += 1;
                    assert_eq!(
                        schema.and_then(|schema| schema.get("additionalProperties")),
                        Some(&Json::Bool(false)),
                        "{method} {path} {media}"
                    );
                }
            }
        }
        let closed = operations()
            .iter()
            .filter(|operation| operation.closed.is_some());
        assert_eq!(closed.count(), listed);
    }

    #[test]
    /// A body that lists no fields, a path off the template, and a body that is not JSON are left to
    /// their handlers.
    fn a_body_holds_only_the_fields_its_operation_lists() {
        for (method, path, body, unlisted) in [
            ("POST", "/v1/upstreams/test", r#"{"addr":"1.1.1.1"}"#, None),
            (
                "POST",
                "/v1/upstreams/test",
                r#"{"addr":"1.1.1.1","weight":2}"#,
                Some("weight"),
            ),
            (
                "POST",
                "/v1/cluster/propose",
                r#"{"op":"set","patch":{}}"#,
                Some("op"),
            ),
            (
                "DELETE",
                "/v1/zones/a.example/records",
                r#"{"name":"a","ttl":1}"#,
                Some("ttl"),
            ),
            ("DELETE", "/v1/zones//records", r#"{"ttl":1}"#, None),
            ("DELETE", "/v1/zones/a/b/records", r#"{"ttl":1}"#, None),
            ("POST", "/v1/config/set", r#"{"cache_size":1}"#, None),
            ("POST", "/v1/upstreams/test", "{", None),
        ] {
            assert_eq!(
                unlisted_field(method, path, body).as_deref(),
                unlisted,
                "{method} {path} {body}"
            );
        }
    }
}
