# Dashboard, logging and administration — configuration reference

[All configuration topics](README.md) · [Configuration guide](../configuration.md) · [Examples](../examples.md)

## Control-plane boundaries

The dashboard/API is not the same as the DNS listener. `control_listen` governs HTTP control access, `control_listen_https` enables HTTPS control access, and `control_public_origins` names externally accepted HTTPS origins. A reverse proxy needs correct Host and forwarded-origin handling. When no dashboard is desired, consult the `--no-web` CLI option; an explicit `control_listen` setting can take precedence. Query logging and statistics have separate retention and inclusion settings.

## Options in this chapter

- [Dashboard, API, logging, and updates](#dashboard-api-logging-and-updates)
- [Discovery and other settings](#discovery-and-other-settings)

## Dashboard, API, logging, and updates

### `control_listen`

**Type:** string  
**Default:** not set (the application provides the local dashboard endpoint at `127.0.0.1:8553`)

**TOML:**

```toml
control_listen = "127.0.0.1:8553"
```

Address that serves the dashboard and REST API over plain HTTP; only loopback addresses are allowed. For remote administration, use the HTTPS listening address, an SSH tunnel, or a trusted reverse proxy.

**Note:** This field has no explicit `Config::default()` value, but normal startup exposes the local dashboard unless changed elsewhere.

### `control_listen_https`

**Type:** string  
**Default:** not set

**TOML:**

```toml
control_listen_https = "0.0.0.0:8443"
```

Address that serves the dashboard and REST API over HTTPS to other machines. It uses the same certificate as DoT and DoH. It answers only requests addressed to a public dashboard address, so set the public dashboard address too.

It can also be one of the `listen_doh` addresses, so one port (such as 443) serves both. DoH gets `doh_path` and everything under it, the ODoH and OHTTP paths, and DNS queries at `/` (`GET /?dns=` or `POST` with `application/dns-message`). Everything else goes to the dashboard. On a shared address:

- `tls_client_ca` cannot be set, because browsers send no client certificate.
- `control_tls_key_exchange` must equal `tls_key_exchange`, because one handshake serves both.
- `doh_path` and `ohttp_relays` paths must not overlap dashboard paths: `/`, `/v1/`, `/healthz`, `/readyz`, `/metrics`, `/openapi.json`, `/favicon.ico`, the `.js` files and `/.well-known/acme-challenge/`.
- DoH rules apply first. Clients the DNS access control drops cannot reach the dashboard, and dashboard connections count against the DoH connection limit.

### `control_tls_key_exchange`

**Type:** enum (`prefer_hybrid` / `require_hybrid`)  
**Default:** `prefer_hybrid`

**TOML:**

```toml
control_tls_key_exchange = "require_hybrid"
```

Whether HTTPS dashboard connections must use a post-quantum hybrid key exchange. With `require_hybrid`, browsers without a [hybrid](../cryptography.md#tls) over TLS 1.3 cannot open the dashboard.

### `control_public_origins`

**Type:** array  
**Default:** `[]`

**TOML:**

```toml
control_public_origins = ["https://dns.example.com"]
```

HTTPS addresses other machines reach the dashboard at. The HTTPS listening address and the reverse proxy accept only requests whose Host header is one of these. The proxy must pass this address through unchanged in the Host header.

### `control_trusted_proxies`

**Type:** array  
**Default:** `[]`

**TOML:**

```toml
control_trusted_proxies = ["127.0.0.1/32"]
```

Local address ranges your reverse proxy connects from. Only requests from these addresses may use the public dashboard address, and only their X-Forwarded-For client address is trusted.

### `control_allow`

**Type:** array
**Default:** `[]` (no limit)

**TOML:**

```toml
control_allow = ["198.51.100.0/24", "2001:db8::7"]
```

Remote clients (CIDR ranges or addresses) allowed to use the dashboard and the management API. Others get 403 before the sign-in page. Requires `control_listen_https` or `control_trusted_proxies`. Requests through a trusted proxy are checked by their X-Forwarded-For client, so the proxy must set it. Not checked: direct connections to `control_listen` from this machine, and ACME HTTP-01. With `cluster_peers`, list the other nodes too; the Raft port is not affected.

### `control_token`

**Type:** string  
**Default:** `""` (empty)

**TOML:**

```toml
control_token = "REPLACE_WITH_RANDOM_CONTROL_TOKEN"
# Replace with a generated secret before starting the service.
```

Token that authenticates administrator API requests.

### `control_admin_tokens`

**Type:** array  
**Default:** `[]`

**TOML:**

```toml
control_admin_tokens = ["REPLACE_WITH_RANDOM_ADMIN_TOKEN"]
# Replace with a generated secret before starting the service.
```

Additional API tokens with full administrative access.

### `control_readonly_tokens`

**Type:** array  
**Default:** `[]`

**TOML:**

```toml
control_readonly_tokens = ["REPLACE_WITH_RANDOM_READONLY_TOKEN"]
# Replace with a generated secret before starting the service.
```

API tokens limited to read-only endpoints.

### `users`

**Type:** nested table / table array  
**Default:** `[]`

**TOML:**

```toml
[[users]]
name = "viewer"
password_hash = "REPLACE_WITH_HASH_FROM_CLI"
role = "readonly"
# Generate password_hash with OnetDNS --cli passwd. Do not use plaintext passwords.
```

See [structured table fields](structures.md#users) for the nested field definitions.

Dashboard users, password hashes, and roles.

### `clients`

**Type:** nested table / table array  
**Default:** `[]`

**TOML:**

```toml
[[clients]]
name = "Workstation"
ids = ["192.168.1.50/32"]
disable_filtering = false
```

See [structured table fields](structures.md#clients) for the nested field definitions.

Named clients with addresses, tags, filter exceptions, and optional dedicated upstreams.

### `log_level`

**Type:** enum (`error` / `warn` / `info` / `debug` / `trace`)  
**Default:** not set

**TOML:**

```toml
log_level = "info"
```

Minimum detail level written to the system log. Debug and trace produce substantially more output.

### `querylog`

**Type:** boolean  
**Default:** `true`

**TOML:**

```toml
querylog = false
```

Records query name, client, transport, and result in the recent query log.

Turning it off stops recording only. The query-log directory stays open, so what is already stored can still be searched and cleared and is still deleted after `querylog_retention_secs`. An empty `querylog_dir` keeps no query log on disk.

### `querylog_size`

**Type:** integer  
**Default:** `200`

**TOML:**

```toml
querylog_size = 200
```

Maximum recent query-log entries kept in memory and exposed to the dashboard.

**Unit:** entries.

### `querylog_retention_secs`

**Type:** integer, or a duration such as `"30s"` or `"1d"`  
**Default:** `"90d"`

**TOML:**

```toml
querylog_retention_secs = "90d"
```

Removes query-log entries older than this, in memory and in `querylog_dir`. The directory deletes whole segments, so an entry can stay on disk longer, by about 1/128 of this time with the default `querylog_max_bytes`, left out of searches. `0` keeps them until `querylog_size` or `querylog_max_bytes` removes them.

**Unit:** seconds.

### `anonymize_client_ip`

**Type:** boolean  
**Default:** `false`

**TOML:**

```toml
anonymize_client_ip = false
```

Clears the tail of client addresses in the query log and statistics, keeping the leading bits set by `anonymize_client_ip_v4_prefix` and `anonymize_client_ip_v6_prefix`. Turning it on also rewrites the records already in `querylog_dir`. Server log lines keep whole addresses.

### `anonymize_client_ip_v4_prefix`

**Type:** integer
**Default:** `24`

**TOML:**

```toml
anonymize_client_ip_v4_prefix = 24
```

Leading bits of an IPv4 address kept when `anonymize_client_ip` is on, from 0 to 31.

### `anonymize_client_ip_v6_prefix`

**Type:** integer
**Default:** `48`

**TOML:**

```toml
anonymize_client_ip_v6_prefix = 48
```

Leading bits of an IPv6 address kept when `anonymize_client_ip` is on, from 0 to 64.

### `querylog_ignored`

**Type:** array  
**Default:** `[]`

**TOML:**

```toml
querylog_ignored = ["example.com"]
```

Queries for these domains and descendants are omitted from the query log and the statistics.

### `querylog_dir`

**Type:** string  
**Default:** not set

**TOML:**

```toml
querylog_dir = "/var/lib/OnetDNS/querylog"
```

Directory that keeps every logged query on disk for search. When not set, `querylog` next to the configuration file is used; if it cannot be opened, the server logs a warning and runs without it. A directory set here that cannot be opened is a configuration error. An empty string turns it off.

One process uses a directory at a time; a directory another process is using counts as one that cannot be opened. Instances that keep their configuration files in one directory need a `querylog_dir` each.

### `querylog_max_bytes`

**Type:** integer, or a size such as `"512MiB"` or `"1GiB"`  
**Default:** `"1GiB"`

**TOML:**

```toml
querylog_max_bytes = "1GiB"
```

Largest size of `querylog_dir`; past it, the oldest records are deleted.

**Unit:** bytes.

### `stats_retention_secs`

**Type:** integer, or a duration such as `"30s"` or `"1d"`  
**Default:** `0`

**TOML:**

```toml
stats_retention_secs = 0
```

Time span retained for dashboard time-series charts, from 1 minute to 7 days. `0` keeps 7 days.

**Unit:** seconds.

### `stats_file`

**Type:** string  
**Default:** not set

**TOML:**

```toml
stats_file = "/var/lib/OnetDNS/stats.json"
```

File used to save cumulative counters and top domain and client statistics.

### `persist_flush_secs`

**Type:** integer, or a duration such as `"30s"` or `"1d"`  
**Default:** `30`

**TOML:**

```toml
persist_flush_secs = 30
```

Interval used to write in-memory query logs and statistics to disk. The query log is also written as
soon as a worker thread holds 32 KiB of it. If the server is killed or the power fails, whatever was not
written yet is lost.

**Unit:** seconds.

### `dnstap_file`

**Type:** string  
**Default:** not set

**TOML:**

```toml
dnstap_file = "/var/log/OnetDNS/queries.dnstap"
```

File that receives dnstap frames.

### `dnstap_identity`

**Type:** string  
**Default:** `""` (empty)

**TOML:**

```toml
dnstap_identity = "dns1"
```

Name of this server recorded in dnstap output.

### `release_check`

**Type:** boolean  
**Default:** `true`

**TOML:**

```toml
release_check = false
```

Periodically checks GitHub for a new release.

### `update_channel`

**Type:** enum (`stable` / `alpha`)
**Default:** `"stable"`

**TOML:**

```toml
update_channel = "alpha"
```

Selects the update channel.

## Discovery and other settings

### `ddr_name`

**Type:** string  
**Default:** `""` (empty)

**TOML:**

```toml
ddr_name = "dns.example.com"
```

Server name announced so that devices can discover and switch to this server's encrypted DNS (DoH, DoT, DoQ) on their own. The TLS certificate must contain this name. Leave empty to announce nothing.

Devices find it in two ways. They can ask this server over plain DNS (DDR, RFC 9462). When DHCPv4, DHCPv6 or router advertisements are on, those services also send it as encrypted DNS options (DNR, RFC 9463): DHCP to devices that ask for option 162 (DHCPv4) or 144 (DHCPv6), router advertisements to every device. DNR names each encrypted listener at the DNS server addresses that service already hands out (`dhcp_dns`, or `dhcp_server_ip` when that is empty; `dhcp6_dns`; `ra_dns`), but only where the listener is bound to that address or to `0.0.0.0` or `[::]`. A listener on loopback alone is not announced. Announcements go in priority order (DoH, DoH3, DoT, DoQ), and any that do not fit the client's DHCPv4 message size or the 1280-byte limit of a router advertisement are left out.
