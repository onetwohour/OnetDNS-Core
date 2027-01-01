# Core server — configuration reference

[All configuration topics](README.md) · [Configuration guide](../configuration.md) · [Examples](../examples.md)

## How the core settings fit together

- `listen` selects *where* clients connect; `do_udp` and `do_tcp` select which classic DNS transports are enabled. A loopback listener cannot serve other machines, even if the host firewall permits port 53.
- `listen_dot`, `listen_doh`, `listen_doh3`, `listen_doq` and `listen_dnscrypt` enable independent inbound transports. They do not select the protocol used to contact an upstream resolver.
- `workers = 0` requests automatic sizing; it does not mean that DNS processing is disabled.
- Caching affects repeated lookups. A fast response does not establish that a filter rule was evaluated; confirm whether a cached or special fast path was used.
- Bounds and timeouts are distinct: a limit of zero can mean automatic, disabled or no retention depending on the option. Consult the individual description rather than applying one interpretation to all numeric settings.

## Options in this chapter

- [General and operating mode](#general-and-operating-mode)
- [Listening interfaces and incoming transports](#listening-interfaces-and-incoming-transports)
- [Query processing and EDNS](#query-processing-and-edns)
- [Caching and TTL](#caching-and-ttl)

## General and operating mode

### `mode`

**Type:** enum (`personal` / `public`)  
**Default:** `personal`

**TOML:**

```toml
mode = "personal"
```

Selects personal or public operating mode. Personal mode uses private/loopback ACL presets unless overridden; public mode accepts public clients by default. Additional access and rate-limit policies are configurable separately.

### `backend`

**Type:** enum (`forward` / `recurse` / `split`)  
**Default:** `forward`

**TOML:**

```toml
backend = "forward"
```

Forward to upstream DNS hands queries to the servers you list. Resolve recursively looks names up from the root servers without any upstream. Split by domain picks one of the two for each domain.

### `workers`

**Type:** integer  
**Default:** `0`

**TOML:**

```toml
workers = 0
```

Number of threads that receive plain DNS queries over UDP, and of threads that serve all TCP, TLS and QUIC connections and DNSCrypt queries. Zero matches the CPU count. A query that waits on an upstream server holds no thread, so slow upstreams need no change here.

**Unit:** threads.

## Listening interfaces and incoming transports

### `do_udp`

**Type:** boolean  
**Default:** `true`

**TOML:**

```toml
do_udp = true
```

Accepts plain DNS queries over UDP.

### `do_tcp`

**Type:** boolean  
**Default:** `true`

**TOML:**

```toml
do_tcp = true
```

Accepts plain DNS queries over TCP.

### `listen`

**Type:** array  
**Default:** `["127.0.0.1:53"]`

**TOML:**

```toml
listen = ["127.0.0.1:53", "192.168.1.10:53"]
```

IP addresses and ports that accept standard DNS requests.

### `listen_dot`

**Type:** array  
**Default:** `[]`

**TOML:**

```toml
listen_dot = ["0.0.0.0:853"]
# Requires appropriate TLS certificate/key configuration.
```

IP addresses and ports that accept DoT requests.

### `listen_doh`

**Type:** array  
**Default:** `[]`

**TOML:**

```toml
listen_doh = ["0.0.0.0:443"]
# Requires appropriate TLS certificate/key configuration.
```

IP addresses and ports that accept DoH requests. One of them can also be `control_listen_https` to serve the dashboard on the same port; see [`control_listen_https`](administration.md#control_listen_https).

### `listen_doq`

**Type:** array  
**Default:** `[]`

**TOML:**

```toml
listen_doq = ["0.0.0.0:853"]
# Requires appropriate TLS certificate/key configuration.
```

IP addresses and ports that accept DoQ requests.

### `listen_doh3`

**Type:** array  
**Default:** `[]`

**TOML:**

```toml
listen_doh3 = ["0.0.0.0:443"]
# Requires appropriate TLS certificate/key configuration.
```

IP addresses and ports that accept DoH3 requests.

### `listen_dnscrypt`

**Type:** array  
**Default:** `[]`

**TOML:**

```toml
listen_dnscrypt = ["0.0.0.0:5443"]
# Binds locally; generate stamps with the publicly reachable address.
```

Local IP addresses and ports on which DNSCrypt accepts both UDP and TCP requests. `0.0.0.0:5443` binds all local IPv4 interfaces; the public client address is supplied separately when generating a DNS stamp. A query that came through an Anonymized DNSCrypt relay shows the relay's address, so client policies, the ACL, rate limits and the query log all go by that address. See [DNSCrypt setup](../encrypted-dns.md#dnscrypt-setup).

### `dnscrypt_provider_name`

**Type:** string  
**Default:** `"2.dnscrypt-cert.onetdns"`

**TOML:**

```toml
dnscrypt_provider_name = "2.dnscrypt-cert.dns.example.com"
```

Provider name written into DNSCrypt certificates.

### `dnscrypt_relay`

**Type:** bool  
**Default:** `false`

**TOML:**

```toml
dnscrypt_relay = true
```

Passes Anonymized DNSCrypt queries arriving at `listen_dnscrypt` on to their server and returns the answer. The server sees only this server's address. The ACL and rate limits apply to the sender's address before anything is passed on. See [Running a relay](../encrypted-dns.md#running-a-relay).

### `dnscrypt_relay_ports`

**Type:** array  
**Default:** `[443]`

**TOML:**

```toml
dnscrypt_relay_ports = [443, 5443]
```

Server ports relayed queries may go to. Queries for any other port are not passed on.

### `dnscrypt_relay_allow_targets`

**Type:** array  
**Default:** `[]`

**TOML:**

```toml
dnscrypt_relay_allow_targets = ["192.168.1.0/24"]
```

Networks (CIDR) relayed queries may go to even though they are not public addresses or are this server. Left empty, queries go only to public addresses of other servers.

### `doh_path`

**Type:** string  
**Default:** `"/dns-query"`

**TOML:**

```toml
doh_path = "/dns-query"
```

HTTP path used for DoH requests, normally /dns-query. If the dashboard shares a DoH address, this path must not overlap a dashboard path.

### `odoh_target`

**Type:** boolean  
**Default:** `false`

**TOML:**

```toml
listen_doh = ["0.0.0.0:443"]
odoh_target = true
```

Answers Oblivious DoH (RFC 9230) on the `listen_doh` and `listen_doh3` listeners: encrypted queries an ODoH proxy POSTs to `doh_path`, and the key configuration at `/.well-known/odohconfigs`. Requires an address in `listen_doh` or `listen_doh3`. The key is created on first use as `odoh-target.key` next to the configuration file and kept across restarts. Queries arrive from the proxy's address, so client policy, ACLs, rate limits and the query log all see the proxy, not the client behind it. See [Oblivious DoH](../encrypted-dns.md#oblivious-doh).

### `odoh_proxy_targets`

**Type:** array  
**Default:** `[]`

**TOML:**

```toml
listen_doh = ["0.0.0.0:443"]
odoh_proxy_targets = ["https://odoh.example.net/dns-query"]
```

Makes the `listen_doh` and `listen_doh3` listeners an Oblivious DoH proxy for these targets, each written as `https://host[:port]/path`, with `#name` to set the TLS server name as in `upstream_urls`. A client names the target in the `targethost` and `targetpath` query parameters of a POST to `doh_path`; a request for a host, port or path not listed gets HTTP 403, so the proxy relays nowhere else. Empty, the default, turns the proxy off. Requires an address in `listen_doh` or `listen_doh3`.

The proxy cannot read what it relays. The relayed messages are not in the query log; the ACL and rate limits still apply to the client that sends them. Each target sees every relayed query as coming from this server. A target given by hostname is looked up through the same cache and upstreams (or recursion) as client queries, and again when its TTL runs out. This server's zones, stub zones, filters and rewrites do not apply to that lookup. See [Oblivious DoH](../encrypted-dns.md#oblivious-doh).

### `ohttp_gateway`

**Type:** boolean  
**Default:** `false`

**TOML:**

```toml
listen_doh = ["0.0.0.0:443"]
ohttp_gateway = true
```

Runs an Oblivious HTTP gateway (RFC 9458) for DoH on the `listen_doh` and `listen_doh3` listeners: the key configuration by GET at `/.well-known/ohttp-gateway`, and encrypted DoH requests for `doh_path` POSTed to the same path. Requires an address in `listen_doh` or `listen_doh3`. The key is created on first use as `ohttp-gateway.key` next to the configuration file and kept across restarts. Requests arrive from the relay's address, so client policy, ACLs, rate limits and the query log all see the relay, not the client behind it. With `ddr_name` set, DDR announces the gateway with the `ohttp` parameter. See [Oblivious HTTP](../encrypted-dns.md#oblivious-http).

### `ohttp_relays`

**Type:** nested table / table array
**Default:** `[]`

**TOML:**

```toml
listen_doh = ["0.0.0.0:443"]

[[ohttp_relays]]
path = "/relay/example"
gateway = "https://gateway.example.net/.well-known/ohttp-gateway"
```

Oblivious HTTP relay resources (RFC 9458) on the `listen_doh` and `listen_doh3` listeners. Each entry's `path` takes `message/ohttp-req` requests by POST and sends them to its `gateway`, written as `https://host[:port]/path`, with `#name` to set the TLS server name as in `upstream_urls`. A `path` starts with `/`, appears once, and is none of `doh_path`, the paths under it, `/.well-known/ohttp-gateway` and `/.well-known/odohconfigs`. Empty, the default, turns the relay off. Requires an address in `listen_doh` or `listen_doh3`.

The relay cannot read what it relays and passes on none of the client's header fields. Relayed requests are not in the query log; the ACL and rate limits still apply to the client that sends them. A gateway given by hostname is looked up through the same cache and upstreams (or recursion) as client queries, and again when its TTL runs out. This server's zones, stub zones, filters and rewrites do not apply to that lookup. See [Oblivious HTTP](../encrypted-dns.md#oblivious-http).

### `proxy_protocol_ports`

**Type:** array  
**Default:** `[]`

**TOML:**

```toml
proxy_protocol_ports = [53]
```

Local listener ports that parse PROXY protocol headers.

### `proxy_protocol_trusted`

**Type:** array  
**Default:** `[]`

**TOML:**

```toml
proxy_protocol_trusted = ["127.0.0.1/32"]
```

Proxy address ranges allowed to send PROXY protocol headers.

## Query processing and EDNS

### `query_timeout_secs`

**Type:** integer, or a duration such as `"30s"` or `"1d"`  
**Default:** `5`

**TOML:**

```toml
query_timeout_secs = 5
```

Maximum time to wait for one upstream DNS response.

**Unit:** seconds.

### `max_inflight`

**Type:** integer  
**Default:** `0`

**TOML:**

```toml
max_inflight = 0
```

Limits the number of DNS queries processed at the same time.

### `edns_buffer_size`

**Type:** integer  
**Default:** `1232`

**TOML:**

```toml
edns_buffer_size = 1232
```

UDP answer size this server advertises that it can receive. UDP answers sent by this server never exceed 1232 bytes regardless of this value.

**Unit:** bytes.

### `edns_padding_block`

**Type:** integer  
**Default:** `0`

**TOML:**

```toml
edns_padding_block = 0
```

Pads the response to an encrypted query that has padding to a multiple of this size. Zero disables padding.

**Unit:** bytes.

### `edns_tcp_keepalive_secs`

**Type:** integer, or a duration such as `"30s"` or `"1d"`  
**Default:** `0`

**TOML:**

```toml
edns_tcp_keepalive_secs = 0
```

How long a TCP or DoT connection stays open waiting for the next query, advertised through the EDNS TCP Keepalive option. Zero advertises nothing and leaves each transport its own idle limit.

**Unit:** seconds.

### `deny_any`

**Type:** boolean  
**Default:** `true`

**TOML:**

```toml
deny_any = true
```

Returns only a short answer to ANY queries, which ask for every record type at once. ANY queries are commonly used in amplification attacks.

### `minimal_responses`

**Type:** boolean  
**Default:** `false`

**TOML:**

```toml
minimal_responses = false
```

Keeps answers small by including only what was asked and leaving out supplementary records.

### `ecs_mode`

**Type:** enum (`off` / `strip` / `send`)  
**Default:** `off`

**TOML:**

```toml
ecs_mode = "off"
```

Controls whether EDNS Client Subnet is removed, preserved, or sent with a configured value.
Only forwarded queries carry it: recursive resolution sends none.

### `ecs_custom_ip`

**Type:** string  
**Default:** not set

**TOML:**

```toml
ecs_custom_ip = "203.0.113.1"
# Requires ecs_mode = "send" for client-subnet injection.
```

Fixed client address or subnet used when sending ECS.

### `dns64_prefix`

**Type:** string  
**Default:** not set

**TOML:**

```toml
dns64_prefix = "64:ff9b::/96"
```

NAT64 prefix used to synthesize IPv6 addresses from IPv4 answers.

### `dns64_synthall`

**Type:** boolean  
**Default:** `false`

**TOML:**

```toml
dns64_synthall = false
```

Synthesizes DNS64 addresses from A records even when AAAA records already exist.

## Caching and TTL

### `cache_size`

**Type:** integer  
**Default:** `0`

**TOML:**

```toml
cache_size = 0
```

Maximum number of DNS responses kept in memory, for all clients together. Zero sizes the cache by how
much memory there is: it may use 1/38 of the memory the server is allowed, which is about 220 MB on an
8 GB machine. Turn the response cache off with [`cache_enabled`](#cache_enabled).

With a number, the responses and the failed lookups remembered for up to five minutes (RFC 9520) use at
most about `cache_size` × 1,232 bytes, so a response of thousands of records takes the room of many small
ones. Such a cache shrinks when zones, filter lists and policies leave less memory than it asks for.

**Unit:** entries.

### `min_ttl`

**Type:** integer, or a duration such as `"30s"` or `"1d"`  
**Default:** `0`

**TOML:**

```toml
min_ttl = 0
```

Raises shorter authoritative TTLs to this value before caching.

**Unit:** seconds.

### `max_ttl`

**Type:** integer, or a duration such as `"30s"` or `"1d"`  
**Default:** `86400`

**TOML:**

```toml
max_ttl = 86400
```

Longest time an answer stays in the cache. Longer TTLs are shortened to this value, including in the answer sent to the client.

**Unit:** seconds.

### `neg_min_ttl`

**Type:** integer, or a duration such as `"30s"` or `"1d"`  
**Default:** `0`

**TOML:**

```toml
neg_min_ttl = 0
```

Keeps "name does not exist" and "no such record type" answers in the cache for at least this long. Signed DNSSEC answers are never kept longer than their signatures allow.

**Unit:** seconds.

### `neg_max_ttl`

**Type:** integer, or a duration such as `"30s"` or `"1d"`  
**Default:** `86400`

**TOML:**

```toml
neg_max_ttl = 86400
```

Longest time "name does not exist" and "no such record type" answers stay in the cache. Longer TTLs are shortened to this value, including in the answer sent to the client.

**Unit:** seconds.

### `cache_enabled`

**Type:** boolean  
**Default:** `true`

**TOML:**

```toml
cache_enabled = true
```

Stores DNS responses in memory for repeated queries.

### `sharded_cache`

**Type:** boolean  
**Default:** `false`

**TOML:**

```toml
sharded_cache = false
```

Splits the answer cache into parts so that many simultaneous queries do not wait on each other. Increases throughput on servers with many CPU cores.

### `cache_shards`

**Type:** integer  
**Default:** `16`

**TOML:**

```toml
cache_shards = 16
```

Number of parts the cache is split into when the split cache is on.

### `serve_stale_secs`

**Type:** integer, or a duration such as `"30s"` or `"1d"`  
**Default:** `0`

**TOML:**

```toml
serve_stale_secs = 0
```

How long an expired cached response may be served when upstream resolution fails. Requires an enabled response cache with a nonzero TTL.

**Unit:** seconds.

### `serve_expired_reply_ttl`

**Type:** integer, or a duration such as `"30s"` or `"1d"`  
**Default:** `30`

**TOML:**

```toml
serve_expired_reply_ttl = 30
```

TTL placed on expired responses sent to clients.

**Unit:** seconds.

### `serve_expired_ttl_reset`

**Type:** boolean  
**Default:** `false`

**TOML:**

```toml
serve_expired_ttl_reset = false
```

Each failed refresh of an expired answer starts the period during which it may still be served over.

### `serve_expired_client_timeout_ms`

**Type:** integer, or a duration such as `"500ms"` or `"2s"`  
**Default:** `0`

**TOML:**

```toml
serve_expired_client_timeout_ms = 0
```

Switches to an expired cached response if no fresh answer arrives within this time.

**Unit:** ms.

### `serve_stale_refresh`

**Type:** boolean  
**Default:** `false`

**TOML:**

```toml
serve_stale_refresh = false
```

Returns the expired response first and refreshes it in the background.

### `prefetch`

**Type:** boolean  
**Default:** `false`

**TOML:**

```toml
prefetch = false
```

Refreshes a cached answer before it expires, when a client asks for it near the end of its TTL. Requires an enabled response cache with a nonzero TTL.

### `prefetch_ttl_pct`

**Type:** integer  
**Default:** `90`

**TOML:**

```toml
prefetch_ttl_pct = 90
```

Percentage of the original TTL after which a query refreshes the answer; 90 means the last 10% of the TTL. Values from 1 to 99 are accepted.

**Unit:** %.

### `rrset_roundrobin`

**Type:** boolean  
**Default:** `false`

**TOML:**

```toml
rrset_roundrobin = false
```

When a name has several addresses, rotates their order in each answer so that connections do not all go to one address.
