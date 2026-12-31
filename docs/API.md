# OnetDNS management API

The dashboard is built on this API and served from the same address, so anything you can do in the dashboard you can also script.

## Address

The API listens on `control_listen`, `127.0.0.1:8553` by default, and speaks plain HTTP/1.1. It answers only requests addressed to a loopback host. To manage a server from another machine, set `control_listen_https`: the API then also speaks HTTPS on that address and answers requests addressed to one of `control_public_origins`. An SSH tunnel, or an HTTPS reverse proxy on the same machine with `control_trusted_proxies` and `control_public_origins` set, also works; the [README](../README.md) describes both.

Paths below are relative to that address, for example `http://127.0.0.1:8553/v1/stats`. The server also serves this reference as an OpenAPI 3.1 document at `/openapi.json`.

## Authentication

Send an API token in the `Authorization` header:

```sh
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8553/v1/stats
```

Tokens come from the config file (`control_token` and `control_admin_tokens` for admin access, `control_readonly_tokens` for read-only access) or from `POST /v1/tokens`, which shows a new token only once.

The dashboard signs in with `POST /v1/login` and uses the session cookie it gets back. A request authenticated by that cookie must send `X-OnetDNS-CSRF: 1` with every method other than GET, or it fails with 403. Requests with a bearer token do not need the header. If a request sends a bearer token, only the token counts: a wrong token fails even when the cookie is valid.

A session ends an hour after its last activity or a day after sign-in, whichever comes first. A request that sends `X-OnetDNS-Background: 1` does not count as activity; the dashboard sends it with the requests it makes on its own, so a screen left open signs out.

A wrong password, at sign-in or as the current password of `POST /v1/password`, counts against the account. The 100th wrong password in a row locks the password, and both return 423 until the account gets a new one: run `OnetDNS --cli passwd` and replace the account's `password_hash` in the config file. Only a network the account signed in from before can make the 100th attempt; after 99, any other network gets 423, so guesses from elsewhere cannot lock the password. A correct password clears the count, and a restart forgets it. Both return 503 while too many password checks are running, or while another from the same network is.

## Access

Every endpoint below lists who may call it:

| Access | Who may call it |
|---|---|
| none | Anyone, without a token or session |
| read-only | Any valid token or session |
| admin | Admin tokens and admin sessions |

A request without valid credentials gets 401, and a read-only caller gets 403 from an admin endpoint.

## Requests and responses

- Request bodies are JSON unless an endpoint lists another type. Send a matching `Content-Type`; a missing or different one gets 415. Requests in progress and the responses being sent share a part of the memory the server may use, so how long either can be grows with the machine. A request longer than all of that memory gets 413, and a response that needs more than all of it gets 500. One that fits once other requests are answered gets 503 with `Retry-After: 1`; send it again. The response to a request that changed something is always sent. The config file itself has no size limit.
- A JSON body may hold only the fields its endpoint lists; any other field gets 400.
- A method other than GET, HEAD, OPTIONS, POST, PUT, PATCH, and DELETE gets 501.
- Responses are JSON unless an endpoint lists otherwise. Most endpoints reject a request with a 4xx status and `{"error":"..."}`. Authentication and access failures (401, 403) come back as plain text.
- Later releases may add fields to a response and new values to a field such as `status`. Ignore the ones you do not know.
- While the server applies new settings, requests that change anything get 503. Retry once `/readyz` returns 200.
- `GET /v1/config` returns an `ETag` for the saved config file. Send it back as `If-Match` on a change, and the change runs only while the file still has that tag; otherwise it gets 412 and changes nothing, so read the file again and repeat the change. `If-Match: *` only requires that a config file exists. Requests without `If-Match` run as before. A few changes save outside the lock that orders changes and refuse `If-Match` with 400: adding or refreshing a blocklist (`POST /v1/filter/subscriptions`, `POST /v1/filter/subscriptions/refresh`), self-update, and `POST /v1/cluster/propose`. Editing the file by hand does not take that lock either. Tags change when the server starts afresh; an update that takes over without stopping the service keeps them.
- Every request that changes something, and every authentication or access failure, goes to the audit log (`GET /v1/audit`). An entry lists the fields a request sent (`request_keys`) and, for a change, the settings its answer says it changed (`changed_keys`), but keeps only values that cannot be secret, such as `name` and `id`; a change that creates something, such as a token, is logged with the `id` from its answer, never the token. Requests that fail to authenticate are kept apart in `unauthenticated`, so however many there are, they cannot push out `entries`. With a configuration file, the log is also kept in `audit.jsonl` and `audit-unauthenticated.jsonl` beside it, so it survives restarts and updates.
- A change that rebuilds the filter answers after the rebuild, and a failed rebuild undoes it. Send `Prefer: respond-async` to get the answer once the change is saved; the filter catches up in the background, and `GET /v1/filter/apply` reports when it has. If that rebuild fails, the change stays saved and the previous filter keeps running. The header applies to `POST /v1/services`, `POST /v1/config/set`, `POST` and `DELETE /v1/rewrites`, `PATCH` and `DELETE /v1/filter/subscriptions`, `POST /v1/filter/subscriptions/refresh`, `POST` and `DELETE /v1/filter/rules`, `POST`, `PATCH`, and `DELETE /v1/clients`, and `POST` and `DELETE /v1/clients/tokens`. A `/v1/config/set` that changes `blocklists` or `allowlists` still waits, because only a rebuild can check those files.

## Jobs

Blocklist refreshes and the self-update check, install, and rollback run as background jobs. The request returns `{"id":...,"status":"running"}` at once. Poll `GET /v1/jobs/{id}` until `status` is `done` or `failed`; `result` then holds a one-line outcome.

## Clusters

With Raft enabled, requests that change settings are accepted only on the leader, which replicates them to every node. Followers reject them with 409. Self-update requests act only on the node you send them to. Nodes ignore cluster messages from nodes that run a different OnetDNS version, so update one node at a time.

## Example: update a node

```sh
API=http://127.0.0.1:8553
AUTH="Authorization: Bearer $ADMIN_TOKEN"

# Check for a newer release. The response carries a job id.
curl -s -X POST -H "$AUTH" $API/v1/system/update/check
curl -s -H "$AUTH" $API/v1/jobs/$JOB_ID

# What the check found: result is up_to_date, available, manual, or failed.
curl -s -H "$AUTH" $API/v1/system/update

# Install the version the check found. launch in the status above says how the node starts it.
curl -s -X POST -H "$AUTH" -H "Content-Type: application/json" \
  -d '{"version":"<new_version from the status>"}' $API/v1/system/update/apply
```

## Endpoints

<!-- Generated from openapi_json in crates/onetdns-control/src/api/openapi.rs; access comes from Role::allows. Do not edit between the markers. Regenerate with: ONETDNS_WRITE_API_DOC=1 cargo test -p onetdns-control api::openapi::tests::reference -->
<!-- endpoints:begin -->

### Service

Liveness and readiness probes and this OpenAPI document. They need no authentication.

| Method | Path | Access | Summary |
|---|---|---|---|
| GET | `/healthz` | none | Process liveness check |
| GET | `/openapi.json` | none | This OpenAPI spec |
| GET | `/readyz` | none | DNS service readiness check |

#### `GET /healthz`

| Status | Response |
|---|---|
| 200 | ok |

#### `GET /openapi.json`

| Status | Response |
|---|---|
| 200 | OpenAPI 3.1 document |

#### `GET /readyz`

| Status | Response |
|---|---|
| 200 | ready |
| 503 | not ready |

### Authentication

Sign-in sessions, the first admin account, passwords, and API tokens.

| Method | Path | Access | Summary |
|---|---|---|---|
| GET | `/v1/auth` | none | Current authentication state and role |
| POST | `/v1/setup` | none | Create the first admin account |
| POST | `/v1/login` | none | Sign in with username and password |
| POST | `/v1/logout` | none | End the current sign-in session |
| POST | `/v1/password` | read-only | Change the signed-in user's password and revoke all of that user's sessions |
| GET | `/v1/tokens` | read-only | Management API tokens. Token values are masked; only the role and a stable ID are returned |
| POST | `/v1/tokens` | admin | Issue a management API token (admin only). The token is read-only unless role is admin. The full token value is returned only once, in this response |
| DELETE | `/v1/tokens` | admin | Revoke a management API token (admin only). The primary control token from the config file cannot be deleted |

#### `GET /v1/auth`

The control token is for the API only and is never turned into a session cookie. Web console sessions are issued only by /v1/login.

| Status | Response |
|---|---|
| 200 | `{login_enabled,authenticated,role,user,setup_code_file,route}` |

#### `POST /v1/setup`

Available only while no account exists. Returns 409 once any account exists.

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `user` | string | yes |
| `password` | string, at least 15 characters | yes |
| `code` | string | yes |

| Status | Response |
|---|---|
| 200 | Session cookie and {ok,user,role} |
| 400 | Username or password does not meet the rules |
| 409 | An account already exists |

#### `POST /v1/login`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `user` | string | yes |
| `password` | string | yes |

| Status | Response |
|---|---|
| 200 | Session cookie and {authenticated,role,user} |
| 401 | Credentials do not match |
| 423 | Too many wrong passwords in a row: 100, or 99 for a network the account never signed in from |
| 503 | Too many password checks running |

#### `POST /v1/logout`

| Status | Response |
|---|---|
| 200 | `{ok:true}` |

#### `POST /v1/password`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `current_password` | string | yes |
| `new_password` | string, at least 15 characters | yes |

| Status | Response |
|---|---|
| 200 | `{changed,reloading}` |
| 403 | Current password does not match |
| 423 | Too many wrong passwords in a row: 100, or 99 for a network the account never signed in from |
| 503 | Too many password checks running |

#### `GET /v1/tokens`

| Status | Response |
|---|---|
| 200 | `{tokens:[{id,role,masked}]}` |

#### `POST /v1/tokens`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `role` | string: `admin`, `readonly` | no |

| Status | Response |
|---|---|
| 200 | `{created,role,token,id}` |
| 400 | `{error}` |

#### `DELETE /v1/tokens`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `id` | string | yes |

| Status | Response |
|---|---|
| 200 | `{removed}` |
| 404 | `{error}` |

### Statistics and logs

Query statistics, recent queries, the dashboard stream, Prometheus metrics, and the audit log.

| Method | Path | Access | Summary |
|---|---|---|---|
| GET | `/v1/stats` | read-only | Stats and recent DNS queries |
| GET | `/v1/metrics` | read-only | Dashboard stats |
| GET | `/v1/queries` | read-only | Recent DNS queries |
| GET | `/v1/stats/history/{range}` | read-only | Total and blocked queries over the last range seconds |
| GET | `/v1/top` | read-only | Most queried domains, blocked entries, and clients |
| GET | `/v1/audit` | read-only | Management actions and access denials |
| GET | `/v1/dashboard/ws` | read-only | Dashboard WebSocket |
| GET | `/metrics` | read-only | Prometheus exposition |
| GET | `/v1/querylog/search` | read-only | Search logged queries, newest first |
| POST | `/v1/querylog/clear` | admin | Delete every logged query, the ones on disk too |

#### `GET /v1/stats`

| Status | Response |
|---|---|
| 200 | Cumulative stats and recent queries |
| 401 | Not authenticated |

#### `GET /v1/metrics`

| Status | Response |
|---|---|
| 200 | `{metrics:{...}}` |

#### `GET /v1/queries`

| Status | Response |
|---|---|
| 200 | `{recent:[...]}` |

#### `GET /v1/stats/history/{range}`

| Parameter | In | Type |
|---|---|---|
| `range` | path | integer: `60`, `300`, `3600`, `86400`, `604800` |

| Status | Response |
|---|---|
| 200 | {range_secs, bucket_secs, now_ms, points:[{ts_ms, queries, blocked, avg_latency_ms, cache_hit_pct}]}, oldest first. Each point counts bucket_secs from ts_ms on, the last one only up to now_ms, and the first lies before the range. An average is null when nothing was measured |
| 400 | Unsupported range |

#### `GET /v1/top`

| Status | Response |
|---|---|
| 200 | Top entries by query count |

#### `GET /v1/audit`

| Status | Response |
|---|---|
| 200 | Recent requests from authenticated callers in entries, and requests that failed to authenticate in unauthenticated |

#### `GET /v1/dashboard/ws`

Sends query events, stats, top entries, and job status over one connection. Uses the onetdns.v1 subprotocol; pass resume.&lt;event_id&gt;.&lt;ts_ms&gt; of the last event read to resume after reconnecting.

| Status | Response |
|---|---|
| 101 | WebSocket connection |

#### `GET /metrics`

| Status | Response |
|---|---|
| 200 | text/plain 0.0.4 |

#### `GET /v1/querylog/search`

Reads the query log directory, or the recent query log while the directory is off. Conditions combine with AND; an empty value is ignored. A page that reaches the read limit ends early: pass next_before as before to continue.

| Parameter | In | Type | Description |
|---|---|---|---|
| `q` | query | string | Text in the name, client, client policy, answers, or rule, ignoring case |
| `domain` | query | string | This name and names below it |
| `client` | query | string | Client address or CIDR range |
| `client_id` | query | string | Client ID, ignoring case; a MAC address may use colons or hyphens |
| `profile` | query | string | Name of the client policy the query matched, as written |
| `profile_by` | query | string | What matched the client policy: addr (the source address), mtls (a client certificate), token (a DoH path token), mac (the neighbor table), dhcp (the DHCPv4 lease the server gave the source address), or edns-mac (the MAC address a relay in `edns_mac_trusted` put in the query) |
| `action` | query | string | Comma-separated: resolved, blocked, rewritten, denied, throttled, servfail, refused |
| `transport` | query | string | Comma-separated: do53-udp, do53-tcp, dot, doh, doh3, doq, dnscrypt |
| `rcode` | query | string | Response code name, such as NXDOMAIN |
| `qtype` | query | string | Query type name, such as AAAA |
| `upstream` | query | string | Text in the upstream name, ignoring case |
| `flags` | query | string | Comma-separated flags that must be set: cache_hit, secure, truncated, authenticated, edns, do, cd, rd, authoritative |
| `not_flags` | query | string | Comma-separated flags that must not be set |
| `since` | query | integer | Unix time in milliseconds, inclusive |
| `until` | query | integer | Unix time in milliseconds, exclusive |
| `before` | query | integer | Only IDs below this: next_before from the previous page |
| `limit` | query | integer | 1 or more; 100 when not given. A page also ends after about a second of reading, and before the memory for answers runs out |

| Status | Response |
|---|---|
| 200 | `{queries,next_before,unreadable_blocks,stored_bytes}` |
| 400 | `{error}` |

#### `POST /v1/querylog/clear`

| Status | Response |
|---|---|
| 200 | {cleared,before}; the deleted queries were all numbered below before |

### Configuration

Read, validate, compare, and change the config file and the running config.

| Method | Path | Access | Summary |
|---|---|---|---|
| POST | `/v1/config/validate` | admin | Check whether a TOML fragment is valid when merged into the current config. The actual config is not changed |
| POST | `/v1/config/diff` | admin | Compare a TOML fragment with the current config file and show which entries change and how they are applied |
| POST | `/v1/config/apply` | admin | Apply a config fragment (admin only): changes only the given top-level entries and keeps the rest. Filters, access control, rate limits, the query log, and upstream DNS server addresses apply without interrupting service |
| POST | `/v1/config/rollback` | admin | Roll back to the state before the last config apply (admin only) |
| GET | `/v1/config/effective` | read-only | The config the server is actually running: defaults merged in, sensitive values masked. Direct edits to the config file are not included until applied |
| GET | `/v1/config` | read-only | Values saved in the config file, including changes not yet applied to the server. Returns error details when the file cannot be read or parsed. The ETag header tags the file; send it back in If-Match to make a change only while the file is unchanged |
| GET | `/v1/config/status` | read-only | Check whether the config file matches the running config and show entries not yet applied. service_restart lists the entries whose change restarts the DNS service when the file is applied; conditional_hot_reload_keys lists the settings that can restart it under the current configuration. etag is the ETag of GET /v1/config, or null without a readable file |
| POST | `/v1/config/reload` | admin | Validate config file changes and apply them to the running server (admin only) |
| POST | `/v1/config/set` | admin | Change settings (admin only): merges the values into the TOML file, validates, and saves. Hot-reloadable entries apply without dropping connections; others restart the DNS service. Nested entries use their dedicated APIs |
| POST | `/v1/config/set/diff` | admin | Show which entries a /v1/config/set request with this body would change and how they would be applied, without changing anything (admin only) |
| GET | `/v1/config/schema` | read-only | Settings that /v1/config/set can change, with their types and descriptions |

#### `POST /v1/config/validate`

Request body (`text/plain`): string.

| Status | Response |
|---|---|
| 200 | `{valid:true}` |
| 400 | `{valid:false,error}` |

#### `POST /v1/config/diff`

Request body (`text/plain`): string.

| Status | Response |
|---|---|
| 200 | `{added[],removed[],changed[],effective_changed[],hot_reload[],service_restart[],restart_required}` |
| 400 | Returns the error when the proposed config is invalid |

#### `POST /v1/config/apply`

Request body (`text/plain`): string.

| Status | Response |
|---|---|
| 200 | `{applied,mode,restart_required,reloading,changed}` |
| 400 | Returns the error when the input is invalid or the config file cannot be used |

#### `POST /v1/config/rollback`

| Status | Response |
|---|---|
| 200 | `{rolled_back,restart_required}` |
| 409 | Returns an error when there is no previous config |

#### `GET /v1/config/effective`

| Status | Response |
|---|---|
| 200 | Running config (JSON) |

#### `GET /v1/config`

| Status | Response |
|---|---|
| 200 | Saved config values or a file error (JSON) |

#### `GET /v1/config/status`

| Status | Response |
|---|---|
| 200 | `{in_sync,source,etag,changed_keys[],service_restart[],restart_required,conditional_hot_reload_keys[],start_error,error?}` |

#### `POST /v1/config/reload`

| Status | Response |
|---|---|
| 200 | `{accepted,mode,restart_required,reloading,changed}` |
| 400 | {error}: config file is missing or invalid |

#### `POST /v1/config/set`

Request body (`application/json`): object.

| Status | Response |
|---|---|
| 200 | `{applied,mode,restart_required,reloading,changed,keys}` |
| 400 | {error}: unknown key or invalid value |

#### `POST /v1/config/set/diff`

Request body (`application/json`): object.

| Status | Response |
|---|---|
| 200 | `{added[],removed[],changed[],effective_changed[],hot_reload[],service_restart[],restart_required}` |
| 400 | {error}: unknown key or invalid value |

#### `GET /v1/config/schema`

| Status | Response |
|---|---|
| 200 | `{keys:[...],count}` |

### Filtering

Block and allow rules, blocklist subscriptions, blocked services, safe search, rewrites, access lists, and filter reports.

| Method | Path | Access | Summary |
|---|---|---|---|
| GET | `/v1/backup` | read-only | Back up user filter data: block and allow rules, blocked services, refused domains, safe search |
| POST | `/v1/reload` | admin | Reload blocklists from the current settings |
| POST | `/v1/block` | admin | Add a blocked domain |
| POST | `/v1/allow` | admin | Add an allowed domain |
| POST | `/v1/restore` | admin | Restore a user filter data backup (replaces everything) |
| POST | `/v1/safesearch` | admin | Change the safe search setting |
| GET | `/v1/rewrites` | read-only | DNS rewrite rules |
| POST | `/v1/rewrites` | admin | Add or replace a DNS rewrite rule (admin only) |
| DELETE | `/v1/rewrites` | admin | Delete a DNS rewrite rule (admin only) |
| GET | `/v1/services` | read-only | Blockable services and whether each is blocked |
| POST | `/v1/services` | admin | Change service blocking |
| GET | `/v1/access` | read-only | Allowed, blocked, and silently dropped networks, what happens to clients that match no access rule (allow, deny, or drop), and domains answered with REFUSED. Use the config API to change them |
| GET | `/v1/plugins` | read-only | WASM plugin metrics |
| GET | `/v1/filter/report` | read-only | Filter rule load results and why rules were skipped |
| GET | `/v1/filter/top-rules` | read-only | Top N rules by hits (when track_rule_hits is enabled) |
| GET | `/v1/filter/sources` | read-only | Rule count and cumulative hits per block or allow list |
| GET | `/v1/filter/subscriptions` | read-only | Subscriptions with title, enabled state, and rule count. Built-in lists enabled by safe browsing and parental control are included with a preset value; they are turned on and off only by those settings and cannot be deleted or disabled here |
| POST | `/v1/filter/subscriptions` | admin | Add a blocklist subscription (admin only). The list is downloaded first and is not saved if the download fails. With background, the download and save run as a job; follow it at /v1/jobs/{id} and then the filter rebuild at /v1/filter/apply |
| PATCH | `/v1/filter/subscriptions` | admin | Enable or disable a blocklist subscription (admin only). Enabling a list that was never downloaded downloads it first; with `Prefer: respond-async`, a job does that |
| DELETE | `/v1/filter/subscriptions` | admin | Delete a blocklist subscription (admin only) |
| POST | `/v1/filter/subscriptions/refresh` | admin | Refresh the given blocklist subscription (admin only). With `Prefer: respond-async`, the download runs as a job |
| GET | `/v1/filter/apply` | read-only | Whether changes saved with Prefer: respond-async have reached the running filter |
| GET | `/v1/filter/rules` | read-only | User block and allow rules, and domains answered with REFUSED |
| POST | `/v1/filter/rules` | admin | Add a filter rule (admin only) |
| DELETE | `/v1/filter/rules` | admin | Delete a filter rule (admin only) |

#### `GET /v1/backup`

| Status | Response |
|---|---|
| 200 | `{block,allow,services,refused_domains,safe_search}` |

#### `POST /v1/reload`

| Status | Response |
|---|---|
| 200 | `{block,allow}` |
| 403 | This action requires the admin role |

#### `POST /v1/block`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `domain` | string | yes |

| Status | Response |
|---|---|
| 200 | `{block,allow}` |

#### `POST /v1/allow`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `domain` | string | yes |

| Status | Response |
|---|---|
| 200 | `{block,allow}` |

#### `POST /v1/restore`

Request body (`application/json`): object.

| Status | Response |
|---|---|
| 200 | `{block,allow}` |
| 400 | Invalid input |

#### `POST /v1/safesearch`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `enable` | boolean | yes |

| Status | Response |
|---|---|
| 200 | `{safe_search}` |
| 400 | Could not save the config file |

#### `GET /v1/rewrites`

| Status | Response |
|---|---|
| 200 | `{rewrites:[{domain,answer}]}` |

#### `POST /v1/rewrites`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `domain` | string | yes |
| `answer` | string | yes |

| Status | Response |
|---|---|
| 200 | `{added,domain,mode,restart_required,reloading,changed}` |
| 400 | `{error}` |

#### `DELETE /v1/rewrites`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `domain` | string | yes |

| Status | Response |
|---|---|
| 200 | `{removed,domain,mode,restart_required,reloading,changed}` |
| 404 | `{error}` |

#### `GET /v1/services`

| Status | Response |
|---|---|
| 200 | `{count,services:[{id,name,group,rule_count,blocked}]}` |

#### `POST /v1/services`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `service` | string | yes |
| `enable` | boolean | yes |

| Status | Response |
|---|---|
| 200 | `{block,allow}` |

#### `GET /v1/access`

| Status | Response |
|---|---|
| 200 | `{allowed,blocked,dropped,unlisted,refused_domains}` |

#### `GET /v1/plugins`

| Status | Response |
|---|---|
| 200 | `[{name,eval,error,block,latency_us}]` |

#### `GET /v1/filter/report`

| Status | Response |
|---|---|
| 200 | `{rules_total,rules_applied,rules_skipped,skip_reasons}` |

#### `GET /v1/filter/top-rules`

| Status | Response |
|---|---|
| 200 | {enabled,top:[{rule,kind,client,hits}]}. kind is block, allow, rewrite, rpz or local_zone. A regex rule is written as /pattern/. client is the client entry the rule stands in, or null |

#### `GET /v1/filter/sources`

| Status | Response |
|---|---|
| 200 | {hits_enabled,sources:[{source,kind,rules,hits}]}. kind is url, file, or inline for the rules of no list |

#### `GET /v1/filter/subscriptions`

| Status | Response |
|---|---|
| 200 | {lists:[{url,title,enabled,rules,updated_unix,preset?,error?}],count,block_domains}. preset is safe_browsing or parental_control, and error says why the last download failed or, for a list there is no memory for, why its rules do not apply. A list without a usable copy has 0 rules |

#### `POST /v1/filter/subscriptions`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `url` | string | yes |
| `title` | string | no |
| `enabled` | boolean | no |
| `background` | boolean | no |

| Status | Response |
|---|---|
| 200 | {added,mode,restart_required,reloading,changed}, or {id,status} with background |
| 400 | `{error}` |
| 409 | {error}: the list is being downloaded already, or this node is not the cluster leader |
| 503 | `{error}` |

#### `PATCH /v1/filter/subscriptions`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `url` | string | yes |
| `enabled` | boolean | yes |

| Status | Response |
|---|---|
| 200 | {updated,enabled,mode,restart_required,reloading,changed,job?}. job is the id of the download |
| 400 | `{error}` |

#### `DELETE /v1/filter/subscriptions`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `url` | string | yes |

| Status | Response |
|---|---|
| 200 | `{removed,mode,restart_required,reloading,changed}` |
| 404 | `{error}` |

#### `POST /v1/filter/subscriptions/refresh`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `url` | string | yes |

| Status | Response |
|---|---|
| 200 | {refreshed:true}, or {id,status} with Prefer: respond-async |
| 400 | `{error}` |
| 409 | {error}: the list is being downloaded already |
| 503 | {error}: too many jobs are running |

#### `GET /v1/filter/apply`

| Status | Response |
|---|---|
| 200 | {pending,error,failed_ms?}. error says why the last rebuild failed, and failed_ms when |

#### `GET /v1/filter/rules`

| Status | Response |
|---|---|
| 200 | `{block,allow,refused_domains}` |

#### `POST /v1/filter/rules`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `kind` | string: `block`, `allow`, `refused_domain` | yes |
| `rule` | string | yes |

| Status | Response |
|---|---|
| 200 | `{updated,mode,restart_required,reloading,changed}` |
| 400 | `{error}` |

#### `DELETE /v1/filter/rules`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `kind` | string: `block`, `allow`, `refused_domain` | yes |
| `rule` | string | yes |

| Status | Response |
|---|---|
| 200 | `{updated,mode,restart_required,reloading,changed}` |
| 400 | `{error}` |

### Clients

Per-client policies, and the path tokens that tell DoH clients apart.

| Method | Path | Access | Summary |
|---|---|---|---|
| GET | `/v1/clients` | read-only | Per-client policies. `routing` marks a policy that decides where some client's queries go: removing it, or changing its addresses, client IDs, or MAC addresses, restarts the DNS service. `mac_candidates` pairs each random MAC address the client lists whose DHCP lease ended with the random address no client lists that now holds the host name that lease had: likely the same device under a new address, though any device can ask for a name. `PATCH /v1/clients` writes the new address in place of the old |
| POST | `/v1/clients` | admin | Add a client policy (admin only): ordinary block and allow policies apply without dropping connections; a client with its own upstream DNS servers restarts the DNS service |
| PATCH | `/v1/clients` | admin | Change a client (admin only): turn its filtering on or off, or write `new_mac` in place of `mac`, a MAC address it lists, as when one of its `mac_candidates` is confirmed. One request may do both |
| DELETE | `/v1/clients` | admin | Delete a client policy (admin only) |
| POST | `/v1/clients/tokens` | admin | Issue a path token to a client (admin only). A DoH or DoH3 client that puts the token after the DoH path, as in /dns-query/{token}, is that client. The token is returned only once, in this response; the client entry lists only `id`, the identity of the token, in its client_ids |
| DELETE | `/v1/clients/tokens` | admin | Revoke a path token (admin only): its identity leaves every client entry, so the server refuses the token |

#### `GET /v1/clients`

| Status | Response |
|---|---|
| 200 | `[{name,nets,client_ids,mac,tags,block_rules,disable_filtering,routing,mac_candidates:[{mac,new_mac,hostname,left_at}]}]` |

#### `POST /v1/clients`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `name` | string | yes |
| `ids` | array of strings | no |
| `client_ids` | array of strings | no |
| `mac` | array of strings | no |
| `tags` | array of strings | no |
| `block` | array of strings | no |
| `allow` | array of strings | no |
| `blocked_services` | array of strings | no |
| `disable_filtering` | boolean | no |
| `safe_search` | boolean | no |

| Status | Response |
|---|---|
| 200 | `{added,reloading}` |
| 400 | `{error}` |

#### `PATCH /v1/clients`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `name` | string | yes |
| `disable_filtering` | boolean | no |
| `mac` | string | no |
| `new_mac` | string | no |

| Status | Response |
|---|---|
| 200 | `{updated,name,disable_filtering?,mac?,new_mac?,reloading}` |

#### `DELETE /v1/clients`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `name` | string | yes |

| Status | Response |
|---|---|
| 200 | `{removed,reloading}` |
| 400 | `{error}` |

#### `POST /v1/clients/tokens`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `name` | string | yes |

| Status | Response |
|---|---|
| 200 | `{created,name,token,id,reloading}` |
| 400 | `{error}` |

#### `DELETE /v1/clients/tokens`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `id` | string | yes |

| Status | Response |
|---|---|
| 200 | `{removed,reloading}` |
| 404 | `{error}` |

### Resolution

Listen addresses, upstream DNS servers, the response cache, and query diagnostics.

| Method | Path | Access | Summary |
|---|---|---|---|
| POST | `/v1/policies/simulate` | read-only | Preview the policy and filter result for a DNS query |
| POST | `/v1/explain` | read-only | Preview the decision for a DNS query: explains the policy, filter, response code, and handling without sending a real query or changing the cache |
| GET | `/v1/listeners` | read-only | Active DNS listen addresses and per-transport status |
| POST | `/v1/resolve` | read-only | Send one real query to this server |
| POST | `/v1/upstreams/test` | admin | Test an upstream DNS server (admin only): sends a test query and reports reachability, latency, and response code |
| POST | `/v1/cache/flush` | admin | Flush this server's response caches, not the shared Redis cache (admin only). Returns the number of entries removed |
| GET | `/v1/upstreams` | read-only | Upstream DNS servers |
| POST | `/v1/upstreams` | admin | Add an upstream DNS server (admin only; applies without dropping connections) |
| DELETE | `/v1/upstreams` | admin | Delete an upstream DNS server (admin only; applies without dropping connections) |
| GET | `/v1/upstreams/authority-encryption` | read-only | Authoritative servers that recursion asks over DoT or DoQ |

#### `POST /v1/policies/simulate`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `client` | string | no |
| `client_id` | string | no |
| `qname` | string | yes |
| `qtype` | string | no |

| Status | Response |
|---|---|
| 200 | `{policy,filter,filter_stage,filter_matched,filter_list,decision}` |

#### `POST /v1/explain`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `client` | string | no |
| `client_id` | string | no |
| `qname` | string | yes |
| `qtype` | string | no |

| Status | Response |
|---|---|
| 200 | `{client,client_id,transport,qname,qtype,decision,rcode,policy,filter,filter_stage,filter_matched,filter_list,client_safe_search,matched,backend,route,dnssec,resolution,note}` |

#### `GET /v1/listeners`

| Status | Response |
|---|---|
| 200 | `{listeners:[...]}` |

#### `POST /v1/resolve`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `qname` | string | yes |
| `qtype` | string | no |

| Status | Response |
|---|---|
| 200 | `{qname,qtype,client,transport,server,rcode,authentic_data,truncated,elapsed_ms,answers[],authorities[]}` |
| 400 | Could not send the query |

#### `POST /v1/upstreams/test`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `addr` | string | yes |

| Status | Response |
|---|---|
| 200 | {ok,addr,latency_ms?,rcode?,answers?,error?}: latency_ms and answers when ok; error otherwise, with rcode when the server answered |
| 400 | `{error}` |

#### `POST /v1/cache/flush`

| Status | Response |
|---|---|
| 200 | `{flushed}` |

#### `GET /v1/upstreams`

| Status | Response |
|---|---|
| 200 | `[{id,addr,queries?,ok?,fail?,ewma_ms?}]` |

#### `POST /v1/upstreams`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `addr` | string | yes |

| Status | Response |
|---|---|
| 200 | `{added,mode,restart_required}` |
| 400 | `{error}` |

#### `DELETE /v1/upstreams`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `addr` | string | yes |

| Status | Response |
|---|---|
| 200 | `{removed,mode,restart_required}` |
| 400 | `{error}` |

#### `GET /v1/upstreams/authority-encryption`

| Status | Response |
|---|---|
| 200 | `[{addr,protocol}]` |

### TLS

Certificates for encrypted DNS: status, validation, replacement, revocation checks, and ACME issuance.

| Method | Path | Access | Summary |
|---|---|---|---|
| GET | `/v1/tls` | read-only | Where the TLS certificate comes from (files or self_signed), the certificate and private key paths, and encrypted DNS listener status |
| POST | `/v1/tls/validate` | admin | Validate the certificate the encrypted DNS listeners serve, or the configured files when none is served: private key, chain, and validity period (admin only). Trust path and hostname are not checked |
| POST | `/v1/tls/configure` | admin | Replace the TLS certificate and private key (admin only): accepts PEM bodies or file paths, checks the format and that the key matches, saves them, and restarts the encrypted DNS listeners. PEM bodies go to cert_path and key_path, tls_cert and tls_key, or next to the config file, in that order. Removes tls_self_signed_host |
| POST | `/v1/tls/revocation-check` | admin | Check OCSP and CRL revocation status of a certificate chain (admin only). Fetches from the URLs in the certificate and verifies signatures |
| POST | `/v1/acme/issue` | admin | Issue an ACME certificate or register an account (admin only). Answers HTTP-01 and DNS-01 challenges automatically. Missing fields come from the config, with Let's Encrypt as the default directory, and the values used are saved to it. The certificate goes to acme_cert_file, tls_cert, or next to the config file |

#### `GET /v1/tls`

| Status | Response |
|---|---|
| 200 | `{configured,source,cert,key,doh_listeners,dot_listeners}` |

#### `POST /v1/tls/validate`

| Status | Response |
|---|---|
| 200 | `{material_valid,key_matches,valid:false,trusted:false,hostname_checked:false,chain_len}` |
| 400 | `{error}` |

#### `POST /v1/tls/configure`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `certificate_chain` | string | no |
| `private_key` | string | no |
| `cert_path` | string | no |
| `key_path` | string | no |

| Status | Response |
|---|---|
| 200 | `{configured,chain_len,reloading,cert,key}` |
| 400 | `{error}` |

#### `POST /v1/tls/revocation-check`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `certificate_chain` | string | yes |

| Status | Response |
|---|---|
| 200 | `{ocsp,crl,ocsp_urls,crl_urls,revoked}` |
| 400 | `{error}` |

#### `POST /v1/acme/issue`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `directory` | string | no |
| `domains` | array | no |
| `contact` | string | no |
| `challenge` | string | no |
| `account_only` | boolean | no |

| Status | Response |
|---|---|
| 200 | `{account,issued,cert_file,key_file}` |
| 400 | `{error}` |

### Client setup

DNS stamps and Apple configuration profiles that point clients at this server.

| Method | Path | Access | Summary |
|---|---|---|---|
| POST | `/v1/client-setup/stamps` | admin | DNS stamps (sdns://) for the open listeners, one per protocol, address, and port (admin only). Plain DNS and DNSCrypt stamps use `address`, or the IP the listener is bound to; a listener on a loopback address keeps it. DoH, DoT, and DoQ stamps need a name the served certificate covers, by default `ddr_name` or the first name in the certificate. A chain this machine does not trust is pinned by the hash of its topmost certificate. With `token`, a path token a client entry lists, only DoH stamps are made, each carrying the token after the DoH path. A DoH entry also has the `url` that browsers and operating systems take; other entries have none |
| POST | `/v1/client-setup/apple-profile` | admin | Apple configuration profile (.mobileconfig) that sets the system DNS to this server over DoH or DoT (admin only). It carries the root certificate when this machine does not trust the chain, and with `ssids` it applies only on those Wi-Fi networks. A chain this machine trusts signs it so devices show it as verified; with any other chain it stays unsigned. Refused when Apple devices would reject the certificate or when the certificate changes at every start. With `token`, a path token a client entry lists, a DoH profile carries the token after the DoH path; a DoT profile cannot |

#### `POST /v1/client-setup/stamps`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `address` | string | no |
| `hostname` | string | no |
| `token` | string | no |

| Status | Response |
|---|---|
| 200 | `{address,hostname,certificate:{trusted,changes_on_restart},stamps:[{protocol,port,address,stamp,url}]}` |
| 400 | `{error}` |

#### `POST /v1/client-setup/apple-profile`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `protocol` | string: `doh`, `dot` | yes |
| `address` | string | no |
| `hostname` | string | no |
| `ssids` | array of strings | no |
| `token` | string | no |

| Status | Response |
|---|---|
| 200 | application/x-apple-aspen-config: plist, or when signed, CMS SignedData (DER) carrying it |
| 400 | `{error}` |

### Zones

Authoritative zones, their records, and their DNSSEC status.

| Method | Path | Access | Summary |
|---|---|---|---|
| GET | `/v1/zones` | read-only | Authoritative zones. source is where a zone comes from: config (a file [[zones]] names), directory (a file in zones_dir), memory (created here without zones_dir, gone after a restart), transfer (its primary), catalog (the catalog this server publishes) or external (a database, etcd or LMDB). Only zones from config, directory and memory can be changed here |
| GET | `/v1/zones/{origin}` | read-only | Authoritative zone with structured records |
| PUT | `/v1/zones/{origin}` | admin | Create or replace an authoritative DNS zone (admin only; body is an RFC 1035 zone file). With If-None-Match: *, only creates. changed is false when the zone already held this data, which leaves its serial as it is |
| DELETE | `/v1/zones/{origin}` | admin | Delete an authoritative DNS zone and its file (admin only). A zone listed in [[zones]] is removed in the configuration instead |
| GET | `/v1/zones/{origin}/dnssec` | read-only | Zone DNSSEC status: whether the zone is signed, whether this server signs it (managed), whether its SOA and DNSKEY signatures verify now (valid), every DNSKEY the zone publishes, and the DS for the parent. A key published ahead of a rollover has signing false |
| POST | `/v1/zones/{origin}/records` | admin | Add DNS records written as in a zone file (admin only): saves, re-signs with DNSSEC, and sends NOTIFY. A record without a TTL takes that of the RRset it joins; a smaller one applies to the whole RRset. changed is false when the zone already held the records |
| DELETE | `/v1/zones/{origin}/records` | admin | Delete DNS records (admin only): with value, deletes only records whose value, read as in a zone file, is the same |

#### `GET /v1/zones`

| Status | Response |
|---|---|
| 200 | `[{origin,source,serial,records,record_items:[{name,type,ttl,value}]}]` |

#### `GET /v1/zones/{origin}`

| Status | Response |
|---|---|
| 200 | `{origin,source,serial,record_count,records:[{name,type,ttl,value}]}` |
| 404 | `{error}` |

#### `PUT /v1/zones/{origin}`

Request body (`text/plain`): string.

| Status | Response |
|---|---|
| 200 | `{origin,serial,records,changed,persisted,signed,served}` |
| 400 | {error}: invalid DNS zone data |
| 403 | This action requires the admin role |
| 409 | {error}: the zone cannot be changed here, or its file was changed outside the server |
| 412 | {error}: the zone exists and the request was only to create it |
| 500 | {error}: could not save |

#### `DELETE /v1/zones/{origin}`

| Status | Response |
|---|---|
| 200 | `{deleted,file_removed}` |
| 404 | `{error}` |
| 409 | {error}: the zone cannot be deleted here, or its file was changed outside the server |
| 500 | {error}: could not delete the file |

#### `GET /v1/zones/{origin}/dnssec`

| Status | Response |
|---|---|
| 200 | `{origin,signed,managed,valid,dnskeys:[{key_tag,flags,algorithm,role,signing}],ds:{key_tag,algorithm,digest_type,digest}}` |
| 404 | `{error}` |

#### `POST /v1/zones/{origin}/records`

Request body (`text/plain`): string.

| Status | Response |
|---|---|
| 200 | `{origin,serial,records,changed,persisted,signed}` |
| 400 | {error}: invalid DNS record |
| 404 | {error}: no such zone |
| 409 | {error}: the zone cannot be changed here, or its file was changed outside the server |
| 500 | {error}: could not save |

#### `DELETE /v1/zones/{origin}/records`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `name` | string | yes |
| `type` | string | yes |
| `value` | string | no |

| Status | Response |
|---|---|
| 200 | `{deleted,origin,serial,persisted}` |
| 400 | {error}: invalid name, type or value |
| 404 | {error}: no such zone or record |
| 409 | {error}: the zone cannot be changed here, or its file was changed outside the server |
| 500 | {error}: could not save |

### DHCP

DHCP leases and static assignments.

| Method | Path | Access | Summary |
|---|---|---|---|
| GET | `/v1/dhcp/leases` | read-only | Active DHCP leases. IPv4 entries include the binding identity, last MAC, the vendor and hostname when known, and `random`: whether the device made the MAC up, which is locally administered and in no vendor block the server knows |
| POST | `/v1/dhcp/leases` | admin | Apply DHCP bindings sent by a peer node in a high-availability setup (admin only). Accepts one object or an array. `changed` is the Unix millisecond of the change that made a binding, and only a binding newer than the one held here applies; a lease that ended early has `ended` and no mac, ip or hostname. Rejects the whole request if any entry is malformed |
| GET | `/v1/dhcp/static` | read-only | DHCP static assignments (fixed IP per mac:&lt;hex&gt; or id:&lt;hex&gt; identity) |
| POST | `/v1/dhcp/static` | admin | Add or change a DHCP static assignment (admin only). hostname is one DNS label of up to 63 bytes. Applies to the pool immediately and saves to file |
| DELETE | `/v1/dhcp/static` | admin | Delete a DHCP static assignment (admin only) |

#### `GET /v1/dhcp/leases`

| Status | Response |
|---|---|
| 200 | {v4_running,v6_running,v4:[{ip,identity,mac,vendor,random,hostname,expires,remaining,infinite}],v6:[{ip,duid,iaid,expires,remaining,infinite}]}. `v4_running` and `v6_running` say whether the DHCPv4 and DHCPv6 servers run, so an empty list tells a server with no leases from a stopped one |

#### `POST /v1/dhcp/leases`

Request body (`application/json`): object or array of objects.

Example:

```json
[{"identity":"id:0102","mac":"aa:bb:cc:dd:ee:ff","ip":"192.168.1.100","expiry":"1900000000","changed":"1899996400000","hostname":"host1"},{"identity":"mac:aabbccddee01","expiry":"1900000000","changed":"1899998200000","ended":true}]
```

| Status | Response |
|---|---|
| 200 | `{synced}` |
| 400 | `{error}` |
| 409 | {error}. Nothing was applied |

#### `GET /v1/dhcp/static`

| Status | Response |
|---|---|
| 200 | {available,reservations:[{identity,ip,hostname}]}. available is false when no DHCPv4 pool is running; adds and deletes are then rejected |

#### `POST /v1/dhcp/static`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `identity` | string | yes |
| `ip` | string | yes |
| `hostname` | string | no |

| Status | Response |
|---|---|
| 200 | `{added,identity,ip}` |
| 400 | `{error}` |
| 500 | {error}. Nothing was changed |

#### `DELETE /v1/dhcp/static`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `identity` | string | yes |

| Status | Response |
|---|---|
| 200 | `{removed,identity}` |
| 400 | `{error}` |
| 404 | `{error}` |
| 500 | {error}. Nothing was changed |

### Cluster

Cluster node status and Raft config proposals.

| Method | Path | Access | Summary |
|---|---|---|---|
| GET | `/v1/cluster/nodes` | read-only | Cluster node status. With consensus enabled, includes role, term, leader, and apply position |
| POST | `/v1/cluster/propose` | admin | Propose a config change to the Raft leader (admin only): replicates {patch:{key:value}} to every node and applies it. A null value removes the entry. Node-local settings are rejected, and so is a patch that would not apply to the leader's configuration or would leave the shared settings too large for a Raft snapshot; nothing is replicated then. With Raft enabled, other config-changing management requests are also accepted only on the leader and replicated the same way; followers reject them with 409, and the leader reverts one with 409 when it would leave the shared settings too large for a snapshot |
| POST | `/v1/cluster/voters` | admin | Add a node to the voting nodes of the Raft cluster, or remove one (admin only, on the leader). Give either add or remove. cluster_raft_peers only says how to reach a node; a node counts toward the majority once it is added here. Rejected while the last change is not agreed on yet, or when too few of the nodes that would vote are running. A node to add must have caught up with the leader, and every running node must list the same nodes in cluster_raft_peers |

#### `GET /v1/cluster/nodes`

| Status | Response |
|---|---|
| 200 | {self:{id,role,backend,listeners,leader,term,commit_index,last_applied,last_index,snapshot_index,retained_log_entries,voters,majority_without,fatal,healthy,version},peers:[{id,url,healthy,role,votes,same_peers,rtt_ms,match_index,majority_without,version}],identity:{node_id,public_key,peer_entry}}. identity.public_key is the public half of cluster_raft_next_node_key while it is set and of cluster_raft_node_key otherwise, and peer_entry is the entry to add as-is to cluster_raft_peers on other nodes. Both are null without a signing key. self.voters lists the node IDs that vote, as this node knows them, and peers[].votes says whether that node is one of them. peers also has the voting nodes that cluster_raft_peers no longer lists, with a null url. On the leader, peers[].match_index is the last log entry known to be on that node, same_peers says whether its cluster_raft_peers lists the same nodes as the leader's, and majority_without says whether the voting nodes left after removing that node, or this one on self, still have a running majority; all three are null on other nodes, and majority_without also is for a node that does not vote. self.version is this node's OnetDNS version. peers[].version is the version in the last authenticated cluster message from that node, null until one arrives. Nodes ignore cluster messages from nodes that run a different version |

#### `POST /v1/cluster/propose`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `patch` | object | yes |

| Status | Response |
|---|---|
| 200 | `{committed,applied,index}` |
| 400 | `{error}` |

#### `POST /v1/cluster/voters`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `add` | integer | no |
| `remove` | integer | no |

| Status | Response |
|---|---|
| 200 | `{committed,applied,index}` |
| 400 | `{error}` |
| 409 | {error}. Nothing was changed |
| 500 | {error}. The nodes may still agree on the change; check self.voters |

### Jobs

Background jobs. Requests that take long return a job ID to poll here.

| Method | Path | Access | Summary |
|---|---|---|---|
| GET | `/v1/jobs` | read-only | Background jobs |
| POST | `/v1/jobs/refresh` | admin | Start a blocklist refresh job (admin only) |
| GET | `/v1/jobs/{id}` | read-only | Status of one job (polling) |

#### `GET /v1/jobs`

| Status | Response |
|---|---|
| 200 | `[{id,kind,status,created,finished,result}]` |

#### `POST /v1/jobs/refresh`

| Status | Response |
|---|---|
| 200 | `{id,status}` |
| 409 | {error}: every list is being downloaded already |
| 503 | {error}: too many jobs are running |

#### `GET /v1/jobs/{id}`

| Status | Response |
|---|---|
| 200 | `{id,kind,status,...}` |
| 404 | `{error}` |

### System

Changes to the host this server runs on: network adapters, firewall rules, the boot service, and the OS DNS client.

| Method | Path | Access | Summary |
|---|---|---|---|
| GET | `/v1/system/network-adapters` | read-only | List host network adapters |
| POST | `/v1/system/firewall` | admin | Open a port in the host firewall for UDP, TCP, or both, or remove the rule for that port (admin only) |
| GET | `/v1/system/service` | read-only | Boot service registration status |
| POST | `/v1/system/service` | admin | Install or remove the boot service (admin only) |
| POST | `/v1/system/dns-client` | admin | Change the OS DNS client settings (admin only) |
| POST | `/v1/system/dns-client/restore` | admin | Restore the OS DNS client settings (admin only) |

#### `GET /v1/system/network-adapters`

| Status | Response |
|---|---|
| 200 | Adapter JSON |
| 400 | Could not retrieve the information |

#### `POST /v1/system/firewall`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `port` | integer | yes |
| `udp` | boolean | no |
| `tcp` | boolean | no |
| `action` | string: `allow`, `remove` | no |

| Status | Response |
|---|---|
| 200 | Result |
| 400 | Could not apply the change |

#### `GET /v1/system/service`

| Status | Response |
|---|---|
| 200 | `{supported,installed,running}` |

#### `POST /v1/system/service`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `action` | string: `install`, `uninstall` | yes |

| Status | Response |
|---|---|
| 200 | Result |
| 400 | Could not apply |

#### `POST /v1/system/dns-client`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `adapter` | string | yes |
| `servers` | array of strings | yes |

| Status | Response |
|---|---|
| 200 | Result |
| 400 | Could not apply the change |

#### `POST /v1/system/dns-client/restore`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `adapter` | string | yes |

| Status | Response |
|---|---|
| 200 | Restore result |
| 400 | Could not restore |

### Updates

Self-update of this node: release checks, installation, and rollback.

| Method | Path | Access | Summary |
|---|---|---|---|
| GET | `/v1/system/update` | read-only | Self-update status of this node: its version, whether this build updates itself and why not, how a new version is started, the last release check, the update record, the version a rollback would reinstall, and whether other Raft nodes share its settings |
| POST | `/v1/system/update/check` | admin | Start a job that checks GitHub for a newer release (admin only) |
| POST | `/v1/system/update/apply` | admin | Start a job that installs the release found by the last check and starts it (admin only). version must be the version the last check found |
| POST | `/v1/system/update/rollback` | admin | Start a job that reinstalls the version replaced by the last committed update and starts it (admin only) |

#### `GET /v1/system/update`

| Status | Response |
|---|---|
| 200 | `{version,target,participating,reason,launch,handoff,release_check,channel,task,checked_at,result,new_version,release_url,detail,record,rollback,clustered}` |

#### `POST /v1/system/update/check`

| Status | Response |
|---|---|
| 200 | `{id,status}` |
| 409 | `{error}` |

#### `POST /v1/system/update/apply`

Request body (`application/json`):

| Field | Type | Required |
|---|---|---|
| `version` | string | yes |

| Status | Response |
|---|---|
| 200 | `{id,status}` |
| 400 | `{error}` |
| 409 | `{error}` |

#### `POST /v1/system/update/rollback`

| Status | Response |
|---|---|
| 200 | `{id,status}` |
| 409 | `{error}` |

<!-- endpoints:end -->
