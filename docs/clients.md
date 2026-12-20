# Client identification and per-client policies

Client profiles select filtering and upstream behavior according to a source address, MAC address where available, or a transport-specific client identifier.

## Identify the actual client

Depending on transport and network topology, OnetDNS may see:

- the source IP address or subnet of the DNS connection;
- an available MAC address on directly observable networks;
- the MAC address of the device a DNS relay forwards for, when the relay is in
  [`edns_mac_trusted`](reference/access-and-tls.md#edns_mac_trusted) and puts it in the query as
  dnsmasq `--add-mac` does (EDNS option 65001). Run dnsmasq with `--strip-mac` as well; without it
  dnsmasq passes on an option a device put in its own query, so the device can name itself by any
  MAC address. The option from any other source names no one, and no query to an upstream carries
  it;
- on DoT, DoH, DoQ and DoH3, the identity a client certificate proves when
  [`tls_client_ca`](reference/access-and-tls.md#tls_client_ca) is set. It reads `mtls:` followed by
  the hex SHA-256 of the public key as the certificate encodes it (its SubjectPublicKeyInfo). For an
  ordinary key,
  `openssl x509 -in client.pem -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256`
  prints the same hash; OpenSSL re-encodes the key, so an unusually encoded one can hash differently.
- on DoH and DoH3, a token after the DoH path, as in `https://dns.example/dns-query/<token>`. A token
  is 32 hex digits, 128 random bits. A client entry lists only the token's identity in
  `client_ids`, `token:` followed by the hex SHA-256 of those 16 bytes, so a leaked configuration
  gives away no token. Under **Clients** in the dashboard, the key button of a client entry issues
  a token and shows it once, and **Set up a device** opens client setup with it, where the DoH URL,
  stamp and Apple profile carry it. In the API, `POST /v1/clients/tokens` with a client entry's
  `name` issues one, and `token` in `POST /v1/client-setup/stamps` or
  `/v1/client-setup/apple-profile` puts it in the setup. Give each device its own token, so one
  can go without the others: the × next to a token under **Clients**, or
  `DELETE /v1/clients/tokens` with the identity as `id`, takes it out of every client entry. The
  audit log records who issued and revoked each identity. To write an entry by hand,
  `openssl rand -hex 16` makes a token and `printf %s <token> | xxd -r -p | sha256sum` prints the
  hash of its identity.
  Anyone can make up a token, so a request whose token no client entry lists, or whose path holds
  anything else after the DoH path, gets 403. The server log names a refused token by its identity,
  never by the token. With a client certificate as well, the certificate names the client, and the
  token must still be listed. To let a token's client past [`acl_allow`](reference/access-and-tls.md#acl_allow),
  list its identity in [`acl_allow_ids`](reference/access-and-tls.md#acl_allow_ids) too.

A NAT router, VPN gateway or proxy may hide the individual device address. Oblivious DoH hides it by design: a query relayed by an ODoH proxy shows only the proxy's address, so profiles, ACLs, rate limits and the query log apply to the proxy (see [Oblivious DoH](encrypted-dns.md#oblivious-doh)). An Ethernet MAC address is generally not preserved across routed networks. Do not assume a DHCP lease name, hostname or friendly dashboard label provides authenticated client identity. Nor does a MAC address: any device on the network can send another's, so a MAC address can deny a device in [`acl_deny_ids`](reference/access-and-tls.md#acl_deny_ids) but never allows one in [`acl_allow_ids`](reference/access-and-tls.md#acl_allow_ids).

Send a query from the device, inspect its identity in Query log, and match that identity with `ids`, `client_ids`, or `mac`. Once a query matches a profile, Query log shows the profile's name and what matched it: the source address, a client certificate, a path token, the MAC address from the neighbor table, the MAC address of the DHCPv4 lease this server gave the device, or the MAC address a trusted relay put in the query. The lease counts only for an address the neighbor table does not list, such as a device that joined since the table was last read. Search by either with the `profile` and `profile_by` parameters of `GET /v1/querylog/search`.

Client IDs match regardless of case, and a MAC address may be written with colons or hyphens (`aa:bb:cc:dd:ee:ff` or `AA-BB-CC-DD-EE-FF`). A `mac` value in any other form is refused: the configuration does not load, and `OnetDNS --cli check` reports where the value is.

### Devices that change their MAC address

For privacy, phones and computers make up a MAC address for each network (Private Wi-Fi Address on Apple devices, randomized MAC on Android, random hardware addresses on Windows), and some make up a new one later. A profile that lists the old address no longer matches the device. When this server gives out DHCPv4 leases, the DHCP page marks such an address as a random MAC: it is locally administered and in no vendor block the server knows.

When a random address a profile lists has no lease, and a random address no profile lists holds a lease under the host name the old address last had, the Clients page shows the pair under that profile. **Use the new address** writes the new address in place of the old one in the profile's `mac` or `client_ids`. Any device can ask for any host name, so the server never makes this change itself: check that it is the same device first. The API offers the same pairs as `mac_candidates` in `GET /v1/clients` and makes the change with `PATCH /v1/clients`.

The pair appears only after the old lease has ended and the device has asked for its host name again, because two live leases never share a name; a device that leaves without releasing its lease keeps the old one until it expires. The server remembers ended leases only until it restarts, and no more of them than its DHCP range has addresses.

## Client profile syntax

```toml
[[clients]]
name = "Kids"
ids = ["192.168.1.50/32", "192.168.1.51/32"]
tags = ["family"]
safe_search = true
blocked_services = ["tiktok", "youtube"]

[[clients]]
name = "Lab"
ids = ["192.168.1.60/32"]
disable_filtering = true
ignore_querylog = true
```

Each `[[clients]]` starts a new profile. Put unrelated top-level settings before any table arrays so they are not accidentally interpreted as fields of the final profile. See [Structured tables](reference/structures.md).

## Policy fields

| Field | Purpose | Important distinction |
| --- | --- | --- |
| `ids` | Match IP addresses/CIDR ranges | Match the source the server observes. |
| `client_ids` | Match supported client identity strings | Relevant only when the transport provides that identity. |
| `mac` | Match hardware addresses when observable | Usually not available across routers. |
| `block`, `allow` | Client-specific domain rules | These are policy rules, not port-level admission rules. |
| `disable_filtering` | Bypass filter rules for the client | Does not switch off DNS resolution. |
| `safe_search` | Override global SafeSearch | Optional Boolean; omission follows global behavior. |
| `blocked_services` | Restrict named services | Confirm names with the CLI. |
| `upstreams` | Select client-specific forwarders | Applies to resolution, not inbound DNS transport. |
| `ignore_querylog`, `ignore_stats` | Exclude the client from corresponding telemetry | These are separate settings. |
| `tags` | Label for rule/policy matching | A descriptive name alone does not select a profile. |

Each `block` or `allow` entry names a domain and covers its subdomains. Write it as `ads.example` or `||ads.example^`; an `allow` entry may also be written `@@||ads.example^`. A profile cannot hold rule modifiers or regular expressions, so such an entry matches nothing; `OnetDNS --cli check` and the server log warn about it.

Use `OnetDNS --cli services` to list the service identifiers recognized by the build. A service may require multiple hostnames; its DNS behavior can change as the service changes its infrastructure.

## How precedence affects profiles

Client policy is evaluated before general filter rules. `disable_filtering` allows requests past the filter, and client allow rules take precedence over client block rules. If no client rule matches, evaluation continues through the global stages.

A client uses the first profile in the file that it matches by `ids`, `client_ids` or `mac`, for both its policy and its upstreams. A profile without `upstreams` sends its clients to the server's upstreams, even when a later profile they also match has its own.

For a surprising result, inspect the matched profile and the winning rule stage rather than reordering entries experimentally. Also distinguish client *policy* from DNS client *admission*: `acl_allow`, `acl_deny` and related settings govern whether queries are permitted; a `[[clients]]` profile changes how an admitted query is treated.

## Use a client-specific upstream

```toml
[[clients]]
name = "Workstation"
ids = ["192.168.1.60/32"]
upstreams = ["https://1.1.1.1/dns-query#cloudflare-dns.com"]
```

The URL is illustrative of a supported upstream format. Verify it is reachable from the server. Upstream selection does not enable an encrypted listening socket; the client may still talk to OnetDNS over classic UDP or TCP DNS.

## How to test a policy

1. Send a query to OnetDNS from a client known to match the profile.
2. Send the same name/type from another client that should not match.
3. Inspect Query log or another available diagnostic to confirm both the source identity and applied rule.
4. Check a blocked and an allowed name, and consider A and AAAA separately if the rule is record-type-specific.
5. If both appear as the same client, inspect VPN, NAT, router forwarding or upstream proxying before changing rules.

Related: [Filtering](filtering.md) · [Encrypted DNS](encrypted-dns.md) · [Reference: structured tables](reference/structures.md).
