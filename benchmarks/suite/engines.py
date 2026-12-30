"""The servers the suite measures, each set up for the same job: the same listeners, upstream,
cores, and blocklist, and no per-client rate or connection limit, since one load generator stands
in for many clients. Unless a scenario asks for an engine's defaults, they also get the same cache
capacity, no query log, and room for every upstream query a leg keeps in flight."""

from __future__ import annotations

import json
import math
import os
import secrets
import shutil
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from fixtures import ABSENT, UNIVERSE, ZONE
from sandbox import NETWORK, ROOT, UPSTREAM

# DoQ and DoH3 use the UDP ports of the same numbers as DoT and DoH.
PORT, DOT_PORT, DOH_PORT = 53, 853, 443
# Every name and type the mix can ask, so an equalized cache never evicts.
CACHE_ENTRIES = 3 * (UNIVERSE + ABSENT)
# For engines that budget their cache in bytes: 512 bytes for each entry. An engine that evicted
# anyway would show load on the upstream during the hit legs.
CACHE_MIB = CACHE_ENTRIES * 512 >> 20
# Upstream queries an engine may have outstanding: a leg at 10k queries a second keeps a second's
# worth waiting on retries at most.
INFLIGHT = 10_000


@dataclass(frozen=True)
class Setup:
    role: str  # "forward", "recurse", or "validate"
    cores: int
    cert: Path
    key: Path
    pfx: Path
    blocklist: Path | None = None  # a fixtures.blocklist directory
    lists_url: str = ""  # where the same directory is served over HTTP
    hierarchy: Path | None = None  # a fixtures.hierarchy directory, for recursion
    transport: str = "udp"  # what the load arrives over
    upstream: str = "udp"  # how a forwarding engine asks the upstream
    defaults: bool = False


class Engine:
    kind = ""
    roles = frozenset({"forward"})
    transports = frozenset({"udp", "tcp"})
    # How the harness can have it ask the upstream; an encrypted one must trust `Setup.cert`.
    upstreams = frozenset({"udp"})

    def __init__(self, label: str, path: Path):
        self.label = label
        self.path = path

    def supports(self, role: str, transport: str, upstream: str) -> bool:
        return role in self.roles and transport in self.transports and upstream in self.upstreams

    def environment(self, work: Path, setup: Setup) -> dict[str, str]:
        """Variables added to the environment the engine starts in."""
        return {}

    def launch(self, work: Path, setup: Setup) -> list[str]:
        """Writes the configuration under `work` and returns the command that serves it."""
        raise NotImplementedError

    def configure(self, work: Path, setup: Setup) -> None:
        """Runs after the engine started, for engines configured through their API."""


def toml(*tables: tuple[str, dict]) -> str:
    """TOML text of tables in order; a `[[name]]` header starts another element of an array.
    JSON writes strings, numbers, booleans, and arrays of them as TOML does."""
    lines = []
    for header, table in tables:
        if header:
            lines.append(header)
        lines += [f"{key} = {json.dumps(value)}" for key, value in table.items()]
    return "\n".join(lines) + "\n"


def root_hints(work: Path) -> Path:
    hints = work / "root.hints"
    hints.write_text(f". 3600000 NS ns.root.\nns.root. 3600000 A {ROOT}\n")
    return hints


def root_ds(setup: Setup) -> list[str]:
    """The signed hierarchy's root DS: owner, TTL, class, type, tag, algorithm, digest type, and
    digest."""
    assert setup.hierarchy is not None
    return (setup.hierarchy / "root-ds.txt").read_text().split()


class OnetDNS(Engine):
    kind = "onetdns"
    roles = frozenset({"forward", "recurse", "validate"})
    transports = frozenset({"udp", "tcp", "dot", "doh", "doq", "doh3"})
    # `#` names the server the certificate was made for.
    UPSTREAM_URLS = {"udp": f"udp://{UPSTREAM}:53", "dot": f"tls://{UPSTREAM}#{ZONE}",
                     "doh": f"https://{UPSTREAM}/dns-query#{ZONE}",
                     "doq": f"quic://{UPSTREAM}#{ZONE}",
                     "doh3": f"h3://{UPSTREAM}/dns-query#{ZONE}"}
    upstreams = frozenset(UPSTREAM_URLS)

    def environment(self, work: Path, setup: Setup) -> dict[str, str]:
        return {"SSL_CERT_FILE": str(setup.cert)}

    def launch(self, work: Path, setup: Setup) -> list[str]:
        config = {
            "mode": "personal",
            "listen": [f"127.0.0.1:{PORT}"],
            "listen_dot": [f"127.0.0.1:{DOT_PORT}"],
            "listen_doh": [f"127.0.0.1:{DOH_PORT}"],
            "tls_cert": str(setup.cert),
            "tls_key": str(setup.key),
            "release_check": False,
            "log_level": "warn",
        }
        # Only the legs that need them, so the others keep the listeners every engine has.
        if setup.transport == "doq":
            config["listen_doq"] = config["listen_dot"]
        if setup.transport == "doh3":
            config["listen_doh3"] = config["listen_doh"]
        if not setup.defaults:
            config |= {"cache_size": CACHE_ENTRIES, "querylog": False}
        if setup.role == "forward":
            config |= {"backend": "forward",
                       "upstream_urls": [self.UPSTREAM_URLS[setup.upstream]]}
        else:
            config |= {"backend": "recurse", "root_hints": [ROOT],
                       "recurse_allow_server": [NETWORK]}
        if setup.blocklist:
            config["blocklists"] = [str(setup.blocklist / "adblock.txt")]
        if setup.role == "validate":
            assert setup.hierarchy is not None
            # The engine keeps its RFC 5011 state in this file, so it gets its own copy.
            anchor = shutil.copy(setup.hierarchy / "onetdns-root-anchor.txt", work)
            config |= {"dnssec": True, "dnssec_anchor_file": str(anchor)}
        (work / "onetdns.toml").write_text(toml(("", config)))
        return [str(self.path), "--config", str(work / "onetdns.toml"), "--no-web",
                "--no-supervisor"]


class Unbound(Engine):
    kind = "unbound"
    roles = frozenset({"forward", "recurse", "validate"})
    transports = frozenset({"udp", "tcp", "dot", "doh"})

    def launch(self, work: Path, setup: Setup) -> list[str]:
        modules = ["iterator"]
        if setup.role == "validate":
            modules.insert(0, "validator")
        if setup.blocklist:
            modules.insert(0, "respip")
        server = [
            f"interface: 127.0.0.1@{PORT}",
            f"interface: 127.0.0.1@{DOT_PORT}",
            f"interface: 127.0.0.1@{DOH_PORT}",
            f"tls-port: {DOT_PORT}",
            f"https-port: {DOH_PORT}",
            f'tls-service-pem: "{setup.cert}"',
            f'tls-service-key: "{setup.key}"',
            f"num-threads: {setup.cores}",
            "do-ip6: no",
            'username: ""',
            'chroot: ""',
            f'directory: "{work}"',
            'pidfile: ""',
            "use-syslog: no",
            'logfile: ""',
            "verbosity: 0",
            "access-control: 127.0.0.0/8 allow",
            f'module-config: "{" ".join(modules)}"',
        ]
        if not setup.defaults:
            server += [f"msg-cache-size: {CACHE_MIB // 2}m", f"rrset-cache-size: {CACHE_MIB}m"]
        if setup.role != "forward":
            server.append(f'root-hints: "{root_hints(work)}"')
        if setup.role == "validate":
            (work / "root.ds").write_text(" ".join(root_ds(setup)) + "\n")
            server.append(f'trust-anchor-file: "{work / "root.ds"}"')
        text = "server:\n" + "".join(f"    {line}\n" for line in server)
        if setup.role == "forward":
            text += f'forward-zone:\n    name: "."\n    forward-addr: {UPSTREAM}@53\n'
        if setup.blocklist:
            text += (f'rpz:\n    name: "rpz.local"\n    zonefile: "{setup.blocklist / "rpz.zone"}"\n'
                     "    rpz-action-override: nxdomain\n")
        (work / "unbound.conf").write_text(text)
        return [str(self.path), "-d", "-c", str(work / "unbound.conf")]


class Bind(Engine):
    kind = "bind"
    roles = frozenset({"forward", "recurse", "validate"})
    transports = frozenset({"udp", "tcp", "dot", "doh"})

    def launch(self, work: Path, setup: Setup) -> list[str]:
        options = [
            f'directory "{work}";',
            "pid-file none;",
            f'session-keyfile "{work / "session.key"}";',
            f'managed-keys-directory "{work}";',
            f"listen-on port {PORT} {{ 127.0.0.1; }};",
            f"listen-on port {DOT_PORT} tls bench {{ 127.0.0.1; }};",
            f"listen-on port {DOH_PORT} tls bench http default {{ 127.0.0.1; }};",
            "listen-on-v6 { none; };",
            "recursion yes;",
            "allow-query { any; };",
            "allow-recursion { any; };",
            f"dnssec-validation {'yes' if setup.role == 'validate' else 'no'};",
            "notify no;",
        ]
        if not setup.defaults:
            options += [f"max-cache-size {CACHE_MIB}m;", "querylog no;",
                        f"recursive-clients {INFLIGHT};"]
        if setup.role == "forward":
            options += [f"forwarders {{ {UPSTREAM} port 53; }};", "forward only;"]
        if setup.blocklist:
            options.append('response-policy { zone "rpz.local"; } qname-wait-recurse no;')
        text = "options {\n" + "".join(f"    {line}\n" for line in options) + "};\n"
        text += f'tls bench {{ cert-file "{setup.cert}"; key-file "{setup.key}"; }};\n'
        text += "controls { };\n"
        if setup.blocklist:
            text += f'zone "rpz.local" {{ type primary; file "{setup.blocklist / "rpz.zone"}"; }};\n'
        if setup.role != "forward":
            text += f'zone "." {{ type hint; file "{root_hints(work)}"; }};\n'
        if setup.role == "validate":
            owner, _, _, _, tag, algorithm, digest_type, digest = root_ds(setup)
            text += (f'trust-anchors {{ "{owner}" static-ds {tag} {algorithm} {digest_type} '
                     f'"{digest}"; }};\n')
        (work / "named.conf").write_text(text)
        return [str(self.path), "-g", "-c", str(work / "named.conf"), "-n", str(setup.cores)]


class PowerDNSRecursor(Engine):
    kind = "pdns-recursor"
    roles = frozenset({"forward", "recurse", "validate"})

    def launch(self, work: Path, setup: Setup) -> list[str]:
        recursor = {"threads": setup.cores, "socket_dir": str(work), "daemon": False}
        settings = {
            "incoming": {"listen": [f"127.0.0.1:{PORT}"], "allow_from": ["127.0.0.0/8"],
                         "pdns_distributes_queries": False, "reuseport": True},
            "recursor": recursor,
            # The world's servers sit in RFC 2544's network for benchmarks; none is off limits.
            "outgoing": {"dont_query": []},
            "logging": {"disable_syslog": True, "loglevel": 3},
            "dnssec": {"validation": "validate" if setup.role == "validate" else "off"},
        }
        if not setup.defaults:
            settings["recordcache"] = {"max_entries": CACHE_ENTRIES}
            settings["packetcache"] = {"max_entries": CACHE_ENTRIES}
        if setup.role == "forward":
            recursor["forward_zones_recurse"] = [{"zone": ".", "forwarders": [f"{UPSTREAM}:53"]}]
        else:
            recursor["hint_file"] = str(root_hints(work))
        if setup.role == "validate":
            settings["dnssec"]["trustanchors"] = [
                {"name": ".", "dsrecords": [" ".join(root_ds(setup)[4:])]}]
        if setup.blocklist:
            lua = work / "recursor.lua"
            lua.write_text(f'rpzFile("{setup.blocklist / "rpz.zone"}", '
                           "{defpol=Policy.NXDOMAIN})\n")
            recursor["lua_config_file"] = str(lua)
        # YAML reads JSON.
        (work / "recursor.yml").write_text(json.dumps(settings))
        return [str(self.path), f"--config-dir={work}"]


class KnotResolver(Engine):
    kind = "knot-resolver"
    roles = frozenset({"forward", "recurse", "validate"})
    transports = frozenset({"udp", "tcp", "dot", "doh"})

    def launch(self, work: Path, setup: Setup) -> list[str]:
        lines = [
            f"net.listen('127.0.0.1', {PORT}, {{ kind = 'dns' }})",
            f"net.listen('127.0.0.1', {DOT_PORT}, {{ kind = 'tls' }})",
            f"net.listen('127.0.0.1', {DOH_PORT}, {{ kind = 'doh2' }})",
            f"net.tls('{setup.cert}', '{setup.key}')",
            "log_level('warning')",
            # There is no real root here to keep its anchor current with.
            "trust_anchors.remove('.')",
        ]
        if not setup.defaults:
            lines.append(f"cache.size = {CACHE_MIB} * MB")
        if setup.blocklist:
            lines.append(f"policy.add(policy.rpz(policy.DENY, '{setup.blocklist / 'rpz.zone'}'))")
        if setup.role == "forward":
            # STUB, not FORWARD, which validates: no other engine validates what it forwards.
            lines.append(f"policy.add(policy.all(policy.STUB('{UPSTREAM}@53')))")
        else:
            lines += ["if not hints then modules.load('hints > iterate') end",
                      f"hints.root({{['ns.root.'] = '{ROOT}'}})"]
        if setup.role == "validate":
            lines.append(f"trust_anchors.add('{' '.join(root_ds(setup))}')")
        (work / "kresd.conf").write_text("\n".join(lines) + "\n")
        # One process a core, sharing the listeners by SO_REUSEPORT and the cache on disk.
        kresd = f"'{self.path}' -n -c '{work / 'kresd.conf'}' '{work}'"
        return ["sh", "-c", " & ".join([kresd] * setup.cores) + " & wait"]


class Dnsmasq(Engine):
    kind = "dnsmasq"

    def launch(self, work: Path, setup: Setup) -> list[str]:
        argv = [str(self.path), "-k", "--conf-file=/dev/null", f"--port={PORT}",
                "--listen-address=127.0.0.1", "--bind-interfaces", "--no-resolv", "--no-hosts",
                f"--server={UPSTREAM}", "--log-facility=-", f"--pid-file={work / 'dnsmasq.pid'}",
                # It is root already, so it does not call setgroups, which an unprivileged user
                # namespace refuses.
                "--user=root", "--group=root"]
        if not setup.defaults:
            argv += [f"--cache-size={CACHE_ENTRIES}", f"--dns-forward-max={INFLIGHT}"]
        if setup.blocklist:
            argv.append(f"--conf-file={setup.blocklist / 'dnsmasq.conf'}")
        return argv


class CoreDNS(Engine):
    kind = "coredns"
    transports = frozenset({"udp", "tcp", "dot", "doh"})

    def launch(self, work: Path, setup: Setup) -> list[str]:
        plugins = ["bind 127.0.0.1", f"forward . {UPSTREAM}:53"]
        if setup.defaults:
            plugins.append("cache")
        else:
            plugins.append(f"cache {{\n        success {CACHE_ENTRIES}\n"
                           f"        denial {CACHE_ENTRIES}\n    }}")
        if setup.blocklist:
            plugins.append(f"hosts {setup.blocklist / 'hosts.txt'} {{\n        fallthrough\n    }}")
        tls = f"tls {setup.cert} {setup.key}"
        blocks = [(f".:{PORT}", plugins), (f"tls://.:{DOT_PORT}", [tls, *plugins]),
                  (f"https://.:{DOH_PORT}", [tls, *plugins])]
        (work / "Corefile").write_text("".join(
            f"{address} {{\n" + "".join(f"    {plugin}\n" for plugin in body) + "}\n"
            for address, body in blocks))
        return [str(self.path), "-conf", str(work / "Corefile")]


class AdGuardHome(Engine):
    kind = "adguardhome"
    transports = frozenset({"udp", "tcp", "dot", "doh"})

    def launch(self, work: Path, setup: Setup) -> list[str]:
        dns = {"bind_hosts": ["127.0.0.1"], "port": PORT, "upstream_dns": [f"{UPSTREAM}:53"],
               "bootstrap_dns": [], "fallback_dns": [], "ratelimit": 0,
               "enable_dnssec": False, "cache_enabled": True}
        config = {
            "http": {"address": "127.0.0.1:3000"},
            "users": [],
            "dns": dns,
            "tls": {"enabled": True, "server_name": ZONE, "port_https": DOH_PORT,
                    "port_dns_over_tls": DOT_PORT, "port_dns_over_quic": 0,
                    "certificate_path": str(setup.cert), "private_key_path": str(setup.key)},
            "filtering": {"protection_enabled": True, "filtering_enabled": bool(setup.blocklist)},
            "schema_version": 34,
        }
        if not setup.defaults:
            dns |= {"cache_size": CACHE_MIB << 20, "max_goroutines": INFLIGHT}
            config |= {"querylog": {"enabled": False, "file_enabled": False},
                       "statistics": {"enabled": False}}
        if setup.blocklist:
            config["filters"] = [{"enabled": True, "url": str(setup.blocklist / "adblock.txt"),
                                  "name": "bench", "id": 1}]
            config["filtering"]["safe_fs_patterns"] = [f"{setup.blocklist}/*"]
        # YAML reads JSON.
        (work / "AdGuardHome.yaml").write_text(json.dumps(config))
        return [str(self.path), "-c", str(work / "AdGuardHome.yaml"), "-w", str(work),
                "--no-check-update"]


class Blocky(Engine):
    kind = "blocky"
    transports = frozenset({"udp", "tcp", "dot", "doh"})

    def launch(self, work: Path, setup: Setup) -> list[str]:
        config = {
            "upstreams": {"groups": {"default": [f"{UPSTREAM}:53"]},
                          "init": {"strategy": "fast"}},
            "ports": {"dns": f"127.0.0.1:{PORT}", "tls": f"127.0.0.1:{DOT_PORT}",
                      "https": f"127.0.0.1:{DOH_PORT}"},
            "certFile": str(setup.cert),
            "keyFile": str(setup.key),
            "log": {"level": "warn"},
        }
        if not setup.defaults:
            config |= {"caching": {"maxItemsCount": CACHE_ENTRIES}, "queryLog": {"type": "none"}}
        if setup.blocklist:
            config["blocking"] = {"denylists": {"bench": [str(setup.blocklist / "domains.txt")]},
                                  "clientGroupsBlock": {"default": ["bench"]},
                                  "loading": {"strategy": "blocking"}}
        (work / "blocky.yml").write_text(json.dumps(config))
        return [str(self.path), "--config", str(work / "blocky.yml")]


class Numa(Engine):
    kind = "numa"
    roles = frozenset({"forward", "recurse"})
    transports = frozenset({"udp", "tcp", "dot", "doh"})

    def launch(self, work: Path, setup: Setup) -> list[str]:
        server = {"bind_addr": f"127.0.0.1:{PORT}", "data_dir": str(work)}
        if setup.role == "forward":
            upstream = {"mode": "forward", "address": UPSTREAM}
        else:
            upstream = {"mode": "recursive", "root_hints": [ROOT], "prime_tlds": []}
        blocking = {"enabled": bool(setup.blocklist)}
        if setup.blocklist:
            blocking["lists"] = [str(setup.blocklist / "domains.txt")]
        tables = [("[server]", server), ("[upstream]", upstream), ("[blocking]", blocking),
                  # It serves DoH on the proxy's TLS port.
                  ("[proxy]", {"enabled": True, "tls_port": DOH_PORT, "bind_addr": "127.0.0.1",
                               "cert_path": str(setup.cert), "key_path": str(setup.key)}),
                  ("[dot]", {"enabled": True, "port": DOT_PORT, "bind_addr": "127.0.0.1",
                             "cert_path": str(setup.cert), "key_path": str(setup.key)}),
                  ("[lan]", {"enabled": False}), ("[mobile]", {"enabled": False})]
        if not setup.defaults:
            server["max_concurrent_resolutions"] = INFLIGHT
            tables.append(("[cache]", {"max_entries": CACHE_ENTRIES}))
        (work / "numa.toml").write_text(toml(*tables))
        return [str(self.path), "-c", str(work / "numa.toml")]


class TelltaleDNS(Engine):
    kind = "telltale"
    transports = frozenset({"udp", "tcp", "dot", "doh"})

    def launch(self, work: Path, setup: Setup) -> list[str]:
        tables = [("", {"config_version": 1}),
                  ("[node]", {"workers": setup.cores, "data_dir": str(work)})]
        for proto, port in (("udp", PORT), ("tcp", PORT), ("dot", DOT_PORT), ("doh", DOH_PORT)):
            listener = {"proto": proto, "addr": f"127.0.0.1:{port}"}
            if proto != "udp":
                listener["max_connections_per_address"] = 0
            if proto == "doh":
                listener["path"] = "/dns-query"
            tables.append(("[[listen]]", listener))
            if proto in ("dot", "doh"):
                tables.append(("[listen.tls]", {"cert": str(setup.cert), "key": str(setup.key)}))
        tables += [("[[upstream]]", {"name": "bench", "url": f"udp://{UPSTREAM}:53"}),
                   ("[[upstream_group]]", {"name": "default", "members": ["bench"]}),
                   ("[ratelimit]", {"enabled": False}), ("[updates]", {"check": False})]
        if setup.blocklist:
            tables.append(("[[list]]", {"name": "bench",
                                        "path": str(setup.blocklist / "adblock.txt")}))
        if not setup.defaults:
            tables += [("[cache]", {"max_entries": CACHE_ENTRIES, "max_bytes": f"{CACHE_MIB}MiB"}),
                       ("[telemetry.qlog]", {"enabled": False})]
        (work / "telltale.toml").write_text(toml(*tables))
        return [str(self.path), "run", "-c", str(work / "telltale.toml")]


class Technitium(Engine):
    """Its DNS settings exist only behind its HTTP API; the first start takes a few from the
    environment, and `configure` sets the rest."""

    kind = "technitium"
    transports = frozenset({"udp", "tcp", "dot", "doh"})
    api = "http://127.0.0.1:5380/api"

    def environment(self, work: Path, setup: Setup) -> dict[str, str]:
        env = {
            "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": "1",
            "DNS_SERVER_ADMIN_PASSWORD_FILE": str(work / "admin-password"),
            "DNS_SERVER_WEB_SERVICE_LOCAL_ADDRESSES": "127.0.0.1",
            "DNS_SERVER_WEB_SERVICE_HTTP_PORT": "5380",
            "DNS_SERVER_RECURSION": "Allow",
            "DNS_SERVER_FORWARDERS": UPSTREAM,
            "DNS_SERVER_FORWARDER_PROTOCOL": "Udp",
            "DNS_SERVER_ENABLE_BLOCKING": "true" if setup.blocklist else "false",
        }
        if setup.blocklist:
            env["DNS_SERVER_BLOCK_LIST_URLS"] = f"{setup.lists_url}/domains.txt"
        return env

    def launch(self, work: Path, setup: Setup) -> list[str]:
        password = work / "admin-password"
        password.touch(mode=0o600)
        password.write_text(secrets.token_urlsafe(24))
        dotnet = Path(os.environ["DOTNET_ROOT"]) / "dotnet"
        return [str(dotnet), str(self.path), str(work / "config")]

    def call(self, method: str, fields: dict) -> dict:
        body = urllib.parse.urlencode(fields).encode()
        with urllib.request.urlopen(f"{self.api}/{method}", data=body, timeout=30) as response:
            reply = json.load(response)
        if reply.get("status") != "ok":
            raise RuntimeError(f"technitium {method}: {reply.get('errorMessage', reply)}")
        return reply

    def configure(self, work: Path, setup: Setup) -> None:
        password = (work / "admin-password").read_text()
        deadline = time.monotonic() + 120
        while True:
            try:
                token = self.call("user/login", {"user": "admin", "pass": password})["token"]
                break
            except (urllib.error.URLError, ConnectionError):
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.2)
        settings = {
            "token": token,
            "dnsServerLocalEndPoints": f"127.0.0.1:{PORT}",
            "enableDnsOverTls": "true",
            "enableDnsOverHttps": "true",
            "dnsOverTlsPort": DOT_PORT,
            "dnsOverHttpsPort": DOH_PORT,
            "dnsTlsCertificatePath": str(setup.pfx),
            "dnsTlsCertificatePassword": "",
            # There is no real root here to validate what it forwards against.
            "dnssecValidation": "false",
            "qpmPrefixLimitsIPv4": "false",
            "qpmPrefixLimitsIPv6": "false",
        }
        if not setup.defaults:
            settings |= {"cacheMaximumEntries": CACHE_ENTRIES, "enableInMemoryStats": "true",
                         "maxConcurrentResolutionsPerCore": math.ceil(INFLIGHT / setup.cores)}
        self.call("settings/set", settings)


KINDS = {engine.kind: engine for engine in (
    OnetDNS, Unbound, Bind, PowerDNSRecursor, KnotResolver, Dnsmasq, CoreDNS, AdGuardHome, Blocky,
    Numa, TelltaleDNS, Technitium,
)}
