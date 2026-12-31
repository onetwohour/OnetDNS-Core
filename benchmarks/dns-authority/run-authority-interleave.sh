#!/bin/sh
# Not in a user namespace: nsd and named fail to drop privileges there.
set -eu
W=${1:?workdir}
BIN=${2:?onetdns binary}
OWNERS=${3:-100000}
MIXED=${AUTHORITY_MIXED:-0}
RRSET=${AUTHORITY_RRSET:-0}
AB_BIN=${AUTHORITY_AB_BIN:-}
ROUNDS=${AUTHORITY_ROUNDS:-2}
SRC=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
. "$SRC/../lib/procmem.sh"
PORT=15453
PIDS=""
rc=0
TICKS=$(getconf CLK_TCK)
mkdir -p "$W"
RESULTS="$W/legs.txt"
: >"$RESULTS"

dump_memory_map() {
  nm=$1
  needle=$2
  target=${AUTHORITY_DUMP_MEMORY:-0}
  [ "$target" = 1 ] || [ "$target" = "$nm" ] || return 0
  for pid in $(engine_pids "$needle"); do
    printf '%s[%s] memory status:\n' "$nm" "$pid"
    grep -E '^(VmRSS|VmHWM|VmData|VmStk|VmExe|VmLib|Threads):' "/proc/$pid/status"
    printf '%s[%s] memory rollup:\n' "$nm" "$pid"
    grep -E '^(Rss|Pss|Private_Clean|Private_Dirty|Anonymous):' "/proc/$pid/smaps_rollup"
    printf '%s[%s] memory map:\n' "$nm" "$pid"
    pmap -x "$pid"
  done
}

cleanup() {
  for p in $PIDS; do kill "$p" 2>/dev/null || true; done
  for p in $PIDS; do wait "$p" 2>/dev/null || true; done
}
trap cleanup EXIT
trap 'trap - EXIT; cleanup; exit 130' HUP INT TERM

if [ "$MIXED" = 1 ]; then
  sh "$SRC/generate-mixed-zone.sh" "$W" "$OWNERS" >/dev/null
  ZONE_FILE=db.mixed.bench.test
  Q="$W/queries-auth-mixed.txt"
elif [ "$RRSET" != 0 ]; then
  sh "$SRC/generate-rrset-zone.sh" "$W" "$OWNERS" "$RRSET" >/dev/null
  ZONE_FILE=db.rrset.bench.test
  Q="$W/queries-auth-rrset.txt"
else
  sh "$SRC/generate-zone.sh" "$W" "$OWNERS" >/dev/null
  ZONE_FILE=db.bench.test
  Q="$W/queries-auth.txt"
fi
PROBE=$(awk 'NR==1{print $1}' "$Q")

verify_mixed() {
  exact=$(dig +noall +answer +timeout=1 +tries=1 @127.0.0.1 -p "$PORT" \
    h000010.bench.test A 2>/dev/null || true)
  printf '%s\n' "$exact" | awk '$2 == 3600 && $4 == "A" && $5 == "192.0.2.11" { ok=1 } END { exit !ok }' || return 1
  wildcard=$(dig +noall +answer +timeout=1 +tries=1 @127.0.0.1 -p "$PORT" \
    w000020.wild.bench.test A 2>/dev/null || true)
  printf '%s\n' "$wildcard" | awk '$2 == 3600 && $4 == "A" && $5 == "198.51.100.77" { ok=1 } END { exit !ok }' || return 1
  negative=$(dig +timeout=1 +tries=1 @127.0.0.1 -p "$PORT" \
    missing000003.other.bench.test A 2>/dev/null || true)
  printf '%s\n' "$negative" | grep -q 'status: NXDOMAIN' || return 1
  printf '%s\n' "$negative" | awk '$2 == 300 && $4 == "SOA" { ok=1 } END { exit !ok }' || return 1
  ent=$(dig +timeout=1 +tries=1 @127.0.0.1 -p "$PORT" empty.bench.test A 2>/dev/null || true)
  printf '%s\n' "$ent" | grep -q 'status: NOERROR' || return 1
  printf '%s\n' "$ent" | grep -q 'ANSWER: 0' || return 1
  printf '%s\n' "$ent" | awk '$2 == 300 && $4 == "SOA" { ok=1 } END { exit !ok }' || return 1
  dname=$(dig +timeout=1 +tries=1 @127.0.0.1 -p "$PORT" \
    d000002.old.bench.test A 2>/dev/null || true)
  printf '%s\n' "$dname" | grep -q 'status: NOERROR' || return 1
  printf '%s\n' "$dname" | grep -q '[[:space:]]DNAME[[:space:]]' || return 1
  printf '%s\n' "$dname" | awk '$2 == 3600 && $4 == "DNAME" { ok=1 } END { exit !ok }' || return 1
}

cat > "$W/onetdns-auth.toml" <<EOF
mode = "personal"
backend = "forward"
listen = ["127.0.0.1:$PORT"]
workers = 1
do_udp = true
do_tcp = false
cache_enabled = false
querylog = false
zones = [
  { origin = "bench.test", file = "$W/$ZONE_FILE" },
]
EOF

cat > "$W/named.conf" <<EOF
options {
  directory "$W";
  listen-on port $PORT { 127.0.0.1; };
  listen-on-v6 { none; };
  pid-file "$W/named.pid";
  recursion no;
  querylog no;
  minimal-responses yes;
  dnssec-validation no;
};
zone "bench.test" { type primary; file "$W/$ZONE_FILE"; };
EOF

cat > "$W/nsd.conf" <<EOF
server:
  server-count: 1
  ip-address: 127.0.0.1@$PORT
  do-ip6: no
  username: ""
  zonesdir: "$W"
  pidfile: "$W/nsd.pid"
  database: ""
  logfile: "$W/nsd.log"
  # The default limit of 200 answers a second would drop repeated denials.
  rrl-ratelimit: 0
  rrl-whitelist-ratelimit: 0
remote-control:
  control-enable: no
zone:
  name: "bench.test"
  zonefile: "$ZONE_FILE"
EOF

mkdir -p "$W/knot-run" "$W/knot-db"
cat > "$W/knot.conf" <<EOF
server:
  listen: 127.0.0.1@$PORT
  udp-workers: 1
  tcp-workers: 1
  rundir: "$W/knot-run"
log:
  - target: "$W/knot.log"
    any: error
database:
  storage: "$W/knot-db"
template:
  - id: default
    storage: "$W"
    journal-content: none
zone:
  - domain: bench.test
    file: "$W/$ZONE_FILE"
EOF

# The process name may hold spaces and parentheses, so cut up to the last ") ".
proc_cpu() { # pid
  stat=$(cat "/proc/$1/stat" 2>/dev/null || echo "")
  [ -n "$stat" ] || { echo 0; return; }
  printf '%s' "${stat##*") "}" | awk '{print $12 + $13}'
}

engine_cpu() { # needle
  total=0
  for p in $(engine_pids "$1"); do
    total=$((total + $(proc_cpu "$p")))
  done
  echo "$total"
}

leg() { # label cmdline_needle cmd...
  nm=$1; needle=$2; shift 2
  "$@" >"$W/$nm.log" 2>&1 &
  pid=$!
  PIDS="$PIDS $pid"
  ok=0
  i=0
  while [ "$i" -lt 40 ]; do
    ans=$(dig +short +timeout=1 +tries=1 @127.0.0.1 -p "$PORT" "$PROBE" A 2>/dev/null | head -1)
    case "$ans" in 192.0.2.*) ok=1; break ;; esac
    i=$((i + 1))
    sleep 0.5
  done
  if [ "$ok" != 1 ]; then
    printf '%s: 정답 확인 실패(%s 가 192.0.2.x 가 아니다) — 이 엔진의 수치는 무효다\n' "$nm" "$PROBE"
    rc=1
    kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true
    sleep 1
    return 0
  fi
  if [ "$MIXED" = 1 ] && ! verify_mixed; then
    printf '%s: 혼합 정답 확인 실패(NXDOMAIN/wildcard/ENT/DNAME) — 이 엔진의 수치는 무효다\n' "$nm"
    rc=1
    kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true
    sleep 1
    return 0
  fi
  mem=$(engine_memory "$needle")
  procs=${mem%% *}
  pss=$(printf '%s' "$mem" | awk '{print $2}')
  dump_memory_map "$nm" "$needle"
  cpu_before=$(engine_cpu "$needle")
  out=$(taskset -c 3 dnsperf -s 127.0.0.1 -p "$PORT" -d "$Q" -c 20 -q 40 -T 1 -l 6 2>/dev/null)
  cpu_after=$(engine_cpu "$needle")
  q=$(printf '%s\n' "$out" | awk '/Queries per second/{print $4}')
  l=$(printf '%s\n' "$out" | awk '/Average Latency/{print $4}')
  lost=$(printf '%s\n' "$out" | awk 'tolower($0) ~ /queries lost/{print $3}')
  done_n=$(printf '%s\n' "$out" | awk 'tolower($0) ~ /queries completed/{gsub(",", "", $3); print $3}')
  pss2=$(engine_pss_kib "$needle")
  cpu_us=$(awk -v b="$cpu_before" -v a="$cpu_after" -v t="$TICKS" -v n="${done_n:-0}" \
    'BEGIN { if (n <= 0 || t <= 0) { print 0; exit } printf "%.4f", (a - b) * 1000000.0 / (t * n) }')
  if [ -z "$q" ] || [ "${lost:-1}" != 0 ]; then
    printf '%s: WARN 불완전한 측정(qps=%s lost=%s)\n' "$nm" "$q" "$lost"
    rc=1
  else
    printf '%s %s %s\n' "$ENGINE" "$q" "$cpu_us" >>"$RESULTS"
  fi
  printf '%-10s qps=%s avg_latency_s=%s lost=%s procs=%s pss_kib=%s->%s cpu_us_per_query=%s\n' \
    "$nm" "${q:-0}" "${l:-?}" "${lost:-?}" "$procs" "$pss" "$pss2" "$cpu_us"
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  sleep 1
}

onetdns() {
  ENGINE=onetdns
  leg "$1" onetdns-auth.toml taskset -c 2 "$BIN" --config "$W/onetdns-auth.toml" \
    --no-web --no-supervisor
}

ab_onetdns() {
  ENGINE=baseline
  leg "$1" onetdns-auth.toml taskset -c 2 "$AB_BIN" --config "$W/onetdns-auth.toml" \
    --no-web --no-supervisor
}

bind_leg() { ENGINE=bind; leg "$1" named.conf taskset -c 2 named -c "$W/named.conf" -f -g; }
nsd_leg()  { ENGINE=nsd;  leg "$1" nsd.conf   taskset -c 2 nsd -c "$W/nsd.conf" -d; }
knot_leg() { ENGINE=knot; leg "$1" knot.conf  taskset -c 2 knotd -c "$W/knot.conf"; }

round=1
while [ "$round" -le "$ROUNDS" ]; do
  if [ -n "$AB_BIN" ]; then
    if [ $((round % 2)) -eq 1 ]; then
      onetdns "primary$round"; ab_onetdns "baseline$round"
    else
      ab_onetdns "baseline$round"; onetdns "primary$round"
    fi
  elif [ $((round % 2)) -eq 1 ]; then
    onetdns "O${round}a"; bind_leg "bind$round"; nsd_leg "nsd$round"; knot_leg "knot$round"
    onetdns "O${round}b"
  else
    onetdns "O${round}a"; knot_leg "knot$round"; nsd_leg "nsd$round"; bind_leg "bind$round"
    onetdns "O${round}b"
  fi
  round=$((round + 1))
done

awk '
  { n[$1]++; q[$1, n[$1]] = $2 + 0; c[$1, n[$1]] = $3 + 0 }
  END {
    for (engine in n) {
      cnt = n[engine]
      if (cnt < 2) {
        printf "%-9s legs=%d  ← 레그가 부족해 드리프트 판정 불가(AUTHORITY_ROUNDS를 올릴 것)\n", engine, cnt
        continue
      }
      qlo = qhi = q[engine, 1]; qsum = 0
      clo = chi = c[engine, 1]; csum = 0
      for (i = 1; i <= cnt; i++) {
        if (q[engine, i] < qlo) qlo = q[engine, i]
        if (q[engine, i] > qhi) qhi = q[engine, i]
        qsum += q[engine, i]
        if (c[engine, i] < clo) clo = c[engine, i]
        if (c[engine, i] > chi) chi = c[engine, i]
        csum += c[engine, i]
      }
      qdrift = qsum > 0 ? (qhi - qlo) * cnt * 100 / qsum : 100
      cdrift = csum > 0 ? (chi - clo) * cnt * 100 / csum : 100
      printf "%-9s legs=%d qps=%.0f~%.0f drift=%.3f%%%s  cpu_us=%.4f~%.4f cpu_drift=%.3f%%%s\n",
        engine, cnt, qlo, qhi, qdrift, (qdrift > 5.0 ? "(초과)" : ""),
        clo, chi, cdrift, (cdrift > 5.0 ? "(초과)" : "")
    }
  }
' "$RESULTS" | sort

echo "5% 게이트를 넘은 엔진의 절대값·배율은 이 창 밖으로 인용하지 말 것."
echo "artifacts=$W"
exit "$rc"
