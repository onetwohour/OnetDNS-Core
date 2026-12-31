#!/bin/sh
set -eu
H=${1:?benchdir}
BIN=${2:?onetdns binary}
SRC=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
. "$SRC/../lib/procmem.sh"
WARM=${WARM_SECONDS:-10}
PIDS=""
rc=0
cleanup() {
  for p in $PIDS; do kill "$p" 2>/dev/null || true; done
  for p in $PIDS; do wait "$p" 2>/dev/null || true; done
}
trap cleanup EXIT
trap 'trap - EXIT; cleanup; exit 130' HUP INT TERM

sed "s|/home/ubuntu/onetdns-bench|$H|g" "$SRC/onetdns-authority.toml" > "$H/rss-auth.toml"
sed "s|/home/ubuntu/onetdns-bench|$H|g" "$SRC/onetdns-cache.toml" > "$H/rss-cache.toml"
sed "s|/home/ubuntu/onetdns-bench|$H|g" "$SRC/unbound.conf" > "$H/rss-unbound.conf"
PROBE=$(awk 'NR==1{print $1}' "$H/queries.txt")

# A copy, so that no engine shares its text pages, which would lower that engine's Pss.
AUTH_BIN="$H/rss-auth-bin"
cp "$BIN" "$AUTH_BIN"
chmod +x "$AUTH_BIN"
taskset -c 0 "$AUTH_BIN" --config "$H/rss-auth.toml" --no-web --no-supervisor \
  >"$H/rss-auth.log" 2>&1 &
PIDS="$PIDS $!"
sleep 3

leg() { # label port cmdline_needle cmd...
  lbl=$1; port=$2; needle=$3; shift 3
  "$@" >"$H/rss-$lbl.log" 2>&1 &
  P=$!
  sleep 4
  probe=$(dig +time=3 +tries=1 @127.0.0.1 -p "$port" "$PROBE" A 2>/dev/null || true)
  if ! printf '%s\n' "$probe" | grep -q "status: NOERROR" ||
     ! printf '%s\n' "$probe" | grep -q '^;; ANSWER SECTION'; then
    printf '%s: 정답 확인 실패 — RSS를 내지 않는다\n' "$lbl"
    rc=1
    kill "$P" 2>/dev/null || true
    wait "$P" 2>/dev/null || true
    sleep 1
    return 0
  fi
  start=$(engine_memory "$needle")
  taskset -c 1 dnsperf -s 127.0.0.1 -p "$port" -d "$H/queries.txt" \
    -q 100 -c 1 -T 1 -l "$WARM" >/dev/null 2>&1 || true
  warm=$(engine_memory "$needle")
  printf '%s: procs=%s startup_pss_kib=%s startup_rss_kib=%s warmed_pss_kib=%s warmed_rss_kib=%s\n' \
    "$lbl" "${start%% *}" \
    "$(printf '%s' "$start" | awk '{print $2}')" "$(printf '%s' "$start" | awk '{print $3}')" \
    "$(printf '%s' "$warm" | awk '{print $2}')" "$(printf '%s' "$warm" | awk '{print $3}')"
  kill "$P" 2>/dev/null || true
  wait "$P" 2>/dev/null || true
  sleep 1
}

onetdns() {
  leg "$1" 15353 rss-cache.toml taskset -c 2 "$BIN" --config "$H/rss-cache.toml" \
    --no-web --no-supervisor
}

onetdns O1
leg unbound 15354 rss-unbound.conf taskset -c 2 unbound -d -c "$H/rss-unbound.conf"
onetdns O2
leg dnsmasq 15356 dnsmasq.conf taskset -c 2 dnsmasq -k --log-facility=- \
  --pid-file="$H/dnsmasq.pid" --user="$(id -un)" --group="$(id -gn)" -C "$H/dnsmasq.conf"
onetdns O3
leg coredns 15358 Corefile env GOMAXPROCS=1 taskset -c 2 "$H/coredns" -conf "$H/Corefile"
onetdns O4
leg adguard 15355 AdGuardHome.yaml env GOMAXPROCS=1 taskset -c 2 \
  "$H/AdGuardHome/AdGuardHome" -c "$H/AdGuardHome.yaml" -w "$H/adguard-work" --no-check-update
onetdns O5

if [ "$rc" != 0 ]; then
  echo "정답 확인에 실패한 엔진이 있다 — 그 엔진의 RSS는 비교에 쓰지 마라"
fi
echo done
exit "$rc"
