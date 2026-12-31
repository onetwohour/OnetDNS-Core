#!/bin/sh
# Not in a user namespace: dnsmasq fails there, and only syslog says so.
set -eu
H=${1:?benchdir}
BIN=${2:?onetdns binary}
SRC=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
PIDS=""
rc=0
cleanup() {
  for p in $PIDS; do kill "$p" 2>/dev/null || true; done
  for p in $PIDS; do wait "$p" 2>/dev/null || true; done
}
trap cleanup EXIT
trap 'trap - EXIT; cleanup; exit 130' HUP INT TERM

sed "s|/home/ubuntu/onetdns-bench|$H|g" "$SRC/onetdns-authority.toml" > "$H/interleave-auth.toml"
sed "s|/home/ubuntu/onetdns-bench|$H|g" "$SRC/onetdns-cache.toml" > "$H/interleave-cache.toml"

taskset -c 0 "$BIN" --config "$H/interleave-auth.toml" --no-web --no-supervisor \
  >"$H/interleave-auth.log" 2>&1 &
PIDS="$PIDS $!"
sleep 3

leg() { # label port cmd...
  lbl=$1; port=$2; shift 2
  "$@" >"$H/interleave-$lbl.log" 2>&1 &
  P=$!
  sleep 4
  printf '%s: ' "$lbl"
  if ! DNSPERF_CPU=1 sh "$SRC/run-dnsperf.sh" "$port" "$H/queries.txt" 10 5 2>&1 | tail -1; then
    rc=1
  fi
  # kill does not wait: an engine still going down would share the next leg's core.
  kill "$P" 2>/dev/null || true
  wait "$P" 2>/dev/null || true
  sleep 1
}

onetdns() {
  leg "$1" 15353 taskset -c 2 "$BIN" --config "$H/interleave-cache.toml" --no-web --no-supervisor
}

onetdns O1
# With its own uid and gid dnsmasq does not fail to drop privileges.
leg dnsmasq 15356 taskset -c 2 dnsmasq -k --log-facility=- --pid-file="$H/dnsmasq.pid" \
  --user="$(id -un)" --group="$(id -gn)" -C "$H/dnsmasq.conf"
onetdns O2
leg coredns 15358 env GOMAXPROCS=1 taskset -c 2 "$H/coredns" -conf "$H/Corefile"
onetdns O3
leg adguard 15355 env GOMAXPROCS=1 taskset -c 2 "$H/AdGuardHome/AdGuardHome" \
  -c "$H/AdGuardHome.yaml" -w "$H/adguard-work" --no-check-update
onetdns O4

if [ "$rc" != 0 ]; then
  echo "정답 확인에 실패한 엔진이 있다 — 그 엔진을 포함한 비교는 무효다"
fi
echo done
exit "$rc"
