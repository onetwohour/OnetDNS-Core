#!/bin/sh
# The cache holds a fifth of the names, so every query misses and evicts.
set -eu
H=${1:?benchdir}
A=${2:?binary a}
B=${3:-}
SRC=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
CACHE=${EVICT_CACHE_SIZE:-2000}
PIDS=""
rc=0
cleanup() {
  for p in $PIDS; do kill "$p" 2>/dev/null || true; done
  for p in $PIDS; do wait "$p" 2>/dev/null || true; done
}
trap cleanup EXIT
trap 'trap - EXIT; cleanup; exit 130' HUP INT TERM

sed "s|/home/ubuntu/onetdns-bench|$H|g" "$SRC/onetdns-authority.toml" > "$H/evict-auth.toml"
# 0 picks the count. With 1 neither the shared sockets nor the forward workers grow.
WORKERS=${WORKERS:-0}
if [ "${NO_CACHE:-0}" = 1 ]; then
  sed "s|/home/ubuntu/onetdns-bench|$H|g" "$SRC/onetdns-cache.toml" \
    | sed "s/^cache_enabled = .*/cache_enabled = false/" \
    | sed "s/^workers = .*/workers = $WORKERS/" > "$H/evict-cache.toml"
  sed "s/^cache-size=.*/cache-size=0/" "$H/dnsmasq.conf" > "$H/evict-dnsmasq.conf"
else
  sed "s|/home/ubuntu/onetdns-bench|$H|g" "$SRC/onetdns-cache.toml" \
    | sed "s/^cache_size = .*/cache_size = $CACHE/" \
    | sed "s/^workers = .*/workers = $WORKERS/" > "$H/evict-cache.toml"
  sed "s/^cache-size=.*/cache-size=$CACHE/" "$H/dnsmasq.conf" > "$H/evict-dnsmasq.conf"
fi

taskset -c 0 "$A" --config "$H/evict-auth.toml" --no-web --no-supervisor \
  >"$H/evict-auth.log" 2>&1 &
PIDS="$PIDS $!"
sleep 3

leg() { # label port cmd...
  lbl=$1; port=$2; shift 2
  "$@" >"$H/evict-$lbl.log" 2>&1 &
  P=$!
  sleep 4
  if result=$(DNSPERF_CPU=1 sh "$SRC/run-dnsperf.sh" "$port" "$H/queries.txt" 10 5 2>&1); then
    rss=$(awk '/^VmRSS:/ {print $2}' "/proc/$P/status")
    printf '%s: %s rss_kib=%s\n' "$lbl" "$(printf '%s\n' "$result" | tail -1)" "$rss"
  else
    printf '%s: %s\n' "$lbl" "$(printf '%s\n' "$result" | tail -1)"
    rc=1
  fi
  # kill does not wait: an engine still going down would share the next leg's core.
  kill "$P" 2>/dev/null || true
  wait "$P" 2>/dev/null || true
  sleep 1
}

onetdns() { # label binary
  leg "$1" 15353 taskset -c 2 "$2" --config "$H/evict-cache.toml" --no-web --no-supervisor
}

dnsmasq_leg() {
  leg "$1" 15356 taskset -c 2 dnsmasq -k --log-facility=- --pid-file="$H/dnsmasq.pid" \
    --user="$(id -un)" --group="$(id -gn)" -C "$H/evict-dnsmasq.conf"
}

onetdns A1 "$A"
[ -n "$B" ] && onetdns B1 "$B"
dnsmasq_leg dnsmasq1
onetdns A2 "$A"
[ -n "$B" ] && onetdns B2 "$B"
dnsmasq_leg dnsmasq2
onetdns A3 "$A"
[ -n "$B" ] && onetdns B3 "$B"

if [ "$rc" != 0 ]; then
  echo "정답 확인에 실패한 엔진이 있다 — 그 엔진을 포함한 비교는 무효다"
fi
echo done
exit "$rc"
