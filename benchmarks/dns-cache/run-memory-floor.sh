#!/bin/sh
# `ulimit -v` limits address space, not RSS, so this is a lower bound, not the need.
set -eu
H=${1:?benchdir}
BIN=${2:?onetdns binary}
SRC=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
LADDER=${LADDER:-"1048576 524288 262144 131072 98304 65536 49152 32768 24576 16384 12288 8192"}
SUSTAIN_SECONDS=${SUSTAIN_SECONDS:-10}
PIDS=""
cleanup() { for p in $PIDS; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT
trap 'trap - EXIT; cleanup; exit 130' HUP INT TERM

sed "s|/home/ubuntu/onetdns-bench|$H|g" "$SRC/onetdns-authority.toml" > "$H/floor-auth.toml"
sed "s|/home/ubuntu/onetdns-bench|$H|g" "$SRC/onetdns-cache.toml" > "$H/floor-cache.toml"
sed "s|/home/ubuntu/onetdns-bench|$H|g" "$SRC/unbound.conf" > "$H/floor-unbound.conf"
PROBE=$(awk 'NR==1{print $1}' "$H/queries.txt")

taskset -c 0 "$BIN" --config "$H/floor-auth.toml" --no-web --no-supervisor \
  >"$H/floor-auth.log" 2>&1 &
PIDS="$PIDS $!"
sleep 3

# An engine can answer at first and still die once its cache fills.
try_at() { # kib port cmd...
  kib=$1; port=$2; shift 2
  ( ulimit -v "$kib" 2>/dev/null || exit 1; exec "$@" ) >"$H/floor-try.log" 2>&1 &
  P=$!
  sleep 4
  ok=1
  resp=$(dig +time=2 +tries=1 @127.0.0.1 -p "$port" "$PROBE" A 2>/dev/null || true)
  printf '%s\n' "$resp" | grep -q "status: NOERROR" || ok=0
  printf '%s\n' "$resp" | grep -q '^;; ANSWER SECTION' || ok=0
  if [ "$ok" = 1 ]; then
    taskset -c 1 dnsperf -s 127.0.0.1 -p "$port" -d "$H/queries.txt" \
      -q 100 -c 1 -T 1 -l "$SUSTAIN_SECONDS" >"$H/floor-load.txt" 2>&1 || true
    lost=$(awk '/Queries lost/{print $3}' "$H/floor-load.txt")
    [ "${lost:-1}" = 0 ] || ok=0
    kill -0 "$P" 2>/dev/null || ok=0
    after=$(dig +time=2 +tries=1 @127.0.0.1 -p "$port" "$PROBE" A 2>/dev/null || true)
    printf '%s\n' "$after" | grep -q "status: NOERROR" || ok=0
  fi
  rss=$(ps -o rss= -p "$P" 2>/dev/null | tr -d ' ')
  kill "$P" 2>/dev/null || true
  wait "$P" 2>/dev/null || true
  sleep 1
  [ "$ok" = 1 ] && { echo "${rss:-?}"; return 0; }
  return 1
}

floor() { # label port cmd...
  lbl=$1; port=$2; shift 2
  best=""
  bestrss=""
  for kib in $LADDER; do
    if rss=$(try_at "$kib" "$port" "$@"); then
      best=$kib
      bestrss=$rss
    else
      break
    fi
  done
  if [ -n "$best" ]; then
    printf '%s: sustained_floor_kib=%s rss_at_floor_kib=%s\n' "$lbl" "$best" "$bestrss"
  else
    printf '%s: 사다리 최상단에서도 정답을 주지 못했다\n' "$lbl"
  fi
}

floor onetdns 15353 taskset -c 2 "$BIN" --config "$H/floor-cache.toml" --no-web --no-supervisor
floor unbound 15354 taskset -c 2 unbound -d -c "$H/floor-unbound.conf"
floor dnsmasq 15356 taskset -c 2 dnsmasq -k --log-facility=- --pid-file="$H/dnsmasq.pid" \
  --user="$(id -un)" --group="$(id -gn)" -C "$H/dnsmasq.conf"
echo done
