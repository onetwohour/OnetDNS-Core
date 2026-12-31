#!/bin/sh
# No upstream runs, so an answer proves that the rules were loaded.
set -eu
W=${1:?workdir}
BIN=${2:?onetdns binary}
AGH=${3:?AdGuardHome binary}
AGYAML=${4:?AdGuardHome yaml}
SRC=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
PERF="$SRC/../dns-cache/run-dnsperf.sh"
rc=0

mkdir -p "$W"
if [ ! -s "$W/blocklist.txt" ]; then
  awk 'BEGIN{for(i=0;i<100000;i++) printf "||b%06d.example^\n", i}' > "$W/blocklist.txt"
fi
if [ ! -s "$W/blocked-queries.txt" ]; then
  awk 'BEGIN{srand(7); for(i=0;i<20000;i++) printf "b%06d.example A\n", int(rand()*100000)}' \
    > "$W/blocked-queries.txt"
fi
sed -e "s|^blocklists = .*|blocklists = [\"$W/blocklist.txt\"]|" \
    "$SRC/onetdns-filter.toml" > "$W/onetdns-filter.toml"

leg() { # label port expect_rcode expect_answer cmd...
  lbl=$1; port=$2; erc=$3; ean=$4; shift 4
  "$@" >"$W/filter-$lbl.log" 2>&1 &
  P=$!
  sleep 5
  loaded=$(ps -o rss= -p "$P" 2>/dev/null | tr -d ' ')
  printf '%s: rules_loaded_rss_kib=%s ' "$lbl" "${loaded:-?}"
  if ! EXPECT_RCODE="$erc" EXPECT_ANSWER="$ean" DNSPERF_CPU=1 \
       sh "$PERF" "$port" "$W/blocked-queries.txt" 10 5 2>&1 | tail -1; then
    rc=1
  fi
  after=$(ps -o rss= -p "$P" 2>/dev/null | tr -d ' ')
  printf '  %s: after_load_rss_kib=%s\n' "$lbl" "${after:-?}"
  # kill does not wait: an engine still going down would share the next leg's core.
  kill "$P" 2>/dev/null || true
  wait "$P" 2>/dev/null || true
  sleep 1
}

onetdns() {
  leg "$1" 15357 NXDOMAIN 0 taskset -c 2 "$BIN" --config "$W/onetdns-filter.toml" \
    --no-web --no-supervisor
}

onetdns O1
# AdGuard Home answers a blocked name with 0.0.0.0 by default.
leg adguard 15355 NOERROR 1 env GOMAXPROCS=1 taskset -c 2 "$AGH" -c "$AGYAML" \
  -w "$W/agwork" --no-check-update
onetdns O2

if [ "$rc" != 0 ]; then
  echo "정답 확인에 실패한 엔진이 있다 — 규칙이 로드되지 않았거나 차단이 동작하지 않는다"
fi
echo done
exit "$rc"
