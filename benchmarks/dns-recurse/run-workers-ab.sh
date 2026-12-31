#!/bin/sh
# usage: unshare -rn sh -c 'ip link set lo up; sh run-workers-ab.sh BENCHDIR AUTH_BIN TEST_BIN'
set -eu
H=${1:?benchdir}
AUTH=${2:?authority binary}
BIN=${3:?test binary}
WORK="$H/run"
mkdir -p "$WORK"
SRC=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
cp "$SRC/onetdns-recurse.toml" "$WORK/onetdns-recurse.toml"
sed 's/^workers = 1/workers = 32/' "$WORK/onetdns-recurse.toml" > "$WORK/onetdns-recurse-w32.toml"
# Without its config Unbound would ask the real root and time out.
cp "$SRC/root.hints" "$WORK/root.hints"
sed "s|ROOTHINTS|$WORK/root.hints|" "$SRC/unbound-recurse.conf" > "$WORK/unbound-recurse.conf"
PROBE=$(awk 'NR==1{print $1}' "$H/queries-recurse.txt")
rc=0

# By PID: pkill by name would also kill processes this script did not start.
PIDS=""
cleanup() {
  for p in $PIDS; do kill "$p" 2>/dev/null || true; done
  for p in $PIDS; do wait "$p" 2>/dev/null || true; done
}
trap cleanup EXIT
trap 'trap - EXIT; cleanup; exit 130' HUP INT TERM

taskset -c 0 "$AUTH" --config "$H/authority-root.toml" --no-web --no-supervisor >"$WORK/ar.log" 2>&1 &
PIDS="$PIDS $!"
taskset -c 0 "$AUTH" --config "$H/authority-tld.toml" --no-web --no-supervisor >"$WORK/at.log" 2>&1 &
PIDS="$PIDS $!"
taskset -c 0 "$AUTH" --config "$H/authority-leaf.toml" --no-web --no-supervisor >"$WORK/al.log" 2>&1 &
PIDS="$PIDS $!"
sleep 3

run_one() { # name cmd...
  nm=$1; shift
  "$@" >"$WORK/t-$nm.log" 2>&1 &
  P=$!
  sleep 3
  # dnsperf reports QPS even when every query fails, so check one answer first.
  probe=$(dig +time=3 +tries=1 @127.0.0.1 -p 5300 "$PROBE" A 2>/dev/null || true)
  if ! printf '%s\n' "$probe" | grep -q "status: NOERROR" ||
     ! printf '%s\n' "$probe" | grep -q "^$PROBE"; then
    printf '%s: FAIL (정답 확인 실패 — 이 엔진은 해석하지 못하고 있다)\n' "$nm"
    rc=1
    kill "$P" 2>/dev/null || true
    sleep 1
    return 0
  fi
  out=$(taskset -c 1 dnsperf -s 127.0.0.1 -p 5300 -d "$H/queries-recurse.txt" -n 1 -q 40 -c 20 -T 1 2>/dev/null)
  q=$(printf '%s\n' "$out" | awk '/Queries per second/{print $4}')
  l=$(printf '%s\n' "$out" | awk '/Average Latency/{print $4}')
  lost=$(printf '%s\n' "$out" | awk 'tolower($0) ~ /queries lost/{print $3}')
  if [ -z "$q" ] || [ "${lost:-1}" != 0 ]; then
    printf '%s: WARN 유실이 있거나 결과가 불완전하다(qps=%s lost=%s) — 이 수치는 무효다\n' \
      "$nm" "${q:-?}" "${lost:-?}"
    rc=1
  fi
  printf '%s: qps=%s avg_latency_s=%s lost=%s\n' "$nm" "$q" "$l" "${lost:-?}"
  kill "$P" 2>/dev/null || true
  wait "$P" 2>/dev/null || true
  sleep 1
}

run_one w1_a   taskset -c 2 "$BIN" --config "$WORK/onetdns-recurse.toml" --no-web --no-supervisor
run_one w32_a  taskset -c 2 "$BIN" --config "$WORK/onetdns-recurse-w32.toml" --no-web --no-supervisor
run_one unbound taskset -c 2 unbound -d -c "$WORK/unbound-recurse.conf"
run_one w32_b  taskset -c 2 "$BIN" --config "$WORK/onetdns-recurse-w32.toml" --no-web --no-supervisor
run_one w1_b   taskset -c 2 "$BIN" --config "$WORK/onetdns-recurse.toml" --no-web --no-supervisor
if [ "$rc" != 0 ]; then
  echo "일부 엔진이 정답 확인에 실패했다 — 이 창의 비교는 무효다"
fi
echo done
exit "$rc"
