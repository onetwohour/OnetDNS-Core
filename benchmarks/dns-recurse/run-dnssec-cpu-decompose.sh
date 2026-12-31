#!/bin/sh
# In `unshare -rn` with lo up: sh run-dnssec-cpu-decompose.sh DNSSEC_DIR BIN [WORKERS=1]
set -eu
D=${1:?dnssec benchdir}
BIN=${2:?onetdns binary}
WORKERS=${3:-1}
SRC=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
PIDS=""
cleanup() { for p in $PIDS; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT
trap 'trap - EXIT; cleanup; exit 130' HUP INT TERM

for cfg in authority-root authority-tld authority-leaf; do
  taskset -c 0 "$BIN" --config "$D/$cfg.toml" --no-web --no-supervisor >"$D/cpu-$cfg.log" 2>&1 &
  PIDS="$PIDS $!"
done
sleep 4

{
  echo '. IN NS ns.root.'
  echo 'ns.root. IN A 127.0.1.1'
} > "$D/cpu-root.hints"
sed -e "s|ROOTHINTS|$D/cpu-root.hints|g" \
    -e 's|module-config: "iterator"|module-config: "validator iterator"|' \
    -e 's|qname-minimisation: no|qname-minimisation: yes|' \
    "$SRC/unbound-recurse.conf" > "$D/cpu-unbound.conf"
{
  echo "server:"
  echo "  trust-anchor: \"$(cat "$D/root-ds.txt")\""
} >> "$D/cpu-unbound.conf"

sed -e "s/^dnssec = .*/dnssec = true/" -e "s/^workers = .*/workers = $WORKERS/" \
  "$SRC/onetdns-recurse.toml" > "$D/cpu-onetdns.toml"
{
  echo "dnssec_anchor_file = \"$D/onetdns-root-anchor.txt\""
  echo "dnssec_rfc5011 = true"
  echo "dnssec_strict = true"
} >> "$D/cpu-onetdns.toml"
if [ -n "${ONETDNS_EXTRA_CONF:-}" ]; then
  printf '%s\n' "$ONETDNS_EXTRA_CONF" >> "$D/cpu-onetdns.toml"
fi

# The process name may hold spaces and parentheses, so cut up to the last ") ".
proc_cpu() {
  stat=$(cat "/proc/$1/stat" 2>/dev/null || echo "")
  [ -n "$stat" ] || { echo 0; return; }
  printf '%s' "${stat##*") "}" | awk '{print $12 + $13}'
}

decompose() { # label cmd...
  lbl=$1; shift
  "$@" >"$D/cpu-$lbl.log" 2>&1 &
  P=$!
  sleep 6
  resp=$(dig +dnssec @127.0.0.1 -p 5300 a00.z0007.test A 2>/dev/null || true)
  if ! printf '%s\n' "$resp" | grep -q "status: NOERROR" ||
     ! printf '%s\n' "$resp" | grep -E '^;; flags:' | grep -q ' ad[ ;]'; then
    printf '%s: 검증 확인 실패(NOERROR+AD 아님) — 이 수치는 무효다\n' "$lbl"
    kill "$P" 2>/dev/null || true
    wait "$P" 2>/dev/null || true
    sleep 1
    return 0
  fi
  before=$(proc_cpu "$P")
  start=$(date +%s%N)
  taskset -c 1 dnsperf -s 127.0.0.1 -p 5300 -d "$D/queries-recurse.txt" -n 1 -q 40 -c 20 -T 1 \
    >"$D/cpu-$lbl.perf" 2>&1 || true
  end=$(date +%s%N)
  after=$(proc_cpu "$P")
  awk -v b="$before" -v a="$after" -v s="$start" -v e="$end" -v hz="$(getconf CLK_TCK)" \
      -v lbl="$lbl" -v f="$D/cpu-$lbl.perf" '
    BEGIN {
      while ((getline line < f) > 0) {
        if (line ~ /Queries per second/) { split(line, t, ":"); q = t[2] + 0 }
        if (line ~ /Queries completed/)  { split(line, c, ":"); done = c[2] + 0 }
        if (line ~ /Queries lost/)       { split(line, u, ":"); lost = u[2] + 0 }
      }
      cpu = (a - b) / hz
      wall = (e - s) / 1000000000
      printf "%s: qps=%.0f us_per_resolution=%.1f cpu_pct_approx=%.1f completed=%d lost=%d\n",
        lbl, q, (done > 0 ? cpu/done*1000000 : 0), cpu/wall*100, done, lost
    }'
  kill "$P" 2>/dev/null || true
  wait "$P" 2>/dev/null || true
  sleep 1
}

decompose "onetdns_w$WORKERS" taskset -c 2 "$BIN" --config "$D/cpu-onetdns.toml" \
  --no-web --no-supervisor
decompose unbound taskset -c 2 unbound -d -c "$D/cpu-unbound.conf"
echo done
