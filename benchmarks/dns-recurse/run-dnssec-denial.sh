#!/bin/sh
# usage: unshare -rn sh -c 'ip link set lo up; sh run-dnssec-denial.sh DNSSEC_DIR BIN'
set -eu
D=${1:?dnssec benchdir}
BIN=${2:?binary}
SRC=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
WORK="$D/run"
mkdir -p "$WORK"

PIDS=""
rc=0
# By PID: pkill by name would also kill processes this script did not start.
stop_tracked() {
  for p in $PIDS; do kill "$p" 2>/dev/null || true; done
  for p in $PIDS; do wait "$p" 2>/dev/null || true; done
  PIDS=""
}
trap stop_tracked EXIT
trap 'trap - EXIT; stop_tracked; exit 130' HUP INT TERM
track() { PIDS="$PIDS $1"; }
sleep 1

taskset -c 0 "$BIN" --config "$D/authority-root.toml" --no-web --no-supervisor >"$WORK/ar.log" 2>&1 &
track $!
taskset -c 0 "$BIN" --config "$D/authority-tld.toml" --no-web --no-supervisor >"$WORK/at.log" 2>&1 &
track $!
taskset -c 0 "$BIN" --config "$D/authority-leaf.toml" --no-web --no-supervisor >"$WORK/al.log" 2>&1 &
track $!
sleep 4

echo "== leaf 직접: 없는 이름의 부인 증명 유형 =="
denial=$(dig +norec +dnssec @127.0.3.1 nope.z0007.test A | awk '/IN[[:space:]]+(NSEC|NSEC3)/{print $4}' | sort -u | tr '\n' ' ')
echo "denial_records=[$denial]"

sed -e "s/^dnssec = .*/dnssec = true/" "$SRC/onetdns-recurse.toml" > "$WORK/val.toml"
{
  echo "dnssec_anchor_file = \"$D/onetdns-root-anchor.txt\""
  echo "dnssec_rfc5011 = true"
  echo "dnssec_strict = true"
} >> "$WORK/val.toml"
if [ -n "${ONETDNS_EXTRA_CONF:-}" ]; then
  printf '%s
' "$ONETDNS_EXTRA_CONF" >> "$WORK/val.toml"
fi
taskset -c 2 "$BIN" --config "$WORK/val.toml" --no-web --no-supervisor >"$WORK/r.log" 2>&1 &
track $!
sleep 8

echo "== 검증 리졸버: 없는 이름 → 인증된 NXDOMAIN(AD) 기대 =="
hdr=$(dig +dnssec @127.0.0.1 -p 5300 nope.z0007.test A | grep -E "flags:|status:")
echo "$hdr"
if echo "$hdr" | grep -q "status: NXDOMAIN" && echo "$hdr" | grep -q " ad;"; then
  echo "DENIAL_RESULT: PASS (인증된 부재 증명 — AD NXDOMAIN)"
elif echo "$hdr" | grep -q "status: NXDOMAIN"; then
  echo "DENIAL_RESULT: PARTIAL (NXDOMAIN이나 AD 없음 — 부인 미검증)"
  rc=1
else
  echo "DENIAL_RESULT: CHECK ($hdr)"
  rc=1
fi
# Left running, the signed servers would share the ports and could answer.
stop_tracked
sleep 1

# An unsigned leaf under a parent that still has its DS is bogus.
cp "$D/authority-leaf.toml" "$WORK/leaf-unsigned.toml"
sed -i 's/, dnssec_sign = true[^}]*}/ }/g' "$WORK/leaf-unsigned.toml"
taskset -c 0 "$BIN" --config "$D/authority-root.toml" --no-web --no-supervisor >"$WORK/ar2.log" 2>&1 &
track $!
taskset -c 0 "$BIN" --config "$D/authority-tld.toml" --no-web --no-supervisor >"$WORK/at2.log" 2>&1 &
track $!
taskset -c 0 "$BIN" --config "$WORK/leaf-unsigned.toml" --no-web --no-supervisor >"$WORK/al2.log" 2>&1 &
track $!
sleep 4
taskset -c 2 "$BIN" --config "$WORK/val.toml" --no-web --no-supervisor >"$WORK/r2.log" 2>&1 &
track $!
sleep 8
echo "== 미서명 자식의 NXDOMAIN → bogus(SERVFAIL) 기대 =="
st=$(dig +dnssec @127.0.0.1 -p 5300 nope.z0007.test A | awk -F'status: ' '/status:/{split($2,a,","); print a[1]}')
echo "status=$st"
if [ "$st" = "SERVFAIL" ]; then
  echo "FORGED_DENIAL_RESULT: PASS (미인증 부인 거부 — NSEC 다운그레이드 차단)"
else
  echo "FORGED_DENIAL_RESULT: FAIL (미인증 NXDOMAIN 수용! status=$st — 심각)"
  rc=1
fi
echo done
exit "$rc"
