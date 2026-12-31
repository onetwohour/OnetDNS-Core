#!/bin/sh
# usage: sh generate-rrset-zone.sh WORKDIR [OWNERS=100000] [RECORDS_PER_OWNER=16]
set -eu
W=${1:?usage: generate-rrset-zone.sh WORKDIR [OWNERS] [RECORDS_PER_OWNER]}
OWNERS=${2:-100000}
RECORDS=${3:-16}
if ! [ "$OWNERS" -ge 1 ] 2>/dev/null; then
  echo "OWNERS must be a positive integer" >&2
  exit 2
fi
# Above 254 the last octet repeats, and engines differ on duplicate records.
if ! [ "$RECORDS" -ge 1 ] 2>/dev/null || [ "$RECORDS" -gt 254 ]; then
  echo "RECORDS_PER_OWNER must be between 1 and 254" >&2
  exit 2
fi
mkdir -p "$W"

if [ -s "$W/db.rrset.bench.test" ] && [ -s "$W/queries-auth-rrset.txt" ]; then
  echo "존과 질의 목록이 이미 있습니다: $W"
  exit 0
fi

{
  echo '$TTL 3600'
  echo '@ IN SOA ns1.bench.test. hostmaster.bench.test. 1 3600 600 86400 300'
  echo '@ IN NS ns1.bench.test.'
  echo 'ns1 IN A 127.0.0.1'
  # The answer check expects 192.0.2.x, and engines order an RRset differently.
  awk -v n="$OWNERS" -v r="$RECORDS" 'BEGIN {
    for (i = 0; i < n; i++) {
      for (j = 0; j < r; j++) {
        printf "h%06d IN A 192.0.2.%d\n", i, ((i + j) % 254) + 1
      }
    }
  }'
} > "$W/db.rrset.bench.test"

awk -v n="$OWNERS" 'BEGIN {
  for (i = 0; i < n; i++) printf "h%06d.bench.test. A\n", i
}' > "$W/queries-auth-rrset.txt"

printf 'zone=%s owners=%s records_per_owner=%s queries=%s\n' \
  "$W/db.rrset.bench.test" "$OWNERS" "$RECORDS" "$(wc -l < "$W/queries-auth-rrset.txt")"
