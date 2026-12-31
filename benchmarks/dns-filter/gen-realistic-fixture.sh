#!/bin/sh
# usage: sh gen-realistic-fixture.sh WORKDIR [RULES=100000] [QUERIES=20000]
set -eu
W=${1:?workdir}
RULES=${2:-100000}
QUERIES=${3:-20000}
mkdir -p "$W"

awk -v n="$((RULES * 2))" 'BEGIN {
    srand(11);
    split("com net org io ru cn info biz top xyz", tld, " ");
    split("ads ad track tracker analytics stat stats metrics pixel beacon cdn img static log event collect sync rtb bid px t a", sub_, " ");
    ndom = int(n / 8) + 1;
    for (d = 0; d < ndom; d++) {
        len = 5 + int(rand() * 9); lab = "";
        for (j = 0; j < len; j++) lab = lab sprintf("%c", 97 + int(rand() * 26));
        dom[d] = lab "." tld[1 + int(rand() * 10)];
    }
    for (i = 0; i < n; i++) {
        d = int(rand() * ndom); r = rand();
        if (r < 0.25) name = dom[d];
        else if (r < 0.85) name = sub_[1 + int(rand() * 22)] "." dom[d];
        else name = sub_[1 + int(rand() * 22)] "." sub_[1 + int(rand() * 22)] "." dom[d];
        print name;
    }
}' | sort -u | head -n "$RULES" > "$W/names.txt"

have=$(wc -l < "$W/names.txt")
if [ "$have" -lt "$RULES" ]; then
    echo "고유 이름이 $have 개뿐이다 — 생성 배수를 늘려라" >&2
    exit 1
fi

awk '{ printf "||%s^\n", $0 }' "$W/names.txt" > "$W/blocklist.txt"
# Only listed names, so the harness's answer check proves the block.
awk -v q="$QUERIES" 'BEGIN { srand(13) } { all[NR] = $0 } END {
    for (i = 0; i < q; i++) printf "%s A\n", all[1 + int(rand() * NR)];
}' "$W/names.txt" > "$W/blocked-queries.txt"
rm -f "$W/names.txt"

echo "rules=$(wc -l < "$W/blocklist.txt") queries=$(wc -l < "$W/blocked-queries.txt")"
