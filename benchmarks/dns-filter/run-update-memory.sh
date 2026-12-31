#!/bin/sh
# usage: unshare -rn sh run-update-memory.sh BIN [RULES=200000]
set -eu
BIN=${1:?usage: run-update-memory.sh BIN [RULES]}
RULES=${2:-200000}
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT

mkdir -p "$W/www"
# Names that share only a suffix collapse the automaton; random ones share nothing.
gen_list() {
    awk -v n="$1" -v seed="$2" 'BEGIN {
        srand(seed);
        split("com net org io ru cn info biz top xyz", tld, " ");
        ntld = 10;
        split("ads ad track tracker analytics stat stats metrics pixel beacon cdn img static log event collect sync rtb bid px t a", sub_, " ");
        nsub = 22;
        ndom = int(n / 4) + 1;
        for (d = 0; d < ndom; d++) {
            len = 5 + int(rand() * 9);
            lab = "";
            for (j = 0; j < len; j++) lab = lab sprintf("%c", 97 + int(rand() * 26));
            dom[d] = lab "." tld[1 + int(rand() * ntld)];
        }
        emitted = 0;
        while (emitted < n) {
            d = int(rand() * ndom);
            r = rand();
            if (r < 0.25) name = dom[d];
            else if (r < 0.85) name = sub_[1 + int(rand() * nsub)] "." dom[d];
            else name = sub_[1 + int(rand() * nsub)] "." sub_[1 + int(rand() * nsub)] "." dom[d];
            printf "||%s^\n", name;
            emitted++;
        }
    }'
}
gen_list "$RULES" 1 >"$W/www/list.txt"
gen_list "$RULES" 2 >"$W/www/list2.txt"

ip link set lo up
ip link add dummy0 type dummy 2>/dev/null || true
ip addr add 1.2.3.4/32 dev dummy0
ip link set dummy0 up

(cd "$W/www" && python3 -m http.server 18080 --bind 1.2.3.4 >/dev/null 2>&1) &
HTTP=$!
trap 'kill -KILL $HTTP 2>/dev/null || true; rm -rf "$W"' EXIT
sleep 1

cat >"$W/onetdns.toml" <<EOS
mode = "personal"
backend = "forward"
listen = ["127.0.0.1:15999"]
upstreams = ["1.1.1.1"]
workers = 1
do_udp = true
do_tcp = false
cache_enabled = true
cache_size = 1000
blocklist_urls = ["http://1.2.3.4:18080/list.txt"]
list_refresh_secs = 3
EOS

wait_for() {
    log=$1
    pat=$2
    want=$3
    i=0
    while [ "$i" -lt 400 ]; do
        [ -d "/proc/$PID" ] || return 1
        seen=$(grep -c "$pat" "$log" 2>/dev/null) || seen=0
        if [ "${seen:-0}" -ge "$want" ]; then
            return 0
        fi
        i=$((i + 1))
        sleep 0.1
    done
    return 1
}

peak() { awk '/^VmHWM:/{print $2}' "/proc/$PID/status" 2>/dev/null; }
rss() { awk '/^VmRSS:/{print $2}' "/proc/$PID/status" 2>/dev/null; }

"$BIN" run --config "$W/onetdns.toml" --no-web --no-supervisor >"$W/a.log" 2>&1 &
PID=$!
wait_for "$W/a.log" "filter.subscription_applied" 1 || echo "warn: 1차 로드를 확인하지 못했습니다" >&2
sleep 1
echo "first   peak_rss_kib=$(peak) settled_rss_kib=$(rss) $(grep 'filter.subscription_applied' "$W/a.log" | grep -o 'block=[0-9]*' | tail -1)"

cp "$W/www/list2.txt" "$W/www/list.txt"
wait_for "$W/a.log" "filter.subscription_applied" 2 || echo "warn: 갱신 로드를 확인하지 못했습니다" >&2
sleep 1
echo "update  peak_rss_kib=$(peak) settled_rss_kib=$(rss)"
kill -KILL "$PID" 2>/dev/null || true
sleep 1

# With the origin down, the restart loads only the cache.
kill -KILL "$HTTP" 2>/dev/null || true
sed 's/^list_refresh_secs = .*/list_refresh_secs = 86400/' "$W/onetdns.toml" >"$W/restart.toml"

"$BIN" run --config "$W/restart.toml" --no-web --no-supervisor >"$W/b.log" 2>&1 &
PID=$!
wait_for "$W/b.log" "filter.lists_loaded\|filter.cache_loaded\|filter.cache_applied" 1 || echo "warn: 재시작 로드를 확인하지 못했습니다" >&2
sleep 2
echo "restart peak_rss_kib=$(peak) settled_rss_kib=$(rss)"
kill -KILL "$PID" 2>/dev/null || true
