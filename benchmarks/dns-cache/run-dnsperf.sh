#!/bin/sh
set -eu

port=${1:?"usage: run-dnsperf.sh PORT [QUERY_FILE] [SECONDS] [RUNS]"}
queries=${2:-/home/ubuntu/onetdns-bench/queries.txt}
seconds=${3:-10}
runs=${4:-5}
server=${DNSPERF_SERVER:-127.0.0.1}
# A taskset list, such as 1,3,5,7.
cpu=${DNSPERF_CPU:-1}
# Raise these until QPS stops rising, or the generator is what gets measured.
clients=${DNSPERF_CLIENTS:-1}
threads=${DNSPERF_THREADS:-1}
outstanding=${DNSPERF_OUTSTANDING:-100}
# Real clients send EDNS; dnsperf does not unless told to.
edns=""
if [ "${DNSPERF_EDNS:-0}" = "1" ]; then
  edns="-e"
fi

results=$(mktemp)
sorted="${results}.sorted"
trap 'rm -f "$results" "$sorted"' EXIT HUP INT TERM

# dnsperf reports QPS even when every query fails, so check one answer first.
expect_rcode=${EXPECT_RCODE:-NOERROR}
expect_answer=${EXPECT_ANSWER:-1}
probe_name=$(awk 'NR==1{print $1}' "$queries")
probe_type=$(awk 'NR==1{print ($2 == "" ? "A" : $2)}' "$queries")
probe_edns="+noedns"
if [ "${DNSPERF_EDNS:-0}" = "1" ]; then
  probe_edns="+edns=0"
fi
probe=$(dig $probe_edns +time=3 +tries=1 "@$server" -p "$port" "$probe_name" "$probe_type" 2>/dev/null || true)
if ! printf '%s\n' "$probe" | grep -q "status: $expect_rcode"; then
    printf '정답 확인 실패: %s %s 가 %s가 아니다 — 이 엔진의 수치는 무효다\n' \
        "$probe_name" "$probe_type" "$expect_rcode" >&2
    exit 1
fi
if [ "$expect_answer" = 1 ] && ! printf '%s\n' "$probe" | grep -q '^;; ANSWER SECTION'; then
    printf '정답 확인 실패: %s 에 답 레코드가 없다 — 이 엔진의 수치는 무효다\n' \
        "$probe_name" >&2
    exit 1
fi

taskset -c "$cpu" dnsperf $edns \
    -s "$server" -p "$port" -d "$queries" \
    -q "$outstanding" -c "$clients" -T "$threads" -l 2 \
    >/dev/null

i=1
while [ "$i" -le "$runs" ]; do
    output=$(taskset -c "$cpu" dnsperf $edns \
        -s "$server" -p "$port" -d "$queries" \
        -q "$outstanding" -c "$clients" -T "$threads" -l "$seconds")
    printf '%s\n' "$output"
    printf '%s\n' "$output" | awk '
        /Queries per second:/ { qps = $4 }
        /Average Latency \(s\):/ { latency = $4 }
        /Queries lost:/ { lost = $3 }
        END {
            if (qps == "" || latency == "") exit 1
            printf "%.6f %.9f %d\n", qps, latency, (lost == "" ? 0 : lost)
        }
    ' >>"$results"
    i=$((i + 1))
done

sort -n -k1,1 "$results" >"$sorted"
median_qps=$(awk '
    { value[NR] = $1 }
    END {
        if (NR % 2) print value[(NR + 1) / 2]
        else print (value[NR / 2] + value[NR / 2 + 1]) / 2
    }
' "$sorted")
sort -n -k2,2 "$results" >"$sorted"
median_latency_ms=$(awk '
    { value[NR] = $2 * 1000 }
    END {
        if (NR % 2) print value[(NR + 1) / 2]
        else print (value[NR / 2] + value[NR / 2 + 1]) / 2
    }
' "$sorted")

max_lost=$(awk '{ if ($3 > m) m = $3 } END { print m + 0 }' "$results")

printf 'median_qps=%s median_latency_ms=%s max_lost=%s\n' \
    "$median_qps" "$median_latency_ms" "$max_lost"
if [ "$max_lost" -gt 0 ]; then
    printf '유실이 있는 회차가 있다(최대 %s) — 처리량 비교에 쓰기 전에 원인을 확인하라\n' \
        "$max_lost" >&2
fi
