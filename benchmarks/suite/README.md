# 종합 벤치

OnetDNS와 경쟁 DNS 서버를 같은 조건에서 경로, 전송, 코어 수, 부하, 네트워크 상태를 바꿔 가며 잰다.
모든 구간(leg)을 엔진 순서를 바꿔 가며 여러 라운드 재고, 라운드 사이의 범위가 겹치지 않을 때만
차이로 판정한다. 다른 `benchmarks/` 디렉터리는 한 축을 깊게 잰 기록이고, 이 디렉터리는 그 축들을 한
하네스로 묶는다.

## 방법

### 시나리오

각 시나리오는 이웃 시나리오와 조건 하나만 다르다. 그래서 두 시나리오의 차이는 원인이 하나다.

| 시나리오 | 조건 | 보려는 것 |
|---|---|---|
| `idle` | 기본 설정, 부하 없음 | 아무 일도 하지 않을 때의 메모리 |
| `idle-list` | 기본 설정, 차단 규칙 100만 개 | 큰 목록을 읽고 차단을 시작하기까지 걸리는 시간과 그때의 메모리 |
| `rest` | TCP·DoT·DoH·DoQ·DoH3 연결 1,000개씩 두 차례, 한 번 묻고 쉰다 | 쉬는 연결 하나가 붙잡는 메모리 |
| `hit` | 캐시 적중, UDP, 1코어와 4코어, 최대 부하 | 가장 짧은 경로의 처리량과 질의당 CPU 시간, 코어 확장성 |
| `hit-defaults` | 캐시 적중, 각 엔진의 기본 설정 | 질의 기록처럼 기본으로 켜진 기능이 적중마다 더하는 비용 |
| `hit-latency` | 캐시 적중, 100·1,000·10,000 qps | 가정, 사무실, 붐비는 공용 리졸버 부하에서의 지연 |
| `hit-cookie` | 캐시 적중, 모든 질의에 DNS 쿠키 | BIND와 dig가 기본으로 보내는 쿠키에 답하는 비용 |
| `hit-stream` | 캐시 적중, TCP·DoT·DoH·DoQ·DoH3, 연결 유지 | 전송 계층이 질의마다 더하는 비용 |
| `hit-padded` | 캐시 적중, DoT·DoH·DoQ·DoH3, 모든 질의를 128바이트로 패딩 | 패딩한 질의에 468바이트의 배수로 채운 답을 보내는 비용 |
| `hit-newconn` | 캐시 적중, TCP·DoT·DoH·DoQ·DoH3, 질의마다 새 연결 | 연결 수립과 TLS 핸드셰이크 비용 |
| `miss` | 매번 처음 보는 이름, upstream 왕복 0 ms | 포워딩 경로 자체의 비용 |
| `miss-rtt` | 같은 이름 집합, upstream 왕복 20 ms, 1,000·10,000 qps | 대기 중인 질의가 많을 때의 지연과 메모리 |
| `miss-loss` | upstream 왕복 20 ms, 교환의 1% 유실 | 재전송 정책이 꼬리 지연에 주는 영향 |
| `miss-dot`, `miss-doh`, `miss-doq`, `miss-doh3` | `miss-rtt`와 같고, upstream에 DoT·DoH·DoQ·DoH3로 묻는다 | 암호화 upstream이 대기 중인 질의의 지연과 처리량에 주는 영향 |
| `block` | 차단 목록 10만 규칙, 목록 안의 이름만 질의 | 질의당 필터 비용 |
| `block-1m` | 차단 목록 100만 규칙 | 목록 크기가 질의당 비용과 메모리에 주는 영향 |
| `mix` | 현실형 혼합, upstream 왕복 20 ms, 100·1,000·10,000 qps | 실제 트래픽에 가까운 조건의 지연 |
| `mix-max` | 현실형 혼합, upstream 왕복 0 ms, 1코어와 4코어, 최대 부하 | 같은 혼합의 처리량. upstream이 멀면 폐루프가 붙잡아 둔 미스의 대기 시간이 처리량을 정하므로 upstream을 가까이 둔다 |
| `mix-defaults` | 현실형 혼합, 각 엔진의 기본 설정 | 사용자가 설정을 바꾸지 않았을 때 받는 성능 |
| `recurse` | 루트·TLD·리프 3계층 재귀, 처음 보는 이름 | 재귀 해석 경로의 비용 |
| `recurse-rtt` | 같은 계층, 계층마다 왕복 20 ms | 해석 하나에 필요한 왕복 횟수 |
| `validate` | 서명된 3계층, DNSSEC 검증 | 검증 비용 |

엔진이 지원하지 않는 조건은 건너뛴다. dnsmasq와 PowerDNS Recursor는 DoT·DoH를 받지 않는다. DoQ와
DoH3로 받는 구간은 하네스가 두 전송을 여는 방법을 아는 OnetDNS만 재고, 다른 구간에서는 OnetDNS도
다른 엔진과 같은 리스너만 연다. 재귀 시나리오는 하네스가 시험용 루트를 지정하는 방법을 아는 OnetDNS,
Unbound, BIND, PowerDNS Recursor, Knot Resolver, Numa만 재고, 검증 시나리오는 그중 시험용 신뢰 앵커까지
받는 앞의 다섯만 잰다. 암호화 upstream 시나리오는 하네스가 upstream 인증서를 믿게 하는 방법을 아는
OnetDNS만 잰다.

### 같은 조건

모든 엔진에 같은 리스너, 같은 upstream, 같은 코어, 같은 차단 목록을 준다. 부하 발생기 하나가 여러
클라이언트를 대신하므로 클라이언트별 속도 제한과 연결 수 제한은 모두 끈다. 기본 설정으로 재는
`idle`, `idle-list`, `hit-defaults`, `mix-defaults`를 뺀 나머지에서는 다음도 맞춘다.

- 캐시: 현실형 혼합이 물을 수 있는 이름과 타입 전부(330만 개)를 담는 크기. 바이트로 크기를 정하는
  엔진에는 항목당 512바이트를 준다. 그래도 퇴거가 일어났다면 `hit` 구간의 upstream CPU 시간에 드러난다.
- 질의 로그와 통계: 끈다.
- 동시 upstream 질의 수: 10,000 이상. 구간이 붙잡아 둘 수 있는 질의보다 많다.

기본 설정으로 재는 세 시나리오는 이 셋을 각 엔진의 기본값에 맡긴다.

### 현실형 혼합

| 항목 | 값 | 근거 |
|---|---|---|
| 이름 인기도 | Zipf, 지수 0.91, 이름 100만 개 | 고전 측정 약 0.91, 최대우도 적합 0.98([Wang 2013](https://pmc.ncbi.nlm.nih.gov/articles/PMC3874940/)), 2차 도메인 1.11([Jung 2002](http://nms.lcs.mit.edu/papers/dns-ton2002.pdf)) |
| 질의 타입 | A 53%, AAAA 26%, HTTPS 21% | 조회 한 번에 A는 늘, AAAA는 단말의 48%, HTTPS는 39%가 함께 묻는다([APNIC 2026](https://blog.apnic.net/2026/09/04/what-part-of-no-is-so-hard-for-the-dns-understand/)) |
| 없는 이름(NXDOMAIN) | 13.5% | 해석되지 않는 질의 13.5%([Yang, ATC 2020](https://www.usenix.org/system/files/atc20-yang.pdf)) |
| 차단되는 이름 | 15% | 가정 네트워크 보고치 5~30%의 가운데. 학술 측정은 찾지 못했다 |

이름의 절반에는 AAAA가, 다섯에 하나에는 HTTPS 레코드가 있어서 NODATA 응답도 섞인다. 측정 전에 같은
분포에서 다른 시드로 뽑은 50만 질의로, 지연을 걸지 않은 채 캐시를 채운다.

### 환경

하네스는 비특권 사용자 네임스페이스 안에서 돈다. 호스트의 네트워크와 파일 시스템은 바꾸지 않는다.

- 네트워크: 엔진과 부하 발생기는 한 네트워크 네임스페이스의 루프백에서 만나고, 루프백에는 큐가 없다.
  upstream과 재귀 계층은 다른 네임스페이스에 있고, 두 네임스페이스는 veth 한 쌍으로 이어진다. 주소는
  벤치마크용으로 예약된 198.18.0.0/15([RFC 2544](https://www.rfc-editor.org/rfc/rfc2544))에서
  쓴다. 엔진 쪽은 198.18.0.1, 루트는 198.18.1.1, TLD는 198.18.2.1, 리프는 198.18.3.1,
  upstream은 198.18.4.1이다.
- 지연과 유실: 필요한 시나리오에서만 엔진 쪽 veth에 `tc netem`을 건다. 그래서 지연과 유실은 질의
  방향에만 걸리고, 왕복 시간은 설정한 지연과 같으며, 유실률은 교환 단위다. 루프백에 qdisc를 걸어
  upstream 주소만 골라 내는 방식은 쓰지 않는다. 그러면 엔진의 모든 응답이 qdisc 잠금 하나를 두고
  다투어, 4코어 엔진이 1코어보다 느려진다.
- CPU: 커널이 알려 주는 물리 코어 단위로 나눈다. 앞의 코어에서 두 CPU 이상을 upstream과 하네스가,
  다음 코어들을 엔진이, 나머지를 부하 발생기가 쓴다. 엔진에는 시나리오의 코어 수만큼 CPU를 주므로,
  1코어 구간에서는 그 CPU의 하이퍼스레드 짝이 쉰다. 어느 물리 코어도 두 용도가 나눠 쓰지 않는다.
  코어가 모자란 호스트에서는 첫 코어를 upstream과 부하 발생기가 함께 쓰고, 나머지를 엔진에 준다. 이때
  부하 발생기는 `SCHED_IDLE`로 돌아서 upstream이 늘 먼저 돈다. 줄 수 있는 것보다 많은 코어를 쓰는
  구간은 건너뛴다.
- 패키지: `--root`로 준 디렉터리를 마운트 네임스페이스 안에서 `/` 위에 overlay로 얹는다.
  `dpkg -x`로 풀기만 한 패키지가 설치된 것처럼 라이브러리와 데이터를 찾는다.
- upstream과 재귀 계층은 OnetDNS 권한 서버가 맡는다. 비교 대상과 무관하게 같은 바이너리를 쓰고, 작업
  디렉터리에 복사한 파일로 실행한다. 엔진과 같은 파일로 실행하면 그 엔진만 코드 페이지를 upstream과
  나눠 써서 엔진끼리 조건이 달라진다.
- upstream은 UDP·TCP 53번 외에 DoT·DoQ 853번과 DoH·DoH3 443번에서도 답하고, 엔진의 리스너와 같은
  인증서를 쓴다. OnetDNS 엔진은 `SSL_CERT_FILE`로 받은 이 인증서를 시스템 루트 인증서 대신 믿는다.

### 부하 발생기

UDP, DoQ, DoH3 구간은 `tools/dnsload`가 보낸다. dnsperf의 스레드는 응답이 올 때까지 소켓에서
잠들기 때문에, 같은 호스트의 엔진은 응답을 보낼 때마다 그 스레드를 깨우는 CPU 시간까지 쓴다. 이
비용은 부하 발생기 설정에 따라 엔진의 질의당 CPU 시간을 몇 배까지 바꾼다. dnsload의 스레드는 소켓을
직접 폴링하므로 엔진은 응답을 소켓에 넣는 비용만 낸다.

- 출발 포트 64개에서 보내고, DoQ와 DoH3는 포트마다 연결을 하나씩 연다. SO_REUSEPORT 소켓이 넷인
  엔진에서 질의를 하나도 못 받는 소켓이 생길 확률은 천만분의 일보다 작다.
- 폐루프에서는 질의 128개를 붙잡아 두고, 응답이 오면 그 응답이 온 포트로 다음 질의를 보낸다. 포트마다
  붙잡아 둔 수가 일정하므로, 여러 클라이언트가 각자 답을 기다리는 모습과 같다. 128은 4코어가 쉬지
  않을 만큼 많고, 소켓 하나로 모두 받는 엔진의 기본 수신 버퍼(작은 데이터그램 약 220개)보다 적다.
- 스레드는 최대 부하에서 엔진 코어 하나에 둘, 고정 속도에서 하나다. DoQ와 DoH3는 부하 발생기도
  암호화하느라 스레드 하나가 보내는 양이 적으므로, 최대 부하에서 부하 발생기 CPU를 모두 쓴다.
- 질의마다 새 연결을 여는 구간에서는 포트마다 질의 하나만 붙잡아 둔다.

TCP·DoT·DoH 구간은 dnsload가 다루지 않으므로 dnsperf가 보낸다. dnsperf 스레드 하나가 보내는 양은
훨씬 적어서, 이 구간은 부하 발생기 CPU를 모두 쓴다. 이 구간의 질의당 CPU 시간에는 dnsperf 스레드를
깨우는 비용이 들어 있다. 모든 엔진에 같으므로 엔진끼리는 비교할 수 있지만, dnsload가 보낸 구간과는
비교하지 않는다.

`hit-newconn`의 TCP·DoT·DoH에서는 dnsperf가 연결을 다시 여는 속도가 처리량과 지연을 정한다. 연결 하나로
차례로 물어도 질의마다 약 100 ms가 걸린다. 이 구간에서는 질의당 CPU 시간만 비교한다.

dnsperf는 소켓에 `TCP_NODELAY`를 켜지 않는다. DoH에서 `WINDOW_UPDATE`를 보낸 직후의 질의는 Nagle
알고리즘 때문에 엔진의 지연 ACK(40 ms)를 기다린다. 그래서 DoH의 p99.9에는 엔진과 무관하게 이 기다림이
나오고, 답이 커서 `WINDOW_UPDATE`가 잦은 `hit-padded`에서는 p99에도 나온다.

### 지표

| 지표 | 뜻 |
|---|---|
| qps | 부하 발생기가 받은 응답 수를 질의를 보낸 시간으로 나눈 값 |
| CPU µs/질의 | 엔진 프로세스 전체(자식 포함)가 쓴 CPU 시간을 응답 수로 나눈 값 |
| CPU 사용 | 질의를 보낸 시간 동안 엔진에 준 코어 중 실제로 쓴 비율 |
| p50, p99, p99.9 | 부하 발생기 지연 히스토그램에서 그 순위가 들어간 구간의 상한 |
| upstream µs/질의 | 같은 시간 upstream과 재귀 계층이 쓴 CPU 시간. 캐시를 잘 쓸수록 작다 |
| RSS, 최대 RSS | 엔진 프로세스 전체의 상주 메모리와 최대 상주 메모리 |
| 준비 s | 시작부터 기대한 답을 처음 줄 때까지. 목록이 있으면 차단이 시작될 때까지 |
| 바이트/연결 | 연결 1,000개가 이미 쉬고 있는 엔진에 1,000개를 더 열었을 때 늘어난 상주 메모리(`RssAnon`)를 1,000으로 나눈 값. 커널의 소켓 메모리는 들어 있지 않다 |

표의 값은 라운드 중앙값이고, 구간이 보려는 지표 옆 괄호는 라운드 사이의 범위다. 기대와 다른 응답
코드(예: 차단해야 할 이름에 SERVFAIL), 잃은 질의, 보낸 질의와 맞지 않는 응답(ID가 틀렸거나 이미
포기한 질의에 늦게 온 응답)은 비고에 비율로 적는다. 예열이 목록을 다 보내지 못했거나 netem 큐가
넘친 구간도 비고에 적는다. UDP 수신 버퍼가 차서 커널이 버린 데이터그램은 엔진 쪽(엔진과 부하 발생기가
함께 쓰는 네임스페이스)과 upstream 쪽으로 나눠 그 수를 적는다.

## 재현

### 엔진 준비

엔진은 설치하지 않고 한 디렉터리에 푼다. 아래는 Debian 13 기준이다.

```sh
R=$HOME/bench-engines
mkdir -p "$R" && cd "$R"
apt-get download unbound dnsmasq-base bind9 pdns-recursor knot-resolver  # 의존 패키지도 함께
for deb in *.deb; do dpkg -x "$deb" "$R/root"; done
```

빠진 의존 패키지는 `apt-get -s install unbound dnsmasq-base bind9 pdns-recursor knot-resolver`가
알려 준다. 나머지는 각 배포처의 리눅스 x86-64 배포물을 받는다.

| 엔진 | 배포물 |
|---|---|
| AdGuard Home | `AdGuardHome_linux_amd64.tar.gz` (GitHub AdguardTeam/AdGuardHome) |
| CoreDNS | `coredns_*_linux_amd64.tgz` (GitHub coredns/coredns) |
| Blocky | `blocky_*_Linux_x86_64.tar.gz` (GitHub 0xERR0R/blocky) |
| Numa | `numa-linux-x86_64.tar.gz` (GitHub razvandimescu/numa) |
| TelltaleDNS | `telltale-x86_64-linux` (GitHub paimonsoror/telltaledns) |
| Technitium | `DnsServerPortable.tar.gz` (download.technitium.com)와 ASP.NET Core 런타임 10 |

Technitium은 `DOTNET_ROOT`가 가리키는 런타임으로 `DnsServerApp.dll`을 실행한다.

부하 발생기와, 검증 시나리오가 쓰는 서명 도구를 빌드한다.

```sh
cargo build --release --manifest-path tools/dnsload/Cargo.toml
cargo build --release -p onetdns-dnssec --example dnssec_bench_fixtures
```

하네스는 Python 3.12 이상과 `ip`·`tc`(iproute2), `unshare`·`taskset`(util-linux), dnsperf,
openssl을 쓴다. 지연과 유실 시나리오에는 커널의 `sch_netem` 모듈이 필요하다.

### 실행

```sh
cd benchmarks/suite
python3 suite.py \
  --engine onetdns=/path/to/OnetDNS \
  --engine unbound=/usr/sbin/unbound --engine bind=/usr/sbin/named \
  --engine pdns-recursor=/usr/sbin/pdns_recursor --engine knot-resolver=/usr/sbin/kresd \
  --engine dnsmasq=/usr/sbin/dnsmasq --engine coredns=$R/coredns \
  --engine adguardhome=$R/AdGuardHome/AdGuardHome --engine blocky=$R/blocky \
  --engine numa=$R/numa --engine telltale=$R/telltale-x86_64-linux \
  --engine technitium=$R/technitium/DnsServerApp.dll \
  --root $R/root --dnssec-fixtures /path/to/dnssec_bench_fixtures
python3 report.py ~/onetdns-suite/results/*.jsonl
```

dnsload를 다른 곳에 빌드했다면 `--dnsload`로 경로를 준다. `--list`는 실행할 구간만 보여 준다.
결과는 `~/onetdns-suite/results/`에 구간마다 JSON 한 줄씩 쌓인다. 같은 `--results` 파일로 다시
실행하면 성공한 구간은 건너뛰고 실패한 구간만 다시 잰다. 엔진 12개를 4라운드 돌리면 여러 시간이
걸린다. `report.py`는 결과 파일에서 시나리오가 속한 절마다 부하 종류별 표를 만든다.

### 릴리스 대조

같은 엔진의 두 빌드를 `KIND@LABEL`로 구별해 넣고, 보고서의 기준을 이전 빌드로 둔다.

```sh
python3 suite.py --engine onetdns@0.2.0=/path/to/old --engine onetdns@candidate=/path/to/new
python3 report.py RESULTS.jsonl --base 0.2.0
```

공개 빌드는 PGO로 만든다. 후보도 릴리스 워크플로가 만든 산출물로 재야 공정하다.

## 한계

- upstream과 부하 발생기가 코어를 함께 쓰는 호스트에서는 그 코어가 최대 부하의 처리량을 정할 수 있다.
  표에 †가 붙은 구간이 그렇다. 이런 구간은 질의당 CPU로 비교한다.
- 하네스는 아직 OnetDNS로만 돌려 보았다. 경쟁 엔진의 어댑터(`engines.py`)는 그 엔진을 받아 돌려 보기
  전까지 설정이 맞는지 확인되지 않았다.
- 미러 네트워킹 모드의 WSL2는 UDP 소켓의 bind를 가로채서 한 번에 약 11 ms를 쓴다. 질의마다 소켓을
  bind하는 엔진의 재귀와 포워딩 수치는 그런 호스트에서 엔진이 아니라 호스트에 묶인다. 결과의 호스트
  줄에 잰 값이 있다.
- WSL2의 vCPU는 호스트의 P코어와 E코어 사이를 옮겨 다닌다. 고정한 CPU 번호가 같은 물리 코어를
  뜻하지 않으므로, 라운드 반복이 이 잡음을 흡수해야 한다.
- 노트북 호스트는 바쁜 코어가 늘수록 모든 코어의 클럭을 낮춘다. 폴링하는 부하 발생기 스레드도 바쁜
  코어이므로, 같은 코어 수의 구간은 엔진과 무관하게 같은 수의 스레드를 쓴다.
- `/proc`는 CPU 시간을 10 ms 단위로 센다. CPU 시간이 0.5초 미만인 구간은 질의당 CPU 값을 표에서 뺀다.
- 레코드 TTL은 300초라서 한 구간 안에서는 만료되지 않는다. 만료와 prefetch는 재지 않는다.
