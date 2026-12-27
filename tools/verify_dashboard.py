#!/usr/bin/env python3
"""Static regression checks for the embedded OnetDNS dashboard.

The checks cover JavaScript syntax, duplicate declarations, complete ko/en/ja/zh
coverage for static and dynamic user-facing copy, terminology regressions, and
critical state-synchronization hooks. Only Python's standard library and Node.js
are required.
"""
from __future__ import annotations

import html.parser
import json
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DASHBOARD = ROOT / "crates/onetdns-control/dashboard"
LANGUAGES = ("en", "ja", "ko", "zh")
# One `"key": "value",` per line, so a key written twice is seen instead of silently overriding.
ENTRY = re.compile(r'  ("(?:[^"\\]|\\.)*"): "(?:[^"\\]|\\.)*",')
KOREAN = re.compile(r"[가-힣]")
# "업스트림" is deliberately absent. The config key is `upstream_urls`, so a reader
# who sees "상류" or "상위 서버" cannot connect the screen to the setting they wrote.
# This list only holds terms that have a Korean word the reader already knows.
BANNED_KO = re.compile(
    r"세" r"대 교체|재로드|롤백|리빌드|폴백|프리페치|스테일|핫리로드|"
    r"리스너|업스트림 리졸버|포워딩 대상|zone CRUD|dry explain",
    re.I,
)
BANNED_EN = re.compile(r"server generation|listener generation|hot[- ]?reload", re.I)
BANNED_JA = re.compile(r"サーバー世代|リスナー世代|ロールバック|ホットリロード|アップストリーム")


class VisibleTextParser(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hidden_depth = 0
        self.values: list[str] = []
        self.ids: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in {"script", "style"}:
            self.hidden_depth += 1
        for key, value in attrs:
            if key == "id" and value:
                self.ids.append(value)
            if key in {"placeholder", "title", "aria-label"} and value:
                self._record(value)

    def handle_endtag(self, tag: str) -> None:
        if tag in {"script", "style"} and self.hidden_depth:
            self.hidden_depth -= 1

    def handle_data(self, data: str) -> None:
        if not self.hidden_depth:
            self._record(data)

    def _record(self, value: str) -> None:
        value = " ".join(value.split())
        if value and KOREAN.search(value) and "{{" not in value:
            self.values.append(value)


def fail(message: str) -> None:
    print(f"ERROR: {message}", file=sys.stderr)
    raise SystemExit(1)


def scan_js_string_literals(source: str) -> list[str]:
    """Return Korean JS string/template literal bodies, skipping comments."""
    values: list[str] = []
    i = 0
    while i < len(source):
        if source.startswith("//", i):
            end = source.find("\n", i + 2)
            i = len(source) if end < 0 else end + 1
            continue
        if source.startswith("/*", i):
            end = source.find("*/", i + 2)
            i = len(source) if end < 0 else end + 2
            continue
        quote = source[i]
        if quote not in "'\"`":
            i += 1
            continue
        j = i + 1
        buf: list[str] = []
        while j < len(source):
            ch = source[j]
            if ch == "\\" and j + 1 < len(source):
                buf.extend(source[j : j + 2])
                j += 2
                continue
            if ch == quote:
                break
            buf.append(ch)
            j += 1
        literal = "".join(buf)
        if KOREAN.search(literal):
            values.append(literal)
        i = min(j + 1, len(source))
    return values


def app_files() -> list[Path]:
    """The logic's files, in the order route.rs joins them into /app.js."""
    route = (ROOT / "crates/onetdns-control/src/api/route.rs").read_text(encoding="utf-8")
    joined = re.findall(r'include_str!\("\.\./\.\./dashboard/app/([^"]+)"\)', route)
    app = DASHBOARD / "app"
    listed = Counter(joined)
    written = Counter(path.relative_to(app).as_posix() for path in app.rglob("*.js"))
    if listed != written:
        fail(
            "route.rs must join every file of dashboard/app once: "
            + str(sorted((listed - written) | (written - listed)))
        )
    return [app / name for name in joined]


def run_logic(logic: str, script: str):
    """Run `script`, the body of an async function, after the logic and return its result."""
    with tempfile.TemporaryDirectory(prefix="onetdns-dashboard-") as td:
        path = Path(td) / "run.js"
        path.write_text(
            logic
            + "\n(async () => {\n"
            + script
            + "\n})().then((out) => process.stdout.write(JSON.stringify(out), () => process.exit(0)));\n",
            encoding="utf-8",
        )
        return json.loads(
            subprocess.check_output(["node", str(path)], text=True, encoding="utf-8")
        )


def classes_of(logic: str) -> dict[str, str]:
    return dict(re.findall(r"^class (\w+)[^\n]*\{\n(.*?)^\}", logic, re.S | re.M))


def check_live_chart_buckets_are_time_anchored(logic: str) -> None:
    """Old chart columns must not change while their data does not.

    The per-second samples live in a ring that drops from the front once it is
    full. Bucketing by array index therefore re-averages a sliding window every
    tick: columns wobble even where the data is settled, and the bucket id stops
    advancing once the ring saturates, which also kills the slide animation.
    Anchoring buckets to wall time fixes both. This runs the shipped code twice,
    one second apart inside the same bucket, and requires the settled columns to
    come out identical.
    """
    begin = logic.find("      bs=Math.max(1,Math.round((liveSec/tickSec)/VIS));")
    if begin < 0:
        fail("live chart bucketing not found; the throughput chart cannot be checked")
    end = logic.find("\n    }\n    this._colKey=lastB;", begin)
    if end < 0:
        fail("live chart bucketing not delimited as expected")

    got = run_logic(
        logic,
        """
  function build(qps, qpsBlocked, qpsT, nowMs) {
    const VIS = 58, tickSec = 1, liveSec = 300;
    let cols = [], bs = 1, lastB = 0;
    (function () {
"""
        + logic[begin:end]
        + """
    }).call({ app: { stream: { qps, qpsBlocked, qpsT } } });
    return { cols, bs, lastB };
  }
  const N = 1300, t0 = 1700000000000;
  const qps = [], blocked = [], ts = [];
  for (let i = 0; i < N; i++) { qps.push((i % 17) + 1); blocked.push(i % 3); ts.push(t0 + i * 1000); }
  let prev = null, pairs = 0, moved = 0, advanced = false;
  for (let k = 0; k < 20; k++) {
    const cur = build(qps, blocked, ts, t0 + (N - 1 + k) * 1000);
    if (prev && prev.lastB === cur.lastB) {
      pairs++;
      for (let i = 0; i < cur.cols.length - 1; i++) {
        if (Math.abs(prev.cols[i].q - cur.cols[i].q) > 1e-9) moved++;
      }
    }
    if (prev && cur.lastB > prev.lastB) advanced = true;
    prev = cur;
    qps.shift(); blocked.shift(); ts.shift();
    qps.push((k % 11) + 1); blocked.push(k % 2); ts.push(t0 + (N + k) * 1000);
  }
  return { pairs, moved, advanced };
""",
    )

    if got["pairs"] < 2:
        fail(
            "chart bucket ids never held still across a tick, so this check proved "
            "nothing; the bucket size assumption changed"
        )
    if got["moved"]:
        fail(
            "live chart columns move while their data is settled: "
            f"{got['moved']} older-column values changed across {got['pairs']} "
            "ticks inside one bucket. Anchor the buckets to wall time, not to the "
            "sample array index."
        )
    if not got["advanced"]:
        fail(
            "chart bucket id never advances once the sample ring is full, so the "
            "chart redraws instead of sliding. Derive it from the clock."
        )


def check_chart_curve_stays_in_band(logic: str) -> None:
    """The throughput curve must not spill outside the drawable band.

    `smoothPath` fits Catmull-Rom tangents, which overshoot at local extrema.
    The SVG sets `overflow:hidden`, so an overshoot is not merely cosmetic --
    peaks and valleys get sliced off flat and the chart shows a plateau where
    the data has a spike. A cubic Bezier stays inside the convex hull of its
    control points, so clamping the control-point y is what keeps the whole
    curve in range. This runs the real function on a deliberately spiky series.
    """
    lo, hi = 1.5, 98.5
    # 봉우리와 골이 번갈아만 하면 접선이 0이 되어 부풀지 않는다. 실제로 부푸는 모양은
    # 계단 뒤에 평평한 구간이 오는 것이다 -- 트래픽이 뛰어올라 그 수준을 유지할 때다.
    spiky = [[i * 15.0, lo if (i // 2) % 2 else hi] for i in range(40)]

    span = run_logic(
        logic,
        f"""
  const d = new DashboardView({{}}).smoothPath({json.dumps(spiky)}, {lo}, {hi});
  const ys = d.match(/-?\\d+\\.?\\d*/g).map(Number).filter((_, i) => i % 2 === 1);
  return {{ min: Math.min(...ys), max: Math.max(...ys) }};
""",
    )

    slack = 0.01
    if span["min"] < lo - slack or span["max"] > hi + slack:
        fail(
            "throughput curve leaves the drawable band: y spans "
            f"{span['min']:.2f}..{span['max']:.2f}, allowed {lo}..{hi}. "
            "Clamp the Bezier control points, or the chart clips peaks flat."
        )


def check_chart_axis_labels_are_evenly_spaced(logic: str) -> None:
    """Grid lines are drawn at equal distances, so their labels must step equally.

    The axis maximum used to be the data maximum plus 6% padding, and the labels
    were that value times 1, 2/3, 1/3 and 0, rounded to integers. On an idle
    resolver that printed 4, 3, 1, 0 against four evenly spaced lines: the same
    gap on screen meant 1 in one place and 2 in the next, so the chart could not
    be read off its own axis. This runs the real function over the range a
    resolver actually reports, from an idle link to a saturated one.
    """
    fracs = re.search(r"const yFracs=\[([\d.,]+)\];", logic)
    if not fracs:
        fail("yFracs not found; the throughput axis cannot be checked")
    steps = [float(value) for value in fracs.group(1).split(",")]
    gaps = {round(steps[i] - steps[i + 1], 6) for i in range(len(steps) - 1)}
    if steps[0] != 1 or steps[-1] != 0 or len(gaps) != 1:
        fail(
            "the throughput axis fractions are not an even ladder from 1 to 0: "
            + str(steps)
            + ". Evenly drawn grid lines would carry uneven labels."
        )

    samples = [4, 4.2, 7, 9, 13, 17, 26, 44, 97, 140, 321, 999, 1500, 4800, 23000, 150000]
    rows = run_logic(
        logic,
        f"""
  const view = new DashboardView({{}}), fracs = {json.dumps(steps)};
  return {json.dumps(samples)}.map((v) => {{
    const max = view.niceAxisMax(v, fracs.length - 1);
    return {{ v, max, ticks: fracs.map((f) => Math.round(max * f)) }};
  }});
""",
    )

    for row in rows:
        ticks = row["ticks"]
        gaps = {ticks[i] - ticks[i + 1] for i in range(len(ticks) - 1)}
        if len(gaps) != 1:
            fail(
                "the throughput axis labels for a peak of "
                + str(row["v"])
                + " step unevenly: "
                + str(ticks)
                + ". Grid lines are evenly spaced, so the reader would misread every value."
            )
        if len(set(ticks)) != len(ticks):
            fail(
                "the throughput axis repeats a label for a peak of "
                + str(row["v"])
                + ": "
                + str(ticks)
            )
        if row["max"] < row["v"]:
            fail(
                "the throughput axis tops out at "
                + str(row["max"])
                + ", below the peak of "
                + str(row["v"])
                + ". The curve would be drawn past the top grid line."
            )


def check_setting_boxes_stage_what_they_stand_for(logic: str) -> None:
    """A box of the settings editor stages the value that its text stands for.

    A setting without a default (the schema marks it nullable) has no meaningful empty
    value: an empty Redis host or certificate path makes the server reject the whole
    configuration. The editor stages null for it, which the API turns into removing the
    key. A string setting that has a default keeps the empty string, because there it can
    mean "off" (an empty DHCP local domain turns the option off). Numbers are staged as
    numbers, in lists too: a port list saved as ["443"] is rejected. List titles go with
    the list URLs by position, so a blank line between them counts.
    """
    field = {"group": "general", "units": [], "unit": "", "items": "", "nullable": False}
    schema = [
        {**field, "key": "host", "kind": "string", "nullable": True},
        {**field, "key": "domain", "kind": "string"},
        {**field, "key": "port", "kind": "int"},
        {**field, "key": "period", "kind": "int", "units": [["s", 1], ["m", 60], ["h", 3600]]},
        {**field, "key": "ports", "kind": "array", "items": "int"},
        {**field, "key": "rules", "kind": "array"},
        {**field, "key": "blocklist_titles", "kind": "array"},
    ]
    saved = {"host": "a.lan", "domain": "lan", "port": 6379, "period": 7200, "ports": [], "rules": []}
    not_integer = "정수를 입력하세요"
    cases = [
        ("host", "", {"host": None}, ""),
        ("host", "redis.lan", {"host": "redis.lan"}, ""),
        ("host", "a.lan", {}, ""),
        ("domain", "", {"domain": ""}, ""),
        ("port", "", {"port": None}, ""),
        ("port", "6380", {"port": 6380}, ""),
        ("port", "6379", {}, ""),
        ("port", "63x", {}, not_integer),
        ("period", "3", {"period": 10800}, ""),
        ("ports", "443\n 5443 \n", {"ports": [443, 5443]}, ""),
        ("ports", "443\nabc", {}, not_integer),
        ("rules", "443\n\na\n", {"rules": ["443", "a"]}, ""),
        ("blocklist_titles", "A\n\nC\n", {"blocklist_titles": ["A", "", "C"]}, ""),
    ]
    got = run_logic(
        logic,
        f"""
  const app = {{
    state: {{
      schema: {json.dumps(schema)}, schemaHot: [], schemaConditional: [], lang: 'ko', configStatus: {{}},
      cfgSaved: {json.dumps(saved)}, configDraft: {{}}, typing: {{}}, unitPick: {{}},
    }},
    setState(patch) {{ Object.assign(this.state, typeof patch === 'function' ? patch(this.state) : patch); }},
    language: {{ t: (text) => text, tr: (text) => text }},
    overlays: {{ picker: () => ({{}}) }},
    toasts: {{ show(text) {{ app.said = text; }} }},
  }};
  app.config = new Config(app);
  const settings = new SettingsView(app);
  return {json.dumps([[key, text] for key, text, _, _ in cases])}.map(([key, value]) => {{
    app.said = '';
    Object.assign(app.state, {{ configDraft: {{}}, typing: {{}} }});
    const row = settings.settingRow(app.config.field(key));
    row.onInput({{ target: {{ value }} }});
    if (row.onBlur) row.onBlur({{ target: {{ value }} }});
    return [app.state.configDraft, app.said];
  }});
""",
    )

    wrong = [
        f"{key} = {text!r} staged {staged} and said {said!r}, want {want} and {notice!r}"
        for (key, text, want, notice), [staged, said] in zip(cases, got)
        if (staged, said) != (want, notice)
    ]
    if wrong:
        fail("settings boxes stage the wrong values:\n  " + "\n  ".join(wrong))


def check_an_apply_keeps_later_edits(logic: str) -> None:
    """Applying drops the staged values that were sent and keeps what was staged meanwhile."""
    got = run_logic(
        logic,
        """
  const server = { saved: { port: 1, host: 'a', size: 5 } };
  const app = {
    state: { schema: [], schemaHot: [], schemaConditional: [], lang: 'ko', typing: {}, unitPick: {}, configStatus: {},
      cfgSaved: { ...server.saved }, cfgApplied: {}, configDraft: { port: 2, host: 'b' } },
    setState(patch) { Object.assign(this.state, typeof patch === 'function' ? patch(this.state) : patch); },
    language: { t: (text) => text, tr: (text) => text },
    toasts: { show() {} },
    api: {
      apiGet: (path) => Promise.resolve({ ok: true, body: path.endsWith('status') ? {} : { ...server.saved } }),
      apiSend(path, method, body) {
        if (path === '/v1/config/set') { app.config.stageConfig({ port: 3, size: 6 }); Object.assign(server.saved, body); }
        return Promise.resolve({ ok: true, body: {} });
      },
      errorText: () => '', writeGuard: () => () => true, serialWrite: (_, send) => send(), watchFilterApply() {},
    },
    openView: () => ({ configRead() {} }),
    parts: [],
  };
  app.config = new Config(app);
  await app.config.applyConfigDraft();
  return [app.state.configDraft, app.state.cfgSaved];
""",
    )
    want = [{"port": 3, "size": 6}, {"port": 2, "host": "b", "size": 5}]
    if got != want:
        fail("applying settings lost or kept the wrong staged values: got " + json.dumps(got) + ", want " + json.dumps(want))


def check_cluster_proposals_follow_the_schema(logic: str) -> None:
    """The cluster sync form must type each value by the schema, not by how the text looks.

    A string setting written as digits is still a string, and a list is sent as one; a value of
    the wrong type is refused by the server and the proposal fails.
    """
    schema = [
        {"key": "prefetch", "kind": "bool"},
        {"key": "cache_size", "kind": "int"},
        {"key": "version", "kind": "string"},
        {"key": "ports", "kind": "array", "items": "int"},
        {"key": "bootstrap", "kind": "array", "items": ""},
    ]
    calls = [
        ("prefetch", "true"),
        ("cache_size", "16384"),
        ("cache_size", "abc"),
        ("version", "1"),
        ("ports", "443, 5443"),
        ("bootstrap", "1.1.1.1, 8.8.8.8"),
    ]
    got = run_logic(
        logic,
        f"""
  const sent = [];
  const app = {{
    state: {{ cluster: {{ self: {{ role: 'leader' }} }}, authRole: 'admin', schema: {json.dumps(schema)} }},
    api: {{ apiSend(path, method, body) {{ sent.push(body.patch); return Promise.resolve({{ ok: true, body: {{ index: 1 }} }}); }} }},
    language: {{ t: (text) => text, tr: (text) => text }},
    toasts: {{ show(text, error) {{ if (error) sent.push({{ toast: text }}); }} }},
  }};
  app.config = new Config(app);
  const cluster = new ClusterView(app);
  for (const [cpKey, cpVal] of {json.dumps(calls)}) {{ app.state.forms = {{ cpKey, cpVal }}; cluster.clusterPropose(); }}
  await new Promise((done) => setTimeout(done, 0));
  return sent;
""",
    )

    want = [
        {"prefetch": True},
        {"cache_size": 16384},
        {"toast": "정수를 입력하세요"},
        {"version": "1"},
        {"ports": [443, 5443]},
        {"bootstrap": ["1.1.1.1", "8.8.8.8"]},
    ]
    if got != want:
        fail(
            "the cluster sync form sends the wrong values: got "
            + json.dumps(got, ensure_ascii=False)
            + ", want "
            + json.dumps(want, ensure_ascii=False)
        )


def check_restart_verdict_is_confirmed(logic: str) -> None:
    """Every way of applying settings must confirm whenever the server says it restarts.

    The per-setting classification from /v1/config/schema assumes one setting
    changes under the configuration the page loaded with. The server judges the
    actual change: with clients that have their own upstream servers, a change that
    rebuilds the resolver chain restarts the service, and those routes may have been
    added after the page loaded. So the raw editor asks /v1/config/diff, a settings
    form asks /v1/config/set/diff with the body it is about to send, and applying
    the saved file reads /v1/config/status right before it reloads. This runs the
    shipped handlers against a server verdict that says the change restarts while
    the classification calls the changed setting hot, and checks that the user is
    asked before anything is applied, and is not asked when the verdict is hot.
    It also runs both readers of /v1/config/status, the five-second poll and the
    full reload, and checks that the classification the status carries
    re-partitions the settings, so the restart badges follow the current
    configuration.
    """
    got = run_logic(
        logic,
        """
  function host(server, state) {
    const record = { asked: 0, calls: [] };
    const answer = (otherwise) => (path) => { record.calls.push(path); return Promise.resolve(server[path] || { ok: true, body: otherwise }); };
    const app = {
      state: { forms: { config: 'min_ttl = 120' }, schema: [], schemaHot: ['min_ttl'], schemaConditional: [], configDraft: {}, ...state },
      setState(update) { Object.assign(this.state, typeof update === 'function' ? update(this.state) : update); },
      language: { t: (text) => text, tr: (text) => text },
      toasts: { show() {} },
      overlays: { ask() { record.asked += 1; return Promise.resolve(false); } },
      api: {
        apiGet: answer({}), apiSend: answer({ mode: 'hot_reload' }), errorText: () => '',
        writeGuard: () => () => true, serialWrite: (_, send) => send(), watchFilterApply() {},
      },
      stream: { expectRestart() {} },
      openView: () => ({ configRead() {} }),
      parts: [],
    };
    app.config = new Config(app);
    return { app, record, settings: new SettingsView(app) };
  }
  const verdict = (restarts) => ({ ok: true, body: { restart_required: restarts, service_restart: restarts ? ['min_ttl'] : [] } });
  async function raw(restarts) {
    const { settings, record } = host({ '/v1/config/diff': verdict(restarts) });
    await settings.applyConfig();
    return { asked: record.asked, applied: record.calls.includes('/v1/config/apply') };
  }
  async function form(preview) {
    const { app, record } = host({ '/v1/config/set/diff': preview });
    await app.config.cset({ min_ttl: 120 });
    return { asked: record.asked, applied: record.calls.includes('/v1/config/set') };
  }
  async function disk(restarts) {
    const { app, record } = host({ '/v1/config/status': verdict(restarts) });
    await app.config.applyDiskConfig();
    return { asked: record.asked, applied: record.calls.includes('/v1/config/reload') };
  }
  const loaded = { schemaHot: ['min_ttl', 'block_rules'], schemaConditional: ['clients'] };
  const status = { ok: true, body: { in_sync: true, changed_keys: [], conditional_hot_reload_keys: ['clients', 'min_ttl'] } };
  async function read(reader, state) {
    const { app } = host({ '/v1/config/status': status }, { ...loaded, ...state });
    await app.config[reader]();
    return { schemaConditional: app.state.schemaConditional, schemaHot: app.state.schemaHot };
  }
  const { config } = host({}, loaded).app;
  return {
    raw: [await raw(true), await raw(false)],
    form: [await form(verdict(true)), await form(verdict(false)), await form({ ok: false, body: { error: 'unknown key' } })],
    disk: [await disk(true), await disk(false)],
    classified: config.restartClassFrom(loaded, status.body),
    unclassified: config.restartClassFrom(loaded, { in_sync: true }),
    polled: await read('loadConfigStatus', { loggedIn: true, configStatus: status.body }),
    reloaded: await read('loadConfigState'),
  };
""",
    )

    asked_and_stopped = {"asked": 1, "applied": False}
    applied_quietly = {"asked": 0, "applied": True}
    partitioned = {"schemaConditional": ["clients", "min_ttl"], "schemaHot": ["block_rules"]}
    want = {
        "raw": [asked_and_stopped, applied_quietly],
        "form": [asked_and_stopped, applied_quietly, {"asked": 0, "applied": False}],
        "disk": [asked_and_stopped, applied_quietly],
        "classified": partitioned,
        "unclassified": {},
        "polled": partitioned,
        "reloaded": partitioned,
    }
    if got != want:
        fail(
            "applying settings does not follow the server's restart verdict: got "
            + json.dumps(got)
            + ", want "
            + json.dumps(want)
            + ". When the server says the change restarts the service, the user must"
            " be asked before anything is applied, even if the classification calls"
            " every changed setting hot; a preview that fails must not apply; and the"
            " classification in the config status must re-partition the settings."
        )


def check_writes_show_first_and_undo_on_failure(logic: str) -> None:
    """A change appears at once, goes out in order, and is undone if the server rejects it.

    Runs the shipped write queue against answers the test controls. A read that
    overlaps a write must not reach the screen, or it brings back the value the
    user just changed, and an answer that a later read overtook must not either.
    A row saved for a background filter build keeps its marker until the build
    ends, and each failed build is reported once.
    """
    got = run_logic(
        logic,
        """
  function host(statuses) {
    const record = { toasts: [], reloads: 0 };
    const app = {
      state: { items: [], pendingItems: {}, filterApplying: false },
      setState(update) { Object.assign(this.state, typeof update === 'function' ? update(this.state) : update); },
      language: { t: (text) => text },
      toasts: { show(text) { record.toasts.push(text); } },
      rules: { filterBuilt() {} },
    };
    const api = new Api(app);
    api.errorText = (r) => r.body;
    api.apiGet = () => Promise.resolve(statuses.shift());
    return { api, record, state: app.state };
  }
  const open = () => { let resolve; const promise = new Promise((done) => { resolve = done; }); return { promise, resolve }; };
  const tick = () => new Promise((done) => setTimeout(done, 0));
  const built = (pending, error, failed_ms) => ({ ok: true, body: { pending, error, failed_ms } });
  const got = {};
  {
    const { api, record, state } = host([]);
    const first = open(), second = open(), sent = [];
    const write = (name, answer) => api.optimistic('items', { item: name,
      apply: (s) => ({ items: [...s.items, name] }),
      revert: (s) => ({ items: s.items.filter((x) => x !== name) }),
      send: () => { sent.push(name); return answer.promise; },
      reload: () => { record.reloads += 1; }, failure: 'failed: ' });
    const one = write('one', first), two = write('two', second);
    await tick();
    got.shown = [...state.items];
    got.markers = Object.keys(state.pendingItems).sort();
    got.sentFirst = [...sent];
    got.readDuringWrite = api.writeGuard('items')();
    const overlapping = api.writeGuard('items');
    first.resolve({ ok: false, status: 400, body: 'nope' });
    got.oneResult = await one;
    await tick();
    got.undone = [...state.items];
    got.toasts = [...record.toasts];
    got.sentAfter = [...sent];
    got.reloadsQueued = record.reloads;
    second.resolve({ ok: true, status: 200, body: {} });
    got.twoResult = await two;
    got.reloadsDrained = record.reloads;
    got.markersAfter = Object.keys(state.pendingItems);
    got.overlapping = overlapping();
    got.readIdle = api.writeGuard('items')();
    const older = api.writeGuard('items'), newer = api.writeGuard('items');
    got.readsInOrder = [newer(), older()];
  }
  {
    const { api, record, state } = host([built(true, null), built(false, 'bad list', 1)]);
    await api.optimistic('items', { item: 'x', background: true, send: () => Promise.resolve({ ok: true, body: {} }), failure: '' });
    got.markerBuilding = Object.keys(state.pendingItems);
    await api.filterSettled();
    got.markerBuilt = Object.keys(state.pendingItems);
    got.applying = state.filterApplying;
    got.buildToasts = record.toasts;
  }
  {
    const { api, record } = host([built(false, 'bad list', 1), built(false, 'bad list', 1), built(false, 'bad list', 2)]);
    for (let watches = 0; watches < 3; watches++) {
      api.watchFilterApply();
      await api.filterSettled();
    }
    got.failuresReported = record.toasts.length;
  }
  return got;
""",
    )
    want = {
        "shown": ["one", "two"],
        "markers": ["items:one", "items:two"],
        "sentFirst": ["one"],
        "readDuringWrite": False,
        "oneResult": False,
        "undone": ["two"],
        "toasts": ["failed: nope"],
        "sentAfter": ["one", "two"],
        "reloadsQueued": 0,
        "twoResult": True,
        "reloadsDrained": 1,
        "markersAfter": [],
        "overlapping": False,
        "readIdle": True,
        "readsInOrder": [True, False],
        "markerBuilding": ["items:x"],
        "markerBuilt": [],
        "applying": False,
        "buildToasts": ["필터를 적용하지 못했습니다: bad list"],
        "failuresReported": 2,
    }
    if got != want:
        fail("write queue behaved differently:\n got " + repr(got) + "\nwant " + repr(want))


def check_toast_is_never_painted_behind_an_overlay(page: str, logic: str) -> None:
    """The toast must outrank every full-screen overlay but the confirmation dialog.

    The login and first-admin screen is an opaque `inset:0` overlay. When the toast
    sat below it, the button worked, validation worked and the server answered, but
    the message was painted behind the overlay: the operator saw nothing at all and
    read it as "the button does nothing". Every other overlay has the same hazard,
    so the rule is that the toast outranks all of them rather than just that one.
    The confirmation dialog comes first: its question waits for an answer, a toast
    covering its buttons would block it, and toasts wait until it is answered.
    """
    confirm = re.search(r'z-index:\s*(\d+)[^"]*"><div id="confirm-dialog"', page)
    match = re.search(r"\.od-toasts\{[^}]*?z-index:\s*(\d+)", page)
    if not confirm or not match:
        fail("the confirmation dialog or .od-toasts no longer declares a z-index")
    toast, question = int(match.group(1)), int(confirm.group(1))
    layers = [int(value) for value in re.findall(r"z-index:\s*(\d+)", page + logic)]
    highest_other = max(value for value in layers if value not in (toast, question))
    if not question > toast > highest_other:
        fail(
            "the layers are out of order: confirmation dialog "
            + str(question)
            + ", toasts "
            + str(toast)
            + ", highest other "
            + str(highest_other)
            + ". Failure messages would be painted behind an overlay and the"
            " screen would look unresponsive."
        )


def check_hidden_row_controls_keep_their_slot(source: str) -> None:
    """A control a row does not get must still reserve its width.

    Built-in blocklists have no toggle and no delete button: both are driven by the
    safe-browsing and parental-control settings, so showing them here would make the
    row appear broken when the value came straight back. Rendering nothing instead
    slides every later control left, so the update button of a built-in row sits
    where the delete button of every other row is, and the column stops being a
    column. Each control dropped for those rows needs a placeholder of its own width.
    """
    row = re.search(
        r'<sc-for list="\{\{ blocklists \}\}".*?</sc-for>', source, re.S
    )
    if not row:
        fail("the blocklist row template was not found; the slot check cannot run")
    body = row.group(0)
    shown = len(re.findall(r'<sc-if value="\{\{ b\.editable \}\}">', body))
    reserved = re.findall(r'<sc-if value="\{\{ !b\.editable \}\}">(.*?)</sc-if>', body, re.S)
    if shown != len(reserved):
        fail(
            "the blocklist row renders "
            + str(shown)
            + " controls only for editable lists but reserves "
            + str(len(reserved))
            + " placeholders. Built-in rows would pull the remaining controls out of"
            " their column."
        )
    for slot in reserved:
        if not re.search(r"flex:\s*0 0 \d+px", slot):
            fail(
                "a placeholder for a control hidden on built-in rows has no fixed"
                " width (flex:0 0 Npx), so it cannot hold the column."
            )


def check_template_names_are_exposed(page: str, logic: str) -> None:
    """Every bare name the template reads must come from the shell or the view that holds it.

    The template sees what Component.renderVals() returns, which ends with the vals() of the open
    view, of the toasts and of the overlays. A name missing from all is not an error at runtime: an event binding silently gets no
    handler and a condition is simply false. A textarea bound to `value="{{ forms.config }}"` whose
    handler was defined as a method but never exposed kept resetting to empty on every render, so
    typed text vanished while every other check stayed green.
    """

    def exposed(body: str, method: str) -> set[str]:
        values = re.search(r"\n  " + method + r"\(\)\{\n(.*?)\n  \}\n", body, re.S)
        if not values:
            return set()
        return set(re.findall(r"(?<![\w$.])([A-Za-z_$][\w$]*)(?=\s*[:,}\n])", values.group(1)))

    classes = classes_of(logic)
    shell = exposed(classes["Component"], "renderVals")
    for shared in ("Toasts", "Overlays"):
        shell |= exposed(classes[shared], "vals")
    views = {}
    for body in classes.values():
        flag = re.search(r"^      (is[A-Z]\w*):true", body, re.M)
        if flag:
            views[flag.group(1)] = exposed(body, "vals")
    if not shell or not views:
        fail("renderVals() or vals() not found; the template binding check cannot run")

    template = re.sub(r"<script(?:\s[^>]*)?>.*?</script>", "", page, flags=re.S | re.I)
    blocks: list[tuple[int, int, str]] = []
    stack: list[tuple[str, int]] = []
    for tag in re.finditer(r"<sc-if\b[^>]*>|</sc-if>", template):
        if tag.group().startswith("</"):
            condition, start = stack.pop()
            if condition in views:
                blocks.append((start, tag.end(), condition))
        else:
            condition = re.search(r'value="\{\{\s*(\w+)\s*\}\}"', tag.group())
            stack.append((condition.group(1) if condition else "", tag.start()))
    unused = sorted(set(views) - {flag for _, _, flag in blocks})
    if unused:
        fail("no template block shows: " + ", ".join(unused))

    loop_vars = set(re.findall(r'<sc-for[^>]*\bas="([A-Za-z_]\w*)"', template))
    missing: set[str] = set()
    for binding in re.finditer(r"\{\{(.*?)\}\}", template):
        expr = re.sub(r"'[^']*'|\"[^\"]*\"", "", binding.group(1))
        names = set(re.findall(r"(?<![\w$.])([A-Za-z_$][\w$]*)", expr)) - loop_vars
        view = next((v for a, b, v in blocks if a <= binding.start() < b), None)
        for name in names - shell - views.get(view, set()):
            missing.add(name + (f" (in {view})" if view else ""))
    if missing:
        fail(
            "the template reads names that neither the shell nor the view exposes: "
            + ", ".join(sorted(missing))
            + ". Add them to renderVals() or to the view's vals()."
        )


def check_conditions_use_only_supported_operators(source: str) -> None:
    """An sc-if condition may only use what support.js resolve() understands.

    resolve() handles a name path, a leading !, ===/!==/==/!=, parentheses and
    literals. Anything else falls through to resolvePath(), which returns undefined
    for an expression like `a && b`, so the block renders as if the condition were
    false. Nothing throws and no other check notices, which is how a panel that was
    supposed to explain a disabled feature silently showed nothing at all. Compose
    the flag in renderVals() or the view's vals() and bind the single name instead.
    """
    template = re.sub(r"<script(?:\s[^>]*)?>.*?</script>", "", source, flags=re.S | re.I)
    unsupported = re.compile(r"&&|\|\||[?+\-*/%<>]|(?<![!=<>])=(?![=])")
    offenders = []
    for expr in re.findall(r'<sc-(?:if|for)[^>]*\svalue="\{\{(.*?)\}\}"', template):
        body = re.sub(r"'[^']*'|\"[^\"]*\"", "", expr)
        body = re.sub(r"[!=]==?|!=", "", body)
        if unsupported.search(body):
            offenders.append(expr.strip())
    if offenders:
        fail(
            "sc-if conditions use operators that support.js resolve() cannot parse, "
            "so they always render as false: "
            + ", ".join(offenders)
            + ". Compute the value in renderVals() or the view's vals() and bind its name."
        )


def check_dictionary_shape(lang: str, text: str) -> None:
    """Each language file assigns its own dictionary once, one entry per line, each key once."""
    lines = text.split("\n")
    if lines[1] != "I18N." + lang + " = {" or lines[-2:] != ["};", ""]:
        fail(f"i18n/{lang}.js must be a comment line, I18N.{lang} = {{, one entry per line and }};")
    seen: set[str] = set()
    for number, line in enumerate(lines[2:-2], start=3):
        entry = ENTRY.fullmatch(line)
        if not entry:
            fail(f"i18n/{lang}.js line {number}: not one \"key\": \"value\", entry")
        key = json.loads(entry.group(1))
        if key in seen:
            fail(f"i18n/{lang}.js line {number}: {key!r} is written twice; only the last one applies")
        seen.add(key)


def main() -> None:
    page = (DASHBOARD / "index.html").read_text(encoding="utf-8")
    files = {path: path.read_text(encoding="utf-8") for path in app_files()}
    logic = "".join(files.values())
    sources = {lang: DASHBOARD / "i18n" / (lang + ".js") for lang in LANGUAGES}
    texts = {lang: path.read_text(encoding="utf-8") for lang, path in sources.items()}
    for lang, text in texts.items():
        check_dictionary_shape(lang, text.replace("\r\n", "\n"))
    scripts = re.findall(r"<script(?:\s[^>]*)?>(.*?)</script>", page, re.S | re.I)
    if not any(script.strip() for script in scripts):
        fail("the page has no data-dc-script, so support.js finds no logic")

    with tempfile.TemporaryDirectory(prefix="onetdns-dashboard-") as td:
        temp = Path(td)
        inline = temp / "inline.js"
        inline.write_text("\n".join(scripts), encoding="utf-8")
        joined = temp / "app.js"
        joined.write_text(logic, encoding="utf-8")
        for path in [inline, *files, joined, *sources.values()]:
            subprocess.run(["node", "--check", str(path)], check=True)

    dictionaries = run_logic("\n".join([logic, *texts.values()]), "return I18N;")
    dedicated_home = run_logic(logic, "return DEDICATED_HOME;")
    views = set(re.findall(r"(\w+):new \w+View\(this\)", logic))
    unknown_homes = sorted(
        {home for home in dedicated_home.values() if home != "settings-quick"} - views
    )
    if unknown_homes:
        fail(f"DEDICATED_HOME points at screens that do not exist: {unknown_homes}")
    # 전용 편집기를 붙이거나 떼면 여기가 걸린다. 검색이 조용히 반쪽이 되는 것을 막는 고의적 핀이다.
    if len(dedicated_home) != 57:
        fail(
            f"DEDICATED_HOME has {len(dedicated_home)} keys, pinned at 57; "
            "update the map and this pin together"
        )

    # Screen copy is keyed by its Korean source text. The server answers in English, so
    # the server messages the dashboard knows are keyed by their English text and need
    # every language except English.
    en = dictionaries.get("en", {})
    ja = dictionaries.get("ja", {})
    zh = dictionaries.get("zh", {})
    ko = dictionaries.get("ko", {})
    expected = set(en) | set(ko)
    for language, dictionary in (("ja", ja), ("zh", zh)):
        if set(dictionary) != expected:
            fail(
                f"translation key mismatch in {language}: "
                f"missing={sorted(expected - set(dictionary))[:10]}, "
                f"extra={sorted(set(dictionary) - expected)[:10]}"
            )
    empty = [
        (language, key)
        for language, dictionary in (("en", en), ("ja", ja), ("zh", zh), ("ko", ko))
        for key, value in dictionary.items()
        if not str(value).strip()
    ]
    if empty:
        fail(f"empty translations: {empty[:10]}")
    untranslated_values = [
        (language, key, value)
        for language, dictionary in (("en", en), ("ja", ja), ("zh", zh))
        for key, value in dictionary.items()
        if KOREAN.search(str(value))
    ]
    if untranslated_values:
        fail(f"Korean text remains in translated values: {untranslated_values[:10]}")
    bad_en = [(key, value) for key, value in en.items() if BANNED_EN.search(str(value))]
    bad_ja = [(key, value) for key, value in ja.items() if BANNED_JA.search(str(value))]
    if bad_en or bad_ja:
        fail(f"translationese terminology remains: en={bad_en[:8]}, ja={bad_ja[:8]}")
    raw_bad = re.findall(
        r"server generation|listener generation|サーバー世代|リスナー世代|ロールバック|ネットワーク世代",
        "\n".join([page, logic, *texts.values()]),
        re.I,
    )
    if raw_bad:
        fail(f"translationese remains in dashboard copy: {sorted(set(raw_bad))}")

    parser = VisibleTextParser()
    parser.feed(page)
    missing = sorted(set(parser.values) - set(en))
    if missing:
        fail("untranslated static strings:\n  " + "\n  ".join(missing))
    awkward_static = sorted(value for value in set(parser.values) if BANNED_KO.search(value))
    if awkward_static:
        fail("deprecated Korean UI terminology remains:\n  " + "\n  ".join(awkward_static))

    duplicate_ids = sorted(key for key, count in Counter(parser.ids).items() if count > 1)
    if duplicate_ids:
        fail(f"duplicate HTML ids: {duplicate_ids}")

    for name, body in classes_of(logic).items():
        members = re.findall(r"^  (?:async\s+)?([A-Za-z_$][\w$]*)\s*[=(]", body, re.M)
        duplicates = sorted(key for key, count in Counter(members).items() if count > 1)
        if duplicates:
            fail(f"duplicate members of {name}: {duplicates}")

    runtime_scripts = "\n".join([*scripts, logic])
    direct_style_strings = re.findall(
        r"(?:React\.createElement|\bR)\([^\r\n]*?\bstyle\s*:\s*['\"`]", runtime_scripts
    )
    if direct_style_strings:
        fail("React elements must receive style objects, not CSS strings")

    # The language menu names each language in that language.
    endonyms = {"한국어"}
    dynamic_missing: list[str] = []
    dynamic_awkward: list[str] = []
    for literal in sorted(set(scan_js_string_literals(runtime_scripts))):
        if literal in endonyms:
            continue
        if literal not in en and "this.t(" not in literal and "this.tr(" not in literal:
            dynamic_missing.append(literal)
        if BANNED_KO.search(literal):
            dynamic_awkward.append(literal)
    if dynamic_missing:
        fail("untranslated dynamic Korean strings:\n  " + "\n  ".join(dynamic_missing[:30]))
    if dynamic_awkward:
        fail("deprecated terminology in dynamic UI strings:\n  " + "\n  ".join(dynamic_awkward[:30]))

    required_snippets = [
        "desiredBody._valid!==false",
        "await this.loadConfigState();",
        "pendingLabel:this.t('파일에서 변경됨')",
        "this.resyncRecent()",
        "_upstreamProbeRun",
        "this.unitLabel(fd.unit)",
        "proto:(l.proto==='Do53'?'DNS':l.proto)",
        "roleLabel:this.t(",
        "{{ z.serial }}",
        "fd.write_only===true",
        "el.inert=away",
        "ask(message,detail)",
        "history.pushState({view:v}",
        "loadDashboardFallback()",
        "this.apiGet('/v1/stats',true)",
        "this.apiGet('/v1/top',true)",
        "this.apiGet('/v1/stats/history/'+range,true)",
        # 스스로 보내는 요청이 활동으로 세지면 열어 둔 화면이 세션을 하루 동안 살려 둔다.
        "'X-OnetDNS-Background':'1'",
        "'/v1/backup'",
        "'/v1/cache/flush'",
        "'/v1/rewrites'",
        "'/v1/tls/revocation-check'",
        "{{ schemaHasElsewhere }}",
        'id="settings-found" role="status"',
        'id="setup-user"',
        "'/v1/setup'",
        "['main-content','query-drawer']",
    ]
    dashboard = page + "\n" + logic
    missing_snippets = [snippet for snippet in required_snippets if snippet not in dashboard]
    if missing_snippets:
        fail(f"critical dashboard safeguards missing: {missing_snippets}")
    if "return localized||this.t('이 설정에 대한 설명이 없습니다.');" not in logic:
        fail("settings help no longer uses schema-provided descriptions")
    forbidden_snippets = [
        "z.일련번호",
        "setTimeout(()=>this.flushCfgQueue",
        # 제어 토큰은 API 전용이다. 브라우저가 토큰을 보관하거나 담아 보내면 안 된다.
        "localStorage.setItem('onetdns_token'",
        "h.Authorization='Bearer '+token",
        'id="login-token"',
        # 빈 아이콘을 걸면 브라우저가 /favicon.ico로 되물어 감사 기록이 401로 더러워진다.
        '<link rel="icon" href="data:,">',
        # 첫 실행에서 CLI로 내보내지 않는다. 그 명령은 붙여 넣을 곳도 알려 주지 못한다.
        "onetdns --cli passwd --password-stdin",
        # 읽기 전용 잠금이 템플릿 컨트롤만 고르면 React로 만든 버튼이 그대로 눌린다.
        "button[data-dc-tpl],input[data-dc-tpl]",
    ]
    present_forbidden = [snippet for snippet in forbidden_snippets if snippet in dashboard]
    if present_forbidden:
        fail(f"removed dashboard defects returned: {present_forbidden}")
    for dialog in (
        'id="query-drawer" role="dialog"',
        'id="help-dialog" role="dialog"',
        'id="login-gate" role="dialog"',
    ):
        if dialog not in page:
            fail(f"accessible dialog semantics missing: {dialog}")
    if ':focus-visible' not in page or 'aria-live="{{ tt.live }}"' not in page:
        fail("keyboard focus or live-region accessibility support is missing")

    # 확인 대화상자는 답을 기다려야 한다. await 를 빠뜨리면 Promise 가 늘 참이라
    # 대화상자가 뜨는 것과 동시에 지우는 동작이 실행된다 -- 실제로 그렇게 나갔었다.
    if "window.confirm" in dashboard or "window.alert" in dashboard:
        fail("browser native dialogs are back; use the in-app confirm instead")
    asker = re.compile(r"(?<![\w.])this(?:\.\w+)*\.(?:confirmServiceRestart|askConfirm|ask)\(")
    for path, source in files.items():
        for hit in asker.finditer(source):
            if source[: hit.start()].endswith(("await ", "return ")):
                continue
            line = source.count("\n", 0, hit.start()) + 1
            fail(
                f"{path.relative_to(DASHBOARD).as_posix()} line {line}: {hit.group()}) is called without"
                " await; the confirm resolves later, so the action would run while the dialog is"
                " still open"
            )

    check_chart_curve_stays_in_band(logic)
    check_chart_axis_labels_are_evenly_spaced(logic)
    check_live_chart_buckets_are_time_anchored(logic)
    check_setting_boxes_stage_what_they_stand_for(logic)
    check_an_apply_keeps_later_edits(logic)
    check_cluster_proposals_follow_the_schema(logic)
    check_restart_verdict_is_confirmed(logic)
    check_writes_show_first_and_undo_on_failure(logic)
    check_toast_is_never_painted_behind_an_overlay(page, logic)
    check_hidden_row_controls_keep_their_slot(page)
    check_template_names_are_exposed(page, logic)
    check_conditions_use_only_supported_operators(page)

    print(
        "dashboard verification OK: "
        f"{len(LANGUAGES)} dictionaries, {len(en)} translation keys/language, "
        f"{len(set(parser.values))} static and {len(set(scan_js_string_literals(runtime_scripts)))} dynamic Korean strings checked"
    )


if __name__ == "__main__":
    main()
