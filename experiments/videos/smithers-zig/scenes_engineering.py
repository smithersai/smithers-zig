"""Engineering: one List request, followed from the socket to SQLite and back."""
import json
from kit import BG, BLUE, INK, LINE, MUTED, PALE, PANEL, RUST, Scene, ease, load

E = load("captured.json")["engineering"]
MODE = load("captured.json")["build_mode"]
X = load("excerpts.json")["excerpts"]
REPLY = json.loads(E["reply"]["body"])
VALUE = REPLY["exit"]["value"]
LAT = E["latency_ms"]
SLOPE = (LAT[-1]["median"] - LAT[0]["median"]) / (LAT[-1]["limit"] - LAT[0]["limit"])
STATIONS = [("http.Server", "src/gateway/http.zig", "socket, head, 5 minute deadline"),
            ("Gateway", "src/gateway.zig", "host, origin, route, body"),
            ("control.Mount", "src/control.zig", "decode frame, authenticate, pick List"),
            ("ReadService", "src/control/read.zig", "filters, cursor, page assembly"),
            ("SqlCatalog", "src/control/sql_catalog.zig", "one ordered scan for keys"),
            ("RunStore", "src/run_store.zig", "one keyed load per run")]


DEPTH = [0, 1, 2, 3, 4, 4]     # ReadService calls the catalog, then the store


def here(c, active):
    """The call staircase in miniature: where this scene sits."""
    for i, depth in enumerate(DEPTH):
        x, y = 1070 + depth * 31, 26 + i * 10
        c.rect(x, y, x + 27, y + 9, BLUE if i in active else LINE)


def excerpt(c, name, y, k, marks=(), size=17, mark_k=1.0):
    part = X[name]
    cut = min(len(l) - len(l.lstrip()) for l in part["lines"])
    return c.code(56, y, 1168, [l[cut:] for l in part["lines"]], f"{part['path']}:{part['first']}", size, k,
                  marks, part["first"], mark_k=mark_k)


def request(c, t):
    body = json.loads(E["request"])
    c.code(56, 104, 1168, ["POST /rpc", "{ _tag: Request, id: 1, tag: List, headers: [],",
                           f"  payload: {{ _tag: runs, order: {body['payload']['order']}, limit: {body['payload']['limit']} }} }}"],
           "request, one JSON line (quotes trimmed for reading)", 21, t.k(0))
    rows = [f"HTTP {E['reply']['status']}  {E['reply']['type']}"]
    rows += [f"  {r['runId']}   {r['flowId']:<16} {r['status']}" for r in VALUE["items"]]
    rows += [f"  nextCursor {VALUE['nextCursor'][:52]}..."]
    c.code(56, 308, 1168, rows, "reply, selected fields", 21, t.k(1), (1, 2), mark_k=t.k(1, .6))
    c.text(56, 530, f"{E['stored']} synthetic runs in a disposable database", "sans", 20, MUTED, t.k(1))


def stairs(c, t):
    for i, (name, path, job) in enumerate(STATIONS):
        x, y = 56 + DEPTH[i] * 104, 102 + i * 79
        k = t.k(0, .35 * i, .4)
        c.panel(x, y, 250, 60, k)
        c.text(x + 16, y + 10, name, "bold", 21, INK, k, on=PANEL)
        c.text(x + 16, y + 37, path, "mono", 14, MUTED, k, on=PANEL)
        c.text(x + 268, y + 19, job, "sans", 19, INK, k, fit=1224 - x - 268)
        if i:
            above = 102 + (i - 1 if i < 5 else 3) * 79 + 60
            c.line([(x - 60, above), (x - 60, y + 30), (x, y + 30)], MUTED, k, 2)
    back = t.at(1) >= 0
    path = [5, 3, 2, 1, 0] if back else [0, 1, 2, 3, 4, 5]
    pos = min(len(path) - 1.0, (t.at(1) if back else t.at(0)) / .5)
    i = min(len(path) - 2, int(pos))
    f = ease(pos - i)
    (ax, ay), (bx, by) = [(56 + DEPTH[n] * 104 + 236, 102 + n * 79 + 30) for n in path[i:i + 2]]
    c.dot(ax + (bx - ax) * f, ay + (by - ay) * f, 8, BLUE if back else RUST, PANEL)


def admission(c, t):
    here(c, (1,))
    y = 100 + excerpt(c, "host", 100, t.k(0), (1,)) + 14
    y += excerpt(c, "origin", y, t.k(0, .2), (0,)) + 14
    excerpt(c, "frame", y, t.k(0, .4), (0,))
    for i, (what, key) in enumerate([("Host: evil.example", "bad_host"), ("Origin: http://evil.example", "bad_origin"),
                                     ("body {}", "bad_body")]):
        x = 56 + i * 396
        k = t.k(1, .3 * i)
        c.panel(x, 462, 376, 104, k)
        c.text(x + 18, 476, what, "mono", 18, INK, k, on=PANEL)
        c.text(x + 18, 508, str(E[key]["status"]), "head", 38, RUST, k, on=PANEL)
        c.text(x + 108, 522, json.loads(E[key]["body"]).get("code", "") if E[key]["body"].startswith("{") else "",
               "mono", 18, MUTED, k, on=PANEL)


def dispatch(c, t):
    here(c, (2,))
    y = 116 + excerpt(c, "unary", 116, t.k(0), (0,)) + 22
    y += excerpt(c, "list", y, t.k(1), (1,)) + 26
    c.text(56, y, "tag: List", "monob", 22, BLUE, t.k(0, .4))
    c.arrow([(190, y + 13), (262, y + 13)], BLUE, t.k(0, .6))
    c.text(282, y, "unary()", "monob", 22, BLUE, t.k(0, .8))
    c.arrow([(396, y + 13), (468, y + 13)], BLUE, t.k(1, .4))
    c.text(488, y, "protocol.List", "monob", 22, BLUE, t.k(1, .6))
    c.arrow([(680, y + 13), (752, y + 13)], BLUE, t.k(1, .8))
    c.text(772, y, "ReadService.list()", "monob", 22, BLUE, t.k(1, 1.0))
    c.text(56, y + 56, "A page larger than 500 fails while List is decoded.", "sans", 21, MUTED, t.k(1, 1.2))


def plus_one(c, t):
    here(c, (4,))
    y = 100 + excerpt(c, "order", 100, t.k(0), (0,)) + 14
    y += excerpt(c, "plus_one", y, t.k(0, .3), (0,)) + 14
    excerpt(c, "has_more", y, t.k(1), (1, 2))
    ids = [r["runId"] for r in VALUE["items"]]
    ids.append(f"run-{int(ids[-1][4:]) - 1:04d}")
    for i, name in enumerate(ids):
        x = 56 + i * 240
        k = t.k(0, .6 + .2 * i)
        extra = i == 2
        c.panel(x, 498, 220, 56, k, PANEL if not extra else BG, BLUE if not extra else RUST, line=2)
        c.text(x + 110, 526, name, "mono", 20, INK if not extra else RUST, k, "mm", PANEL if not extra else BG)
    c.text(800, 500, "limit 2, so SQLite returns 3", "bold", 21, INK, t.k(0, 1.2))
    c.text(800, 530, "third row sets has_more, then is dropped", "sans", 20, RUST, t.k(1, .3), fit=424)


def lookups(c, t):
    here(c, (3, 5))
    y = 100 + excerpt(c, "loop", 100, t.k(0), (0,)) + 10
    y += excerpt(c, "observe", y, t.k(0, .2), (0,)) + 10
    y += excerpt(c, "get", y, t.k(0, .4), (0,)) + 10
    excerpt(c, "load", y, t.k(0, .6), (0,))
    c.panel(56, 500, 210, 60, t.k(1))
    c.text(161, 530, "1 scan", "bold", 22, INK, t.k(1), "mm", PANEL)
    c.text(292, 516, "then", "sans", 21, MUTED, t.k(1, .3))
    for i in range(12):
        k = t.k(1, .5 + i * .1, .3)
        c.panel(360 + i * 38, 500, 30, 60, k, PALE, BLUE, 4)
    c.text(842, 516, "1 load for every run on the page", "bold", 21, INK, t.k(1, 1.6), fit=382)


def chart(c, t):
    here(c, (3, 4, 5))
    left, right, base, top = 120, 860, 508, 146
    peak = max(p["p75"] for p in LAT)
    step = next(s for s in (.5, 1, 2, 5, 10, 20, 50, 100, 200) if peak / s <= 6)
    ceiling = step * (int(peak / step) + 1)

    def at(limit, ms):
        return left + limit / 500 * (right - left), base - ms / ceiling * (base - top)

    c.text(56, 104, "Milliseconds per request, median with quartile bars", "sans", 20, MUTED, t.k(0))
    n = 0
    while n * step <= ceiling:
        y = at(0, n * step)[1]
        c.rect(left, y, right, y + 1, LINE, t.k(0))
        c.text(left - 14, y, f"{n * step:g}", "sans", 18, MUTED, t.k(0), "rm")
        n += 1
    for limit in (1, 100, 200, 300, 400, 500):
        c.text(at(limit, 0)[0], base + 12, str(limit), "sans", 18, MUTED, t.k(0), "ma")
    c.text((left + right) / 2, base + 38, "runs on the page (limit)", "sans", 18, MUTED, t.k(0), "ma")
    k = t.k(0, .5, 1.6)
    c.line([at(p["limit"], p["median"]) for p in LAT], BLUE, k, 3)
    for i, p in enumerate(LAT):
        if k >= i / (len(LAT) - 1):
            x, y = at(p["limit"], p["median"])
            c.draw.line((x, at(0, p["p25"])[1], x, at(0, p["p75"])[1]), BLUE, 2)
            c.dot(x, y, 5, BLUE, BG)
    a, b = LAT[0], LAT[-1]
    c.text(910, 150, f"{b['median']:.1f} ms", "head", 40, INK, t.k(0, 1.8))
    c.text(910, 200, "for a page of 500", "sans", 21, MUTED, t.k(0, 1.8))
    c.text(910, 262, f"{a['median']:.1f} ms", "head", 40, INK, t.k(1))
    c.text(910, 312, "for a page of 1, mostly scan", "sans", 21, MUTED, t.k(1))
    c.text(910, 374, f"{SLOPE * 1000:.0f} µs", "head", 40, INK, t.k(1, .4))
    c.text(910, 424, "added by each extra run", "sans", 21, MUTED, t.k(1, .4))
    c.text(910, 480, f"{MODE} build, {E['stored']} stored runs,", "sans", 18, MUTED, t.k(0, 1.8))
    c.text(910, 504, f"{E['samples']} samples per point, shared machine", "sans", 17, MUTED, t.k(0, 1.8), fit=314)


def close(c, t):
    for i, (a, b) in enumerate([("Refuse early", "host, origin and body are checked before any run is read"),
                                ("Ask for one extra", "limit + 1 answers whether another page exists"),
                                ("Load by key", "each run on the page is read and checked on its own")]):
        y = 124 + i * 118
        k = t.k(0, .35 * i)
        c.text(56, y, a, "head", 42, BLUE, k)
        c.text(500, y + 13, b, "sans", 24, INK, k, fit=724)
        c.rect(56, y + 82, 1224, y + 83, LINE, k)
    c.text(56, 500, "Slow pages? Measure the per-run loads first: src/control/read.zig:123", "bold", 23, INK, t.k(1), fit=1168)


SRC = "Source: smithersai/smithers-zig @ 13f59cea"
SCENES = [
    Scene("One request, two runs", request, [
        "One POST asks the gateway for the two newest runs.",
        "Back comes a single JSON line: two runs, plus a cursor for the next page."],
        "Captured 25 Dec 2026 on loopback; evidence/captured.json"),
    Scene("Six components, one request", stairs, [
        "Six named components handle it. ReadService calls the last two in turn.",
        "The rows return up the same path and leave as one reply frame."],
        SRC),
    Scene("Admission happens first", admission, [
        "The gateway checks host, origin and body shape before any run data is read.",
        "Three bad requests against a local server were each refused."],
        SRC + "; status codes captured 25 Dec 2026"),
    Scene("The List tag picks the reader", dispatch, [
        "control.Mount decodes the frame, authenticates the call and routes it by tag.",
        "The payload becomes a typed List, and ReadService builds the page."],
        SRC),
    Scene("Ask SQLite for one row too many", plus_one, [
        "SqlCatalog orders runs by creation time and asks for limit plus one.",
        "The extra row is never sent. It only proves that another page exists."],
        SRC),
    Scene("Then load each run by key", lookups, [
        "The scan returns keys. ReadService then loads every run by its hashed id.",
        "So with no filters, a page of N runs costs one scan and N loads."],
        SRC),
    Scene("The cost shows up in the measurements", chart, [
        f"A page of 500 took {LAT[-1]['median']:.1f} milliseconds at the median in this {MODE.lower()} build.",
        "A page of one still pays for the scan. Each extra run then adds its own load."],
        "Measured 25 Dec 2026 with evidence/capture.py; compare shape, not absolute speed"),
    Scene("What to remember", close, [
        "Refuse early, ask for one extra row, then load each run by key.",
        "If listing ever feels slow, measure the per-run loads first."],
        SRC),
]
