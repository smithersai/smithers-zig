#!/usr/bin/env python3
"""Run the real smithers-zig binary and record what the videos show.

usage: capture.py --binary zig-out/bin/smithers-zig --sqlite /abs/libsqlite3.so --work NEW_EMPTY_DIR

Everything is local: a disposable SQLite file, loopback HTTP, synthetic run rows.
Nothing is deleted; --work keeps the database for inspection.
"""
import argparse, hashlib, http.client, json, pathlib, shutil, sqlite3, statistics, subprocess, time

HERE = pathlib.Path(__file__).resolve().parent
ENV = {"PATH": "/usr/bin:/bin"}
LIMITS = [1, 50, 100, 200, 300, 400, 500]
STORED = 500
SAMPLES = 41
FLOWS = ["nightly-review", "release-notes", "triage"]


def run(binary, args, cwd):
    done = subprocess.run([binary, *args], cwd=cwd, env=ENV, capture_output=True, text=True, timeout=60)
    return {"args": args, "exit": done.returncode, "stdout": done.stdout, "stderr": done.stderr}


def product(binary, work):
    demo = work / "demo"
    demo.mkdir()
    shutil.copy(HERE / "packages.json", demo / "packages.json")
    broken = json.loads((demo / "packages.json").read_text())
    broken["packages"][0]["targets"][0]["dependencies"][0]["pattern"] = "//lib:complie"
    base = ["--packages", "packages.json"]
    out = {
        "version": run(binary, ["--version"], demo),
        "index": run(binary, ["index", *base, "//..."], demo),
        "graph": run(binary, ["graph", *base, "//app:test"], demo),
        "graph_all": run(binary, ["graph", *base, "//..."], demo),
        "json": run(binary, ["graph", *base, "//...", "--json"], demo),
    }
    out["files_after"] = sorted(p.name for p in demo.iterdir())
    (demo / "broken.json").write_text(json.dumps(broken))
    out["broken"] = run(binary, ["graph", "--packages", "broken.json", "//app:compile"], demo)
    return out


def seed(state):
    with sqlite3.connect(state) as db:
        for n in range(STORED):
            run_id = f"run-{n:04d}"
            status = ["completed", "failed", "cancelled"][n % 3]
            made = 1_766_000_000_000 + n * 60_000
            row = {"runId": run_id, "createdAtMs": made, "finishedAtMs": made + 30_000,
                   "snapshot": {"status": status}, "stateJson": json.dumps({"flowId": FLOWS[n % 3]})}
            key = "run-store/" + hashlib.sha256(run_id.encode()).hexdigest()
            db.execute("INSERT INTO smithers_native_state VALUES (?,?,?)", (key, 1, json.dumps(row).encode()))


def post(port, body, headers=None):
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    began = time.perf_counter()
    client.request("POST", "/rpc", body, {"content-type": "application/x-ndjson", **(headers or {})})
    reply = client.getresponse()
    data = reply.read()
    spent = (time.perf_counter() - began) * 1000
    client.close()
    return {"status": reply.status, "type": reply.getheader("content-type"), "body": data.decode(), "ms": spent}


def listing(limit):
    payload = {"_tag": "runs", "order": "newest", "limit": limit}
    return json.dumps({"_tag": "Request", "id": "1", "tag": "List", "headers": [], "payload": payload}) + "\n"


def engineering(binary, sqlite, work):
    state = work / "state.sqlite"
    sql = ["--state", str(state), "--sqlite-library", sqlite]
    made = run(binary, ["init-state", *sql], work)
    assert made["exit"] == 0, made
    seed(state)
    server = subprocess.Popen([binary, "serve", *sql, "--port", "0"], env=ENV, stdout=subprocess.PIPE, text=True)
    try:
        line = server.stdout.readline().strip()
        port = int(line.rsplit(":", 1)[1])
        out = {"request": listing(2), "reply": post(port, listing(2)),
               "bad_host": post(port, listing(2), {"Host": "evil.example"}),
               "bad_origin": post(port, listing(2), {"Origin": "http://evil.example"}),
               "bad_body": post(port, "{}\n"),
               "over_limit": post(port, listing(501)), "stored": STORED, "samples": SAMPLES}
        series = []
        times = {limit: [] for limit in LIMITS}
        for limit in LIMITS:
            post(port, listing(limit))
        for _ in range(SAMPLES):  # interleaved, so machine noise spreads over every limit
            for limit in LIMITS:
                got = post(port, listing(limit))
                assert len(json.loads(got["body"])["exit"]["value"]["items"]) == limit
                times[limit].append(got["ms"])
        for limit in LIMITS:
            q = statistics.quantiles(times[limit], n=4)
            series.append({"limit": limit, "p25": round(q[0], 3), "median": round(q[1], 3), "p75": round(q[2], 3)})
        out["latency_ms"] = series
    finally:
        server.terminate()
        server.wait(10)
    return out


def main():
    ap = argparse.ArgumentParser()
    for name in ("binary", "sqlite", "work"):
        ap.add_argument("--" + name, required=True)
    ap.add_argument("--build-mode", default="Debug")
    a = ap.parse_args()
    work = pathlib.Path(a.work).resolve()
    work.mkdir(mode=0o700)  # refuses to reuse a directory
    binary = str(pathlib.Path(a.binary).resolve())
    result = {"captured_utc": time.strftime("%Y-%m-%dT%H:%MZ", time.gmtime()), "build_mode": a.build_mode,
              "product": product(binary, work), "engineering": engineering(binary, a.sqlite, work)}
    text = json.dumps(result, indent=1).replace(str(work), "WORK")
    (HERE / "captured.json").write_text(text + "\n")
    print(text)


if __name__ == "__main__":
    main()
