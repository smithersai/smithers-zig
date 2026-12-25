"""Measure the original CLI and the fleet engines on identical databases.

usage: bench.py <phase> <original smithers-zig> <directory with fleet and fixture> <sqlite library> <data directory> <runs>
phases: seed, index, original, candidates, writes, watch
Run `original` before `candidates` to compare their answers. Prints one JSON line per measurement. Times are milliseconds unless named otherwise.
"""
import json
import pathlib
import shutil
import sqlite3
import statistics
import subprocess
import sys
import time

PHASE, ORIGINAL, BIN, LIBRARY, DATA, RUNS = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3]), sys.argv[4], pathlib.Path(sys.argv[5]), int(sys.argv[6])
PLAIN, INDEXED = DATA / f"runs-{RUNS}.sqlite", DATA / f"runs-{RUNS}-indexed.sqlite"
ANSWERS = DATA / f"original-{RUNS}.json"
LIMIT_SECONDS = 120


def cursor(order):
    """A position halfway through history, as an earlier page would return it."""
    with sqlite3.connect(f"file:{PLAIN}?mode=ro", uri=True) as db:
        row = json.loads(db.execute("SELECT payload FROM smithers_native_state WHERE id GLOB 'run-store/*' AND rowid >= ? LIMIT 1", (RUNS // 2,)).fetchone()[0])
    launch = row.get("launch")
    filters = [None] * 5 + ([None, order] if order else [])
    return json.dumps({"version": 1, "filters": json.dumps(filters, separators=(",", ":")), "source": int(launch is None),
                       "sequence": launch["sequence"] if launch else 0, "createdAt": row["createdAtMs"], "runId": row["runId"]})


TASKS = {
    "first page, default order": ["list", "--limit", "25"],
    "newest 25": ["list", "--sort", "newest", "--limit", "25"],
    "newest 25 failed": ["list", "--status", "failed", "--sort", "newest", "--limit", "25"],
    "oldest 25 awaiting approval": ["list", "--status", "waiting-approval", "--sort", "oldest", "--limit", "25"],
    "25 from mid-history, newest first": lambda: ["list", "--sort", "newest", "--limit", "25", "--cursor", cursor("newest")],
    "25 from mid-history, default order": lambda: ["list", "--limit", "25", "--cursor", cursor(None)],
    "count failed in one flow": ["count", "--status", "failed", "--flow", "backfill"],
    "count all": ["count"],
    "board": ["board"],
}


def resolve():
    for task, args in TASKS.items():
        yield task, args() if callable(args) else args


def scratch(state):
    """Phases that write use a copy, so every phase reads the same input."""
    copy = state.with_name(f"{PHASE}-{state.name}")
    shutil.copyfile(state, copy)
    return copy


def report(**fields):
    print(json.dumps({"runs": RUNS, **fields}), flush=True)


def place(state):
    return ["--state", str(state), "--sqlite-library", LIBRARY]


def timed(command, repeat):
    """Median wall time of a whole process, or None past the time limit."""
    samples, output = [], b""
    for _ in range(repeat):
        start = time.perf_counter()
        try:
            output = subprocess.run(command, capture_output=True, timeout=LIMIT_SECONDS, check=True).stdout
        except subprocess.TimeoutExpired:
            return None, None
        samples.append((time.perf_counter() - start) * 1000)
        if samples[-1] > 5000:
            break
    return round(statistics.median(samples), 1), output


class Shell:
    def __init__(self, state, engine):
        self.process = subprocess.Popen([BIN / "fleet", "shell", "--engine", engine, *place(state)], stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def ask(self, args):
        self.process.stdin.write(json.dumps(args).encode() + b"\n")
        self.process.stdin.flush()
        answer = self.process.stdout.readline()
        return answer, json.loads(self.process.stdout.readline())["us"]

    def resident(self):
        status = pathlib.Path(f"/proc/{self.process.pid}/status").read_text()
        return round(int(status.split("VmRSS:")[1].split()[0]) / 1024, 1)

    def close(self):
        self.process.stdin.close()
        self.process.wait()


def write(state, commits, *extra):
    return json.loads(subprocess.run([BIN / "fixture", "write", *place(state), "--commits", str(commits), *extra], capture_output=True, check=True).stdout)


if PHASE == "seed":
    subprocess.run([ORIGINAL, "init-state", *place(PLAIN)], check=True, capture_output=True)
    subprocess.run([BIN / "fixture", "seed", *place(PLAIN), "--runs", str(RUNS)], check=True, capture_output=True)

elif PHASE == "index":
    shutil.copyfile(PLAIN, INDEXED)
    start = time.perf_counter()
    subprocess.run([BIN / "fleet", "install-indexes", *place(INDEXED)], check=True)
    report(measure="index build", ms=round((time.perf_counter() - start) * 1000), plainMiB=PLAIN.stat().st_size >> 20, indexedMiB=INDEXED.stat().st_size >> 20)

elif PHASE == "original":
    answers = {}
    for task, args in resolve():
        if task == "board":
            continue
        elapsed, output = timed([ORIGINAL, "runs", *args, *place(PLAIN)], 3)
        if output is not None:
            answers[task] = output.decode()
        report(engine="original", task=task, ms=elapsed, **({} if elapsed is not None else {"exceededSeconds": LIMIT_SECONDS}))
    ANSWERS.write_text(json.dumps(answers))

elif PHASE == "candidates":
    outputs = {}
    if ANSWERS.exists():
        outputs = {task: {answer.encode()} for task, answer in json.loads(ANSWERS.read_text()).items()}
    report(measure="answers compared with the original", tasks=len(outputs))
    for name, state, engine in (("sql one pass", PLAIN, "sql"), ("sql indexed", INDEXED, "sql"), ("live one shot", PLAIN, "live")):
        for task, args in resolve():
            elapsed, output = timed([BIN / "fleet", *args, "--engine", engine, *place(state)], 5)
            outputs.setdefault(task, set()).add(output)
            report(engine=name, task=task, ms=elapsed)
    for name, state, engine in (("live session", PLAIN, "live"), ("sql indexed session", INDEXED, "sql")):
        state = scratch(state)
        shell = Shell(state, engine)
        _, first = shell.ask(["count"])
        report(engine=name, task="first answer", ms=first / 1000)
        for task, args in resolve():
            answers = [shell.ask(args) for _ in range(21)]
            outputs[task].add(answers[0][0])
            report(engine=name, task=task, us=statistics.median(us for _, us in answers))
        after = []
        for _ in range(7):
            write(state, 1, "--relaxed", "1")
            after.append(shell.ask(["count", "--status", "failed"])[1] / 1000)
        report(engine=name, task="count failed after another process commits", ms=statistics.median(after), maxMs=max(after))
        report(engine=name, measure="resident memory", MiB=shell.resident())
        shell.close()
    report(measure="answers agree", ok=all(len(group) == 1 for group in outputs.values()))

elif PHASE == "writes":
    PLAIN, INDEXED = scratch(PLAIN), scratch(INDEXED)
    for sync in ((), ("--relaxed", "1")):
        for name, state in (("no index", PLAIN), ("four indexes", INDEXED)) * 3:
            report(measure="heartbeat commit", schema=name, synchronous=not sync, **write(state, 2000, *sync))

elif PHASE == "watch":
    PLAIN = scratch(PLAIN)
    watcher = subprocess.Popen([BIN / "fleet", "watch", *place(PLAIN), "--interval-ms", "25", "--for-ms", "14000"], stdout=subprocess.PIPE, text=True)
    ready = json.loads(watcher.stdout.readline())
    churn = subprocess.run([BIN / "fixture", "churn", *place(PLAIN), "--seconds", "10", "--rate", "100"], capture_output=True, check=True, text=True).stdout.splitlines()
    committed = {line["run"]: line["committedUs"] for line in map(json.loads, churn) if "run" in line}
    events = [json.loads(line) for line in watcher.stdout]
    seen = {event["runId"]: event["seenUs"] for event in events if event["event"] == "attention"}
    delays = sorted((seen[run] - at) / 1000 for run, at in committed.items() if run in seen)
    report(measure="watch", buildMs=ready["buildUs"] / 1000, committed=len(committed), delivered=len(delays), unexpected=len(set(seen) - set(committed)),
           p50Ms=round(statistics.median(delays), 1), p95Ms=round(delays[int(len(delays) * 0.95)], 1), maxMs=round(delays[-1], 1),
           refreshMs=round(statistics.median(event["refreshUs"] for event in events if event["event"] == "attention") / 1000, 1))
