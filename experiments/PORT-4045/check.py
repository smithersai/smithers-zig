"""Differential checks of the fleet engines against the original CLI.

usage: check.py <original smithers-zig> <directory with fleet and fixture> <sqlite library> <empty work directory>
"""
import collections
import json
import pathlib
import re
import shutil
import sqlite3
import subprocess
import sys

ORIGINAL, BIN, LIBRARY, WORK = sys.argv[1], pathlib.Path(sys.argv[2]), sys.argv[3], pathlib.Path(sys.argv[4])
STATUSES = ["accepted", "running", "parked", "waiting-approval", "cancelled", "completed", "failed"]
checks = collections.Counter()


def original(state, args):
    done = subprocess.run([ORIGINAL, "runs", *args, "--state", str(state), "--sqlite-library", LIBRARY], capture_output=True, text=True)
    return done.stdout


class Shell:
    """One long-lived fleet process, so refreshes are incremental."""

    def __init__(self, state, engine):
        self.process = subprocess.Popen(
            [BIN / "fleet", "shell", "--engine", engine, "--state", str(state), "--sqlite-library", LIBRARY],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def ask(self, args):
        self.process.stdin.write(json.dumps(args) + "\n")
        self.process.stdin.flush()
        answer = self.process.stdout.readline()
        assert "us" in json.loads(self.process.stdout.readline())
        return answer

    def close(self):
        self.process.stdin.close()
        assert self.process.wait() == 0


def seed(path, runs, size=600):
    subprocess.run([ORIGINAL, "init-state", "--state", str(path), "--sqlite-library", LIBRARY], check=True, capture_output=True)
    more(path, runs, size)


def more(path, runs, size=600):
    subprocess.run([BIN / "fixture", "seed", "--state", str(path), "--sqlite-library", LIBRARY, "--runs", str(runs), "--bytes", str(size)],
                   check=True, capture_output=True)


def indexed(path):
    copy = path.with_name("indexed-" + path.name)
    shutil.copyfile(path, copy)
    subprocess.run([BIN / "fleet", "install-indexes", "--state", str(copy), "--sqlite-library", LIBRARY], check=True)
    return copy


def documents(path):
    with sqlite3.connect(path) as db:
        for (payload,) in db.execute("SELECT payload FROM smithers_native_state WHERE id GLOB 'run-store/*'"):
            row = json.loads(payload)
            yield row, json.loads(row["stateJson"])


def status_of(row):
    status = row["snapshot"]["status"]
    if status == "suspended":
        return "waiting-approval" if row["waiting"]["reason"] == "approval" else "parked"
    return "accepted" if status == "pending" else status


def label(failure):
    if isinstance(failure, str):
        text = failure
    else:
        tag = failure.get("_tag") or failure.get("code") or failure.get("name")
        text = f"{tag}: {failure['message']}"

    def fold(match):
        word = match[0]
        hexadecimal = re.fullmatch(r"[0-9a-fA-F]+", word) and len(word) >= 4
        return "#" if re.search(r"\d", word) and (word.isdigit() or len(word) >= 8 or hexadecimal) else word
    return re.sub(r"[A-Za-z0-9]+", fold, text)


def oracle(path):
    """The board, computed from the stored documents without the engines."""
    order = {name: i for i, name in enumerate(STATUSES)}
    totals, flows, causes, waits, runs = collections.Counter(), {}, {}, [], 0
    for row, state in documents(path):
        runs += 1
        status, flow = status_of(row), state.get("flowId") or state["flowName"]
        launch = row.get("launch")
        key = (row["createdAtMs"], int(launch is None), launch["sequence"] if launch else 0, row["runId"].encode())
        totals[status] += 1
        flows.setdefault(flow, collections.Counter())[status] += 1
        if status == "failed":
            causes.setdefault(label(state["failure"]), []).append((key, row["runId"], flow))
        if status == "waiting-approval":
            waits.append((key, {"runId": row["runId"], "flowId": flow, "createdAt": row["createdAtMs"]}))

    def counts(counter):
        return {name: counter[name] for name in sorted(counter, key=order.get)}
    grouped = [{"cause": name, "runs": len(group), "flows": len({flow for _, _, flow in group}), "latestRunId": max(group)[1]} for name, group in causes.items()]
    return {
        "runs": runs, "unreadable": 0, "statuses": counts(totals),
        "flows": [{"flowId": name, "statuses": counts(flows[name])} for name in sorted(flows, key=str.encode)],
        "causes": sorted(grouped, key=lambda line: (-line["runs"], line["cause"].encode()))[:20],
        "waiting": [wait for _, wait in sorted(waits, key=lambda item: item[0])[:10]],
    }


def requests(path):
    created = sorted(row["createdAtMs"] for row, _ in documents(path))
    middle, late = str(created[len(created) // 2]), str(created[len(created) * 3 // 4])
    flows = [None, "triage-issues", "hosted-1", "quote\"d flow", "naïve-β/flow", "absent"]
    windows = [[], ["--since", middle], ["--until", middle], ["--since", middle, "--until", late]]
    for status in [None, *STATUSES]:
        for index, flow in enumerate(flows):
            filters = (["--status", status] if status else []) + (["--flow", flow] if flow else [])
            for sort in ([], ["--sort", "newest"], ["--sort", "oldest"]):
                window = windows[(index + len(sort) + STATUSES.index(status or "failed")) % 4]
                yield filters + window + sort
    yield ["--parent", "someone"]
    yield ["--trigger", "nightly"]


def compare(path, engines, wanted, pages=3, limit="7"):
    """Follow each listing's cursor and compare every byte."""
    for filters in wanted:
        cursor = []
        for _ in range(pages):
            args = ["list", *filters, "--limit", limit, *cursor]
            truth = original(path, args)
            for name, shell in engines.items():
                answer = shell.ask(args)
                assert answer == truth, (name, args, answer[:600], truth[:600])
                checks["pages"] += 1
            following = json.loads(truth).get("nextCursor")
            if not following:
                break
            cursor = ["--cursor", following]
        truth = original(path, ["count", *filters])
        for name, shell in engines.items():
            assert shell.ask(["count", *filters]) == truth, (name, filters, truth)
            checks["counts"] += 1


def boards(path, engines):
    truth = oracle(path)
    for name, shell in engines.items():
        answer = json.loads(shell.ask(["board"]))
        assert answer == truth, (name, answer, truth)
        checks["boards"] += 1


# Static history. Every engine answers over the same rows.
base = WORK / "base.sqlite"
seed(base, 700)
fast = indexed(base)
engines = {"live": Shell(base, "live"), "sql": Shell(base, "sql"), "indexed": Shell(fast, "sql")}
wanted = list(requests(base))
compare(base, engines, wanted)
boards(base, engines)
for refused in (["list", "--limit", "501"], ["list", "--status", "done"], ["list", "--since", "9", "--until", "2"], ["count", "--limit", "2"]):
    assert original(base, refused) == "" and "error" in json.loads(engines["live"].ask(refused)), refused
foreign = json.loads(original(base, ["list", "--limit", "2"]))["nextCursor"]
mismatched = ["list", "--status", "failed", "--cursor", foreign]
assert "invalid_input" in original(base, mismatched)
assert all(shell.ask(mismatched) == original(base, mismatched) for shell in engines.values())
engines["sql"].close()
engines["indexed"].close()

# History that changes underneath one live session.
live = {"live": engines["live"]}
frozen = WORK / "frozen.sqlite"
shutil.copyfile(base, frozen)
for step in range(4):
    subprocess.run([BIN / "fixture", "churn", "--state", str(base), "--sqlite-library", LIBRARY, "--seconds", "1", "--rate", "150"], check=True, capture_output=True)
    if step == 2:
        more(base, 60)
    compare(base, live, wanted[step::9], pages=2)
    boards(base, live)

# Negative control: the comparison must notice a stale answer.
stale = Shell(frozen, "live")
try:
    compare(base, {"stale": stale}, [["--sort", "newest"]])
except AssertionError:
    checks["stale answers rejected"] += 1
else:
    raise SystemExit("the comparison accepted answers from an old snapshot")
stale.close()

# SQLite may renumber rows, and an operator may delete one by hand.
with sqlite3.connect(base) as db:
    db.execute("DELETE FROM smithers_native_state WHERE rowid IN (SELECT rowid FROM smithers_native_state WHERE id GLOB 'run-store/*' LIMIT 3 OFFSET 40)")
    db.commit()
    db.execute("VACUUM")
db.close()
compare(base, live, wanted[::11])
boards(base, live)

# Damaged rows. The original refuses a page that reaches one, and so must we.
def damage(name, change):
    path = WORK / f"{name}.sqlite"
    shutil.copyfile(frozen, path)
    with sqlite3.connect(path) as db:
        rowid, payload = db.execute("SELECT rowid, payload FROM smithers_native_state WHERE id GLOB 'run-store/*' ORDER BY rowid LIMIT 1 OFFSET 350").fetchone()
        db.execute("UPDATE smithers_native_state SET payload = ? WHERE rowid = ?", (change(payload), rowid))
    db.close()
    engines = {"live": Shell(path, "live"), "sql": Shell(path, "sql")}
    try:
        engines["indexed"] = Shell(indexed(path), "sql")
    except subprocess.CalledProcessError:
        assert name == "truncated"  # malformed JSON cannot be indexed
        checks["index build refused"] += 1
    faults = 0
    for filters in wanted[::7] + [["--status", status] for status in STATUSES] + [[], ["--sort", "newest"], ["--sort", "oldest"]]:
        for args in (["list", *filters, "--limit", "7"], ["list", *filters, "--limit", "500"], ["count", *filters]):
            truth = original(path, args)
            faults += "persistence_failed" in truth
            for engine, shell in engines.items():
                answer = shell.ask(args)
                # Refusing earlier than the original is allowed. Hiding damage is not.
                assert answer == truth or "persistence_failed" in answer, (name, engine, args, answer[:300], truth[:300])
                checks["damaged answers"] += 1
                checks[f"{engine} refused earlier than the original"] += answer != truth
    assert faults, name
    for shell in engines.values():
        shell.close()


damage("truncated", lambda payload: payload[: len(payload) // 2])
damage("unknown-status", lambda payload: re.sub(rb'"status":"[a-z]+","owner"', b'"status":"bogus","owner"', payload, count=1))
damage("no-flow", lambda payload: payload.replace(b'\\"flowName\\"', b'\\"flowNane\\"').replace(b'\\"flowId\\"', b'\\"flowIb\\"'))
engines["live"].close()
print(json.dumps(checks))
