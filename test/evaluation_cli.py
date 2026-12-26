"""Installed eval commands over disposable run artifacts and a SQLite history."""

import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory


def verify(binary, library, project):
    runs = project / ".flows" / "evals" / "runs"
    runs.mkdir(parents=True, mode=0o700)
    suites = project / "evals"
    for child in ("nested", "node_modules", ".hidden"):
        (suites / child).mkdir(parents=True)
    suites.chmod(0o775)
    (suites / "simple.eval.zig").write_text('@compileError("discovery must not execute code");')
    for child in ("nested/other.eval.ts", ".hidden/secret.eval.ts", "node_modules/dependency.eval.ts"):
        (suites / child).write_text('throw Error("discovery must not execute code")')

    def cli(*args, status=0, explicit=True):
        options = ("--root", str(project)) if explicit else ()
        call = subprocess.run(
            (binary, "eval", *args, *options),
            cwd=suites / "nested",
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert call.returncode == status, (args, call.returncode, call.stderr, call.stdout)
        return json.loads(call.stdout)

    def artifact(run, observation=None):
        items = [observation] if observation is not None else []
        return {
            "version": 1,
            "runId": run,
            "suite": "suite/a",
            "cases": [{"case": "one", "observations": items}],
            "observations": items,
        }

    def save(result):
        (runs / (result["runId"] + ".json")).write_text(json.dumps(result))

    assert [item["name"] for item in cli("list", explicit=False)["suites"]] == ["nested/other", "simple"]
    score = {
        "case": "one",
        "scorer": "measure",
        "scorerName": "Measure",
        "stepKey": "old",
        "at": "2026-01-01T00:00:00.000Z",
        "kind": "score",
        "score": 1,
    }
    save(artifact("alpha.json", score))
    (project / "alpha.json").write_text(json.dumps(artifact("shorthand", score)))
    made = cli("baseline", "alpha.json")
    assert made["runId"] == "alpha.json" and made["observations"] == 1, made
    baseline = Path(made["file"])
    assert baseline == suites / "suite%2Fa.baseline.json"
    assert baseline.stat().st_mode & 0o777 == 0o600
    assert cli("baseline", "alpha.json", status=5)["code"] == "eval_baseline_exists"
    assert cli("baseline", "alpha.json", "--force")["file"] == str(baseline)
    passing = cli("compare", "alpha.json", "--mean", "1")
    assert passing["exitCode"] == 0 and passing["verdict"]["_tag"] == "Passed", passing
    assert passing["report"]["run"]["cases"][0]["observations"][0]["score"] == 1
    assert cli("scores", "alpha.json")["scores"] == [score]

    save(artifact("regressed", {**score, "stepKey": "new", "score": 0.25}))
    failed = cli("compare", "regressed", "--output", "reports/compare.json", status=1)
    assert failed["code"] == "eval_regression"
    comparison = json.loads((project / "reports" / "compare.json").read_text())
    assert comparison["exitCode"] == 1
    assert comparison["report"]["regressions"][0]["actual"]["stepKey"] == "new"
    assert comparison["report"]["samples"][0]["score"] == 0.25

    def snapshot(path):
        stat = path.stat()
        return path.read_bytes(), stat.st_ino, stat.st_mtime_ns, stat.st_mode

    for run, status in (("alpha.json", 0), ("regressed", 1)):
        saved = project / "reports" / f"repeat-{status}.json"
        args = ("compare", run, "--output", f"reports/{saved.name}")
        first = cli(*args, status=status)
        report = json.loads(saved.read_text())
        assert report["exitCode"] == status, report
        assert (report["verdict"]["_tag"] == "Passed") == (status == 0), report
        if status:
            assert first["code"] == "eval_regression", first
        else:
            assert first == report

        before = snapshot(saved)
        assert cli(*args, status=status) == first
        assert snapshot(saved) == before

        # A different encoding of the same JSON is still a conflict.
        for data in (b"{}\n", b"x" * len(before[0]), before[0] + b"\n"):
            saved.write_bytes(data)
            changed = snapshot(saved)
            conflict = cli(*args, status=5)
            assert conflict["code"] == "eval_output_exists" and conflict["exitCode"] == 5, conflict
            assert str(saved) in conflict["message"] and "--output" in conflict["message"], conflict
            assert snapshot(saved) == changed

        assert cli(*args, "--force", status=2)["code"] == "UsageError"
        assert snapshot(saved) == changed

    for command in (("eval", "--help"), ("eval", "compare", "--help")):
        usage = subprocess.run((binary, *command), capture_output=True, text=True, timeout=15, check=True)
        assert usage.stdout.endswith("[--sqlite-library <library>]\n"), repr(usage.stdout[-40:])

    save(artifact("empty"))
    assert cli("compare", "empty", status=5)["code"] == "eval_inconclusive"
    assert cli("baseline", "empty", status=5)["code"] == "eval_run_incomplete"
    assert cli("compare", "missing", status=5)["code"] == "eval_run_not_found"
    assert cli("scores", "historical")["scores"] == []

    database = project / ".flows" / "engine.db"
    sqlite3.connect(database).close()
    assert cli("scores", "historical", "--sqlite-library", library)["scores"] == []
    with sqlite3.connect(database) as connection:
        connection.execute(
            """CREATE TABLE flows_scores (
                id INTEGER PRIMARY KEY, kind TEXT, target_step_key TEXT, scorer_key TEXT,
                value REAL, reason TEXT, failure_code TEXT, metadata_json TEXT, at_ms INTEGER
            )"""
        )
        rows = [
            ("score", "historical", "scorer", 0.25, "ok", None, '{"example":true}', at)
            for at in range(129)
        ]
        rows.append(("inconclusive", "historical", "scorer", None, "no result", "inconclusive", None, 129))
        connection.executemany(
            """INSERT INTO flows_scores (kind, target_step_key, scorer_key, value, reason, failure_code, metadata_json, at_ms)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            rows,
        )
    connection.close()
    history = cli("scores", "historical", "--sqlite-library", library)["scores"]
    assert len(history) == 130 and history[0]["meta"] == {"example": True}
    assert [entry["at"] for entry in history] == list(range(130))
    assert history[-1]["kind"] == "inconclusive" and history[-1]["code"] == "inconclusive"
    print("Installed eval discovery, artifact identity precedence, baseline publication, compare exit codes, and score paging passed")


if __name__ == "__main__":
    with TemporaryDirectory(prefix="smithers-evaluation-cli-") as scratch:
        verify(str(Path(sys.argv[1]).resolve()), sys.argv[2], Path(scratch).resolve())
