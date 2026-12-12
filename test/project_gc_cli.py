"""Installed gc command over two disposable project databases and a local CAS."""

import contextlib
import hashlib
import json
import os
import pathlib
import sqlite3
import subprocess
import sys
import tempfile


def main(argv):
    binary, library = (str(pathlib.Path(path).absolute()) for path in argv)
    schema = """
        CREATE TABLE flows_runs(
            run_id TEXT PRIMARY KEY,status TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL,finished_at_ms INTEGER,parent_run_id TEXT,state_json TEXT
        );
    """
    with tempfile.TemporaryDirectory(prefix="smithers-project-gc-") as directory:
        root = pathlib.Path(directory).resolve()
        state = root / ".flows"
        control = state / "control.db"
        engine = state / "engine.db"

        def invoke(*args, status=0):
            result = subprocess.run(
                (binary, "gc", "--sqlite-library", library, *args),
                cwd=root,
                capture_output=True,
                text=True,
                timeout=20,
            )
            assert result.returncode == status, (result.stdout, result.stderr)
            return result

        def sweep(*args, status=0):
            result = invoke("--json", "--older-than", "1s", *args, status=status)
            return json.loads(result.stdout), result.stderr

        def run_ids(database):
            with contextlib.closing(sqlite3.connect(database)) as db:
                return {row[0] for row in db.execute("SELECT run_id FROM flows_runs")}

        empty, _ = sweep("--dry-run")
        assert empty == {"olderThan": "1s", "dryRun": True, "reports": [], "failures": []}
        assert not state.exists()
        assert "UsageError" in invoke(status=1).stderr
        assert "UsageError" in invoke("--dry-run", "--older-than", "0s", status=1).stderr

        state.mkdir(mode=0o700)
        with contextlib.closing(sqlite3.connect(control)) as db:
            db.executescript(schema)
            db.executemany(
                "INSERT INTO flows_runs VALUES (?,'completed',0,1,NULL,NULL)",
                [("protected-ancestor",), ("control-terminal",)],
            )
            db.commit()

        # One unreadable catalog invalidates the preflight for the entire pass.
        engine.mkdir()
        refused, stderr = sweep("--yes", status=1)
        assert not refused["reports"]
        assert [entry["database"] for entry in refused["failures"]] == [str(engine)]
        assert "gc could not collect from 1 store:" in stderr
        assert run_ids(control) == {"protected-ancestor", "control-terminal"}
        engine.rmdir()

        with contextlib.closing(sqlite3.connect(engine)) as db:
            db.executescript(
                schema
                + """
                CREATE TABLE flows_run_parents(child_id TEXT NOT NULL,parent_id TEXT NOT NULL);
                CREATE TABLE flows_step_cache(key_digest TEXT PRIMARY KEY,meta_json TEXT NOT NULL);
                CREATE TABLE flows_attempts(
                    run_id TEXT,step_key_digest TEXT,attempt INTEGER,meta_json TEXT NOT NULL,checkpoint_json TEXT,
                    PRIMARY KEY(run_id,step_key_digest,attempt)
                );
                INSERT INTO flows_runs VALUES ('engine-terminal','completed',0,1,NULL,NULL);
                INSERT INTO flows_runs VALUES ('live-child','suspended',0,NULL,NULL,'{}');
                INSERT INTO flows_run_parents VALUES ('live-child','protected-ancestor');
                """
            )
            objects = state / "objects"
            for content in (b"attempt output", b"unreferenced output"):
                address = hashlib.sha256(content).hexdigest()
                target = objects / address[:2] / address
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(content)
                os.utime(target, (1, 1))
                if content == b"attempt output":
                    old_artifact = target
                else:
                    unrooted = target
            db.execute(
                "INSERT INTO flows_attempts VALUES ('engine-terminal','old-key',1,'{}',?)",
                (json.dumps({"artifact": old_artifact.name}),),
            )
            db.commit()
            db.execute("UPDATE flows_runs SET state_json='[]' WHERE run_id='live-child'")
            db.commit()
            invalid, _ = sweep("--yes", status=1)
            assert invalid["reports"] == []
            assert invalid["failures"] == [{"database": str(root), "reason": "Invalid live execution snapshot state"}]
            assert old_artifact.exists() and unrooted.exists()
            assert run_ids(control) == {"protected-ancestor", "control-terminal"}
            db.execute("UPDATE flows_runs SET state_json='{}' WHERE run_id='live-child'")
            wire = (pathlib.Path(__file__).resolve().parents[1] / "src/registry/execution_snapshot_fixture.json").read_bytes()
            execution = json.loads(wire)["executionDigest"]
            manifest_id = hashlib.sha256(wire).hexdigest()
            retained_manifest = objects / manifest_id[:2] / manifest_id
            retained_manifest.parent.mkdir(parents=True, exist_ok=True)
            retained_manifest.write_bytes(wire)
            os.utime(retained_manifest, (1, 1))
            executions = state / "executions"
            executions.mkdir()
            index = executions / f"{execution}.json"
            index.write_text(json.dumps(manifest_id))
            db.execute(
                "UPDATE flows_runs SET state_json=? WHERE run_id='live-child'",
                (json.dumps({"executionDigest": execution}),),
            )
            db.commit()

        preview, stderr = sweep("--dry-run")
        assert not stderr and not preview["failures"]
        assert [entry["runs"] for entry in preview["reports"]] == [["control-terminal"], ["engine-terminal"]]
        assert all(entry["deleted"] == {} for entry in preview["reports"])
        assert preview["artifacts"]["sweptDigests"] == [unrooted.name]
        assert old_artifact.exists() and unrooted.exists()

        collected, stderr = sweep("--yes")
        assert not stderr and not collected["failures"]
        assert [entry["runs"] for entry in collected["reports"]] == [["control-terminal"], ["engine-terminal"]]
        assert collected["reports"][1]["deleted"]["flows_attempts"] == 1
        assert collected["artifacts"]["liveDigests"] == 3
        assert set(collected["artifacts"]["sweptDigests"]) == {old_artifact.name, unrooted.name}
        assert not old_artifact.exists() and not unrooted.exists()
        assert retained_manifest.read_bytes() == wire
        assert run_ids(control) == {"protected-ancestor"}
        assert run_ids(engine) == {"live-child"}

        repeated, _ = sweep("--yes")
        assert all(entry["runs"] == [] for entry in repeated["reports"])
        assert repeated["artifacts"]["sweptDigests"] == []
        index.write_text(json.dumps("wrong hash"))
        incomplete, _ = sweep("--yes", status=1)
        assert [{"database": str(objects), "reason": "ExecutionSnapshotCorrupt"}] == incomplete["failures"]
        assert retained_manifest.exists()
    print("project gc smoke passed")


if __name__ == "__main__":
    main(sys.argv[1:])
