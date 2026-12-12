"""Installed flows-backup command against a disposable WAL store and CAS."""

import contextlib
import datetime
import fcntl
import hashlib
import json
import pathlib
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time


def main(argv):
    binary, library = (str(pathlib.Path(path).absolute()) for path in argv)
    with tempfile.TemporaryDirectory(prefix="smithers-recovery-cli-") as directory:
        root = pathlib.Path(directory).resolve()

        def call(*args, failure=None):
            result = subprocess.run(
                (binary, "flows-backup", *args), cwd=root, capture_output=True, text=True, timeout=30
            )
            if failure is None:
                assert result.returncode == 0, result.stderr
                return result.stdout
            assert result.returncode != 0, result.stdout
            assert result.stderr.strip() == f"smithers-zig: {failure}", result.stderr

        sql = ("--sqlite-library", library)
        assert "flows-backup restore" in call("--help")
        call("restore", "backup", "new-store", failure="InvalidOptions")
        call("verify", "backup", "--max-file-size", "9007199254740992", failure="InvalidOptions")
        call("backup", "live.sqlite3", "forbidden/../outside", *sql, failure="InvalidOptions")
        assert not (root / "forbidden").exists()
        call("backup", "missing.sqlite3", "missing-source", *sql, failure="MissingFile")
        assert not (root / "missing-source").exists()

        content = b"disposable artifact for CLI conformance"
        address = hashlib.sha256(content).hexdigest()
        objects = root / "objects-source"
        (objects / address[:2]).mkdir(parents=True)
        (objects / address[:2] / address).write_bytes(content)
        source = root / "live.sqlite3"
        with contextlib.closing(sqlite3.connect(source)) as live:
            assert live.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
            live.executescript(
                """
                CREATE TABLE flows_migrations(migration_id INTEGER PRIMARY KEY,name TEXT NOT NULL);
                INSERT INTO flows_migrations VALUES(1001,'journal_0001_initial');
                CREATE TABLE flows_runs(
                    run_id TEXT PRIMARY KEY,status TEXT NOT NULL,
                    owner_host_id TEXT,owner_pid INTEGER,owner_nonce TEXT,heartbeat_at_ms INTEGER,
                    claim_host_id TEXT,claim_pid INTEGER,claim_nonce TEXT,claimed_at_ms INTEGER,
                    waiting_reason TEXT,waiting_wake_at_ms INTEGER,waiting_token TEXT
                );
                INSERT INTO flows_runs VALUES
                    ('active','running','fixture-host',42,'old-owner',900,NULL,NULL,NULL,NULL,NULL,NULL,NULL),
                    ('pending','pending',NULL,NULL,NULL,NULL,'fixture-host',47,'old-claim',910,NULL,NULL,NULL),
                    ('done','completed',NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL);
                CREATE TABLE flows_step_cache(meta_json TEXT NOT NULL);
                CREATE TABLE flows_attempts(meta_json TEXT NOT NULL,checkpoint_json TEXT);
                CREATE TABLE flows_consensus_leases(fence TEXT PRIMARY KEY);
                INSERT INTO flows_consensus_leases VALUES('fixture-fence');
                CREATE TABLE flows_run_source(singleton INTEGER PRIMARY KEY,source TEXT NOT NULL);
                INSERT INTO flows_run_source VALUES(1,'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb');
                CREATE TABLE committed_wal_receipt(value TEXT PRIMARY KEY);
                INSERT INTO committed_wal_receipt VALUES('read from WAL');
                """
            )
            live.execute("INSERT INTO flows_attempts VALUES('{}',?)", (json.dumps({"nested": [address]}),))
            live.commit()
            assert source.with_name(source.name + "-wal").exists()

            call("backup", "./live.sqlite3", "no-objects", *sql, failure="SnapshotIncomplete")
            assert not list((root / "no-objects").iterdir())
            backup = root / "nested" / "backup"
            with (objects / ".backup.lock").open("a+b") as lease:
                fcntl.flock(lease, fcntl.LOCK_EX)
                process = subprocess.Popen(
                    (binary, "flows-backup", "backup", "./live.sqlite3", "nested/backup", "objects-source", *sql),
                    cwd=root,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    deadline = time.monotonic() + 5
                    reservation = backup / ".smithers-recovery-partial"
                    while process.poll() is None and not reservation.exists() and time.monotonic() < deadline:
                        time.sleep(0.01)
                    assert process.poll() is None, process.stderr.read()
                    assert reservation.exists()
                    assert not (backup / "store.sqlite3").exists()
                    fcntl.flock(lease, fcntl.LOCK_UN)
                    saved, diagnostics = process.communicate(timeout=30)
                    assert process.returncode == 0, diagnostics
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.communicate()

            manifest = json.loads((backup / "manifest.json").read_text())
            database = manifest["database"]
            assert saved == (
                f"backed up {int(database['sizeBytes'])} database bytes (sha256 {database['sha256']}) "
                "and 1 artifact blobs into nested/backup\n"
            )
            assert database["sha256"] == hashlib.sha256((backup / "store.sqlite3").read_bytes()).hexdigest()
            assert manifest["artifacts"] == [{"digest": address, "sizeBytes": len(content)}]

            timestamp = datetime.datetime.fromtimestamp(manifest["createdAtMs"] / 1000, datetime.timezone.utc)
            iso = timestamp.isoformat(timespec="milliseconds").replace("+00:00", "Z")
            assert call("verify", str(backup)) == (
                f"backup verified: database sha256 {database['sha256']}, 1 artifact blobs, captured at {iso}\n"
            )
            call("verify", "nested/backup", "--max-file-size", "1", failure="Io")
            assert call("restore", "nested/backup", "restored", "--max-file-size", "1048576", *sql) == (
                "restored nested/backup into restored and fenced it: "
                "1 running runs suspended, 1 claims cleared\n"
            )
            assert live.execute("SELECT status,owner_nonce FROM flows_runs WHERE run_id='active'").fetchone() == (
                "running", "old-owner"
            )

        restored = root / "restored"
        assert (restored / "objects" / address[:2] / address).read_bytes() == content
        assert json.loads((restored / "restored.json").read_text())["databaseSha256"] == database["sha256"]
        with contextlib.closing(sqlite3.connect(restored / "store.sqlite3")) as reopened:
            assert reopened.execute("SELECT value FROM committed_wal_receipt").fetchone() == ("read from WAL",)
            assert reopened.execute(
                "SELECT status,owner_host_id,owner_nonce,heartbeat_at_ms,waiting_reason,waiting_wake_at_ms,"
                "waiting_token FROM flows_runs WHERE run_id='active'"
            ).fetchone() == ("suspended", None, None, None, "released", None, None)
            assert reopened.execute(
                "SELECT status,claim_host_id,claim_pid,claim_nonce,claimed_at_ms FROM flows_runs WHERE run_id='pending'"
            ).fetchone() == ("pending", None, None, None, None)
            assert reopened.execute("SELECT status FROM flows_runs WHERE run_id='done'").fetchone() == ("completed",)
            assert reopened.execute("SELECT count(*) FROM flows_consensus_leases").fetchone() == (0,)
            epoch, = reopened.execute("SELECT source FROM flows_run_source").fetchone()
            assert len(epoch) == 32 and epoch != "b" * 32
            int(epoch, 16)

        protected = root / "protected"
        protected.mkdir()
        (protected / "keep").write_text("fixture sentinel")
        call("restore", "nested/backup", "protected", *sql, failure="NotEmpty")
        (root / "redirect").symlink_to(protected, target_is_directory=True)
        call("restore", "nested/backup", "redirect/created", *sql, failure="Io")
        call("backup", "live.sqlite3", "redirect", "objects-source", *sql, failure="Io")
        assert sorted(path.name for path in protected.iterdir()) == ["keep"]
        (root / "linked-db").symlink_to(source)
        call("backup", "linked-db", "linked-target", "objects-source", *sql, failure="Io")
        shadow = root / "shadow.sqlite3"
        shutil.copyfile(backup / "store.sqlite3", shadow)
        shadow.with_name(shadow.name + "-wal").symlink_to(protected / "keep")
        call("backup", "shadow.sqlite3", "unsafe-sidecar", "objects-source", *sql, failure="Io")

        manifest_path = backup / "manifest.json"
        original = manifest_path.read_bytes()
        manifest["database"]["migrations"][0]["name"] = "fixture_renamed_historical_migration"
        manifest_path.write_text(json.dumps(manifest))
        call("restore", "nested/backup", "incompatible-restore", *sql, failure="SchemaMismatch")
        assert not list((root / "incompatible-restore").iterdir())
        manifest_path.write_bytes(original)

        (backup / "objects" / address[:2] / address).write_bytes(b"wrong bytes")
        call("verify", "nested/backup", failure="DigestMismatch")
        call("restore", "nested/backup", "failed-restore", *sql, failure="DigestMismatch")
        assert not list((root / "failed-restore").iterdir())

    print("flows-backup smoke passed")


if __name__ == "__main__":
    main(sys.argv[1:])
