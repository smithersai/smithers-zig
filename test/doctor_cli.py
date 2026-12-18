"""Exercise installed local diagnostics without starting flows or executables."""

from contextlib import closing
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile


EXE = str(Path(sys.argv[1]).resolve())
LIBRARY = sys.argv[2]
SECRET = "fixture-provider-material-must-never-be-printed"


def run(
    root: Path, env: dict[str, str], *, code: int = 0,
    library: str | None = LIBRARY, legacy_count: int | None = None,
    global_json: bool = False,
) -> dict:
    arguments = ["--json", "doctor"] if global_json else ["doctor", "--json"]
    arguments.extend(["--root", str(root)])
    if library is not None:
        arguments.extend(["--sqlite-library", library])
    process = subprocess.run(
        [EXE, *arguments],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert process.returncode == code, (process.returncode, process.stdout, process.stderr)
    assert SECRET not in process.stdout + process.stderr
    report = json.loads(process.stdout)
    assert report["root"] == str(root.resolve())
    if legacy_count is not None:
        assert sum(entry["name"] == "smithers 0.x" for entry in report["checks"]) == legacy_count, report
    return {entry["name"]: entry for entry in report["checks"]}


def prepare(path: Path, statements: str) -> None:
    with closing(sqlite3.connect(path)) as database:
        with database:
            database.executescript(statements)


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="smithers-zig-doctor-") as temporary:
        fixture = Path(temporary).resolve()
        root = fixture / "project"
        root.mkdir()
        shim_directory = fixture / "tools"
        shim_directory.mkdir()
        shim = shim_directory / "jj"
        ran = fixture / "ran-jj"
        shim.write_text(f'#!/bin/sh\n: > "{ran}"\n')
        shim.chmod(0o755)
        relative_tools = root / "tools"
        relative_tools.mkdir()
        (relative_tools / "jj").write_bytes(shim.read_bytes())
        (relative_tools / "jj").chmod(0o755)
        environment = {"PATH": f"./tools:{shim_directory}", "OPENAI_API_KEY": ""}
        fresh = run(root, environment, global_json=True)
        assert fresh["registry"]["level"] == "warn", fresh
        assert fresh["state"]["detail"].endswith("(not created yet)"), fresh
        assert fresh["jj"]["detail"] == str(shim.resolve()), fresh
        assert "OPENAI_API_KEY exported but empty" in fresh["providers"]["detail"], fresh
        assert not (root / ".flows").exists(), fresh
        assert not ran.exists()

        remote = run(root, {**environment, "SMITHERS_REMOTE": SECRET}, code=1)
        assert set(remote) == {"remote"} and remote["remote"]["level"] == "fail", remote
        blocked_state = fixture / "blocked-state"
        blocked_state.mkdir()
        (blocked_state / ".flows").write_text("fixture")
        assert run(blocked_state, environment, code=1)["state"]["level"] == "fail"

        link_root = fixture / "linked"
        link_root.mkdir()
        (link_root / ".smithers").symlink_to(fixture, target_is_directory=True)
        (fixture / "flows").mkdir()
        linked = run(link_root, environment, code=1)
        assert linked["registry"]["level"] == "fail", linked

        wal_root = fixture / "legacy-wal"
        wal_root.mkdir()
        wal = wal_root / "smithers.db"
        with closing(sqlite3.connect(wal)) as database:
            assert database.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
            database.executescript("CREATE TABLE _smithers_runs (status TEXT); INSERT INTO _smithers_runs VALUES ('waiting');")
        assert sorted(path.name for path in wal_root.iterdir()) == ["smithers.db"]
        wal_bytes = wal.read_bytes()
        first_wal = run(wal_root, environment, legacy_count=1)["smithers 0.x"]
        if "non-terminal runs" in first_wal["detail"]:
            assert "1 non-terminal runs" in first_wal["detail"], first_wal
        else:
            # Apple's system SQLite can refuse a read-only WAL database
            # without sidecars. The live fixture below requires real counts.
            assert sys.platform == "darwin" and LIBRARY == "/usr/lib/libsqlite3.dylib", first_wal
            assert "while reading the catalog: DatabaseIo (SQLite code 14)" in first_wal["detail"], first_wal
        second_wal = run(wal_root, environment, legacy_count=1)["smithers 0.x"]
        assert second_wal == first_wal, second_wal
        assert wal.read_bytes() == wal_bytes

        live_wal_root = fixture / "live-legacy-wal"
        live_wal_root.mkdir()
        live_wal = live_wal_root / "smithers.db"
        with closing(sqlite3.connect(live_wal)) as database:
            assert database.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
            database.execute("PRAGMA wal_autocheckpoint=0")
            database.executescript("CREATE TABLE _smithers_runs (status TEXT); INSERT INTO _smithers_runs VALUES ('waiting');")
            assert (live_wal_root / "smithers.db-wal").stat().st_size > 0
            database.execute("INSERT INTO _smithers_runs VALUES ('running');")
            pending = run(live_wal_root, environment, legacy_count=1)["smithers 0.x"]
            assert "1 non-terminal runs" in pending["detail"], pending
            database.commit()
            committed = run(live_wal_root, environment, legacy_count=1)["smithers 0.x"]
            assert "2 non-terminal runs" in committed["detail"], committed

        orphan_root = fixture / "legacy-orphans"
        orphan_root.mkdir()
        orphan_wal = orphan_root / "smithers.db-wal"
        orphan_wal.write_text("orphaned fixture")
        orphan = run(orphan_root, environment, legacy_count=1)["smithers 0.x"]
        assert orphan["detail"].endswith(str(orphan_wal)), orphan
        (orphan_root / "smithers.db-shm").write_text("orphaned fixture")
        run(orphan_root, environment, legacy_count=2)

        flow = root / ".smithers" / "flows" / "fixture"
        flow.mkdir(parents=True)
        (flow / "flow.mdx").write_text("---\ndescription: Native diagnostics fixture\n---\nSynthetic work\n")
        state = root / ".flows"
        state.mkdir()
        control = state / "control.db"
        engine = state / "engine.db"
        legacy = root / "smithers.db"
        prepare(control, """
            CREATE TABLE flows_migrations (migration_id INTEGER PRIMARY KEY, name TEXT);
            INSERT INTO flows_migrations VALUES (1, 'first'), (7, 'latest');
        """)
        prepare(engine, "CREATE TABLE unrelated (value INTEGER);")
        prepare(legacy, """
            CREATE TABLE _smithers_runs (status TEXT);
            INSERT INTO _smithers_runs VALUES ('running'), ('waiting'), ('finished'), ('continued');
        """)
        original = {path: path.read_bytes() for path in [control, engine, legacy]}
        environment["ANTHROPIC_API_KEY"] = SECRET
        environment["SMITHERS_OPENAI_AUTH"] = "chatgpt"
        healthy = run(root, environment)
        assert healthy["registry"]["detail"] == "1 flows discovered", healthy
        for path, detail in [(control, "2 migrations applied, latest 7"), (engine, "no flows_migrations table")]:
            entry = healthy[f"database {path.resolve()}"]
            assert detail in entry["detail"], entry
        assert "2 non-terminal runs" in healthy["smithers 0.x"]["detail"], healthy
        assert "ANTHROPIC_API_KEY" in healthy["providers"]["detail"] and "ChatGPT session" in healthy["providers"]["detail"], healthy
        assert all(path.read_bytes() == contents for path, contents in original.items())
        assert not ran.exists()
        via_env = run(root, {**environment, "SMITHERS_SQLITE_LIBRARY": LIBRARY}, library=None)
        assert via_env[f"database {control.resolve()}"] == healthy[f"database {control.resolve()}"]
        without_library = run(root, environment, library=None, code=1)
        assert "SqliteLibraryRequired" in without_library[f"database {control.resolve()}"]["detail"]

        environment["SMITHERS_BACKEND"] = "mysql"
        unsupported = run(root, environment, code=1)
        assert unsupported["backend"]["level"] == "fail" and unsupported["backend"]["detail"].startswith("unsupported_database"), unsupported
        del environment["SMITHERS_BACKEND"]

        # The resolver reports an unusable explicit path without spawning it.
        unavailable = shim_directory / "non-executable"
        unavailable.write_bytes(shim.read_bytes())
        unavailable.chmod(0o644)
        environment["SMITHERS_JJ_PATH"] = str(unavailable)
        assert run(root, environment)["jj"]["level"] == "warn"
        environment["SMITHERS_JJ_PATH"] = "tools/jj"
        assert run(root, environment)["jj"]["detail"] == str(relative_tools / "jj")
        environment["SMITHERS_JJ_PATH"] = "tools"
        assert run(root, environment)["jj"]["level"] == "warn"
        assert not ran.exists()

        # A corrupt state database is a failing check, with other checks intact.
        control.write_bytes(b"not a SQLite file")
        corrupt = run(root, environment, code=1)
        assert corrupt[f"database {control.resolve()}"]["level"] == "fail", corrupt
        assert corrupt["registry"]["level"] == "ok", corrupt
        assert control.read_bytes() == b"not a SQLite file"
        assert engine.read_bytes() == original[engine]

        human = subprocess.run(
            [EXE, "doctor", "--root", str(root), "--sqlite-library", LIBRARY],
            cwd=root,
            env=environment,
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert human.returncode == 1, human
        assert human.stdout.startswith(f"Diagnostics: {root.resolve()}\n"), human.stdout
        assert SECRET not in human.stdout + human.stderr

    print("Installed doctor reports scoped discovery and SQLite state without running flows or revealing credential values")


if __name__ == "__main__":
    main()
