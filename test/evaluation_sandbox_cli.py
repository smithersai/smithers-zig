"""Execute an authored project eval through the installed Code Mode sandbox."""

import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory


def verify(binary, library, zig, bubblewrap, scratch):
    root = scratch / "project"
    suites = root / "evals"
    suites.mkdir(parents=True)
    module = suites / "echo.eval.zig"
    shutil.copyfile("examples/echo.eval.zig", module)
    jail = scratch / "cells"
    jail.mkdir(mode=0o700)
    env = {
        **os.environ,
        "SMITHERS_ZIG_ROOT": zig,
        "SMITHERS_BUBBLEWRAP": bubblewrap,
        "SMITHERS_CODEMODE_SCRATCH": str(jail),
    }

    def invoke(*args, status=0):
        result = subprocess.run(
            (binary, "eval", *args, "--root", str(root)),
            env=env,
            capture_output=True,
            text=True,
            timeout=180,
        )
        assert result.returncode == status, (args, result.stdout, result.stderr)
        return json.loads(result.stdout)

    first = invoke(
        "run", "echo", "--run-id", "demo", "--sqlite-library", library,
        "--at", "2026-01-01T00:00:00.000Z", "--output", "reports/echo.json",
    )
    assert first["suite"] == "echo"
    assert [row["score"] for row in first["observations"]] == [1, 1]
    assert [row["scorerName"] for row in first["observations"]] == ["exact", "greeting"]
    run_file = Path(first["file"])
    original = run_file.read_bytes()
    report_file = root / "reports" / "echo.json"
    assert original == report_file.read_bytes()
    with sqlite3.connect(root / ".flows" / "engine.db") as database:
        assert database.execute("SELECT count(*) FROM smithers_native_state").fetchone() == (1,)
        assert database.execute("SELECT count(*) FROM flows_scores").fetchone() == (2,)
    database.close()

    source = module.read_text()
    module.write_text('@compileError("an occupied identity must be refused before compiling");')
    occupied = invoke("run", "echo", "--run-id", "demo", "--sqlite-library", library, status=5)
    assert occupied["code"] == "eval_run_exists"
    assert run_file.read_bytes() == original

    run_file.unlink()
    module.write_text(source)
    replay = invoke(
        "run", "evals/echo.eval.zig", "--run-id", "demo", "--sqlite-library", library,
        "--at", "2026-11-01T00:00:00.000Z",
    )
    assert replay["observations"] == first["observations"]
    assert run_file.read_bytes() == original
    with sqlite3.connect(root / ".flows" / "engine.db") as database:
        assert database.execute("SELECT count(*) FROM flows_scores").fetchone() == (2,)
    database.close()
    print("Installed Zig evaluation module, native score writes, no-clobber artifact, and durable replay passed")


if __name__ == "__main__":
    binary, library, zig, bubblewrap = (str(Path(argument).resolve()) for argument in sys.argv[1:])
    with TemporaryDirectory(prefix="smithers-evaluation-sandbox-") as scratch:
        verify(binary, library, zig, bubblewrap, Path(scratch).resolve())
