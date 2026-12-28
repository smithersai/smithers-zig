#!/usr/bin/env python3
"""Read and follow run logs through the installed CLI over a disposable database."""

from contextlib import closing, contextmanager
import hashlib
import http.client
import json
import pathlib
import select
import signal
import sqlite3
import subprocess
import sys
import tempfile

TIMEOUT = 20
ENV = {"PATH": "/usr/bin:/bin"}
RUN, QUIET, FOREIGN, ORPHAN = "logs-fixture", "quiet-fixture", "foreign-fixture", "journal-only-fixture"


def address(run):
    return "run-store/" + hashlib.sha256(run.encode()).hexdigest()


def document(run, status):
    snapshot = {"status": status}
    if status == "running":
        snapshot |= {"owner": {"host_id": "fixture", "pid": 1, "nonce": "fixture"}, "heartbeatAtMs": 1}
    return json.dumps({"runId": run, "createdAtMs": 1, "snapshot": snapshot,
                       "stateJson": json.dumps({"flowId": "fixture"})}).encode()


def put_event(db, run, seq, kind, payload):
    db.execute("INSERT INTO flows_journal_events VALUES (?,?,?,?,?,?,?,?,?)",
               (run, seq, f"{run}-{seq}", "fixture", seq, 500 + seq, kind, json.dumps(payload), "{}"))


def exercise(binary, library):
    with tempfile.TemporaryDirectory(prefix="smithers-run-logs-") as directory:
        state = pathlib.Path(directory) / "state.sqlite"
        sql = ["--state", str(state), "--sqlite-library", library]
        subprocess.run([binary, "init-state", *sql], check=True, timeout=TIMEOUT, capture_output=True, env=ENV)

        def write(action):
            with closing(sqlite3.connect(state, timeout=TIMEOUT)) as db, db:
                action(db)

        def row(run):
            with closing(sqlite3.connect(state, timeout=TIMEOUT)) as db:
                return db.execute("SELECT revision, payload FROM smithers_native_state WHERE id=?", (address(run),)).fetchone()

        def logs(*args, status=0):
            result = subprocess.run([binary, "runs", "logs", *args, *sql], capture_output=True, text=True, timeout=TIMEOUT, env=ENV)
            assert result.returncode == status, (args, result.returncode, result.stdout, result.stderr)
            return [json.loads(line) for line in result.stdout.splitlines()], result.stderr

        @contextmanager
        def follow(*args):
            # An unbuffered pipe: a buffered one can hold lines that select cannot see.
            with subprocess.Popen([binary, "runs", "logs", RUN, "--follow", *args, *sql],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0, env=ENV) as process:
                try:
                    yield process
                finally:
                    # A failed assertion must not wait for a follower that never ends.
                    if process.poll() is None:
                        process.kill()

        def line(process):
            ready, _, _ = select.select([process.stdout], [], [], TIMEOUT)
            assert ready, "The follower did not deliver an event"
            text = process.stdout.readline()
            assert text, ("The follower ended early", process.communicate(timeout=TIMEOUT)[1])
            return json.loads(text)

        def seed(db):
            for run in (RUN, QUIET, FOREIGN):
                db.execute("INSERT INTO smithers_native_state VALUES (?,?,?)", (address(run), 1, document(run, "running")))
            put_event(db, RUN, 0, "fixture.started", {"text": "line\r\n\x1b[31m", "unit": "\U0001f642 \u2028", "nothing": None})
            # One entry that expands to three events at the same sequence.
            put_event(db, RUN, 1, "flows/notifications/Promoted", {"boundary": "turn", "ids": ["one", "two"]})
            put_event(db, RUN, 2, "fixture.step", {"n": 2})
            put_event(db, FOREIGN, 0, "fixture.foreign", {"text": "must not appear"})
            put_event(db, ORPHAN, 0, "flows.alerts.probe.fixture", {"state": "failing"})

        write(seed)

        events, hint = logs(RUN)
        assert [event["kind"] for event in events] == [
            "fixture.started", "flows/notifications/Promoted", "control.steer.delivered", "control.steer.delivered", "fixture.step"]
        assert events[0] == {"cursor": {"sequence": 0}, "sequence": 0, "kind": "fixture.started", "runId": RUN, "occurredAt": 500,
                             "payload": {"text": "line\r\n\x1b[31m", "unit": "\U0001f642 \u2028", "nothing": None}}, events[0]
        assert [event["cursor"] for event in events[1:4]] == [{"sequence": 1, "offset": 0}, {"sequence": 1, "offset": 1}, {"sequence": 1}]
        assert hint == "" and logs(RUN, "--json")[0] == events

        # Following the printed cursor one event at a time rebuilds the history.
        pages, cursor = [], []
        for _ in events:
            page, hint = logs(RUN, "--limit", "1", *cursor)
            pages += page
            if not hint:
                break
            cursor = hint.strip().split("continue with ")[1].split()
        assert pages == events and hint == "", (pages, hint)
        assert logs(RUN, "--after", "1")[0] == events[4:]
        assert logs(RUN, "--after", "1", "--after-offset", "0")[0] == events[2:]
        assert logs(RUN, "--after", "2") == ([], "")

        # A quiet run is an empty success. An absent run is a typed failure in both modes.
        assert logs(QUIET) == ([], "")
        for mode in ((), ("--follow",)):
            (fault,), _ = logs("missing-fixture", *mode, status=1)
            assert fault == {"_tag": "/control/RunNotFound", "code": "run_not_found", "runId": "missing-fixture"}
        # Journal-only partitions, such as alert owners, are readable and never keep a follower waiting.
        for mode in ((), ("--follow",)):
            assert [event["kind"] for event in logs(ORPHAN, *mode)[0]] == ["flows.alerts.probe.fixture"]
        (fault,), _ = logs("x" * 1025, status=1)
        assert fault["code"] == "invalid_input", fault
        for args in ((), (RUN, "extra"), (RUN, "--limit", "0"), (RUN, "--limit", "10001"), (RUN, "--after", "-1"),
                     (RUN, "--after-offset", "1"), (RUN, "--limit", "1", "--limit", "2"), (RUN, "--unknown", "1")):
            assert logs(*args, status=1)[0] == []

        # The gateway's Watch and the local command agree on every event.
        gateway = subprocess.Popen([binary, "serve", *sql, "--port", "0"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=ENV)
        try:
            assert select.select([gateway.stdout], [], [], TIMEOUT)[0], "The gateway did not report its bind address"
            port = int(gateway.stdout.readline().strip().split(":")[-1])
            request = {"_tag": "Request", "id": "1", "tag": "Watch", "headers": [], "payload": {"runId": RUN, "follow": False}}
            with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=TIMEOUT)) as client:
                client.request("POST", "/rpc", json.dumps(request) + "\n", {"content-type": "application/x-ndjson"})
                frames = [json.loads(frame) for frame in client.getresponse().read().splitlines()]
            assert [value for frame in frames if frame["_tag"] == "Chunk" for value in frame["values"]] == events
        finally:
            gateway.terminate()
            gateway.communicate(timeout=TIMEOUT)

        # A live run keeps the follower open. Interrupting it changes nothing.
        before = row(RUN)
        with follow() as process:
            assert [line(process) for _ in events] == events
            try:
                process.wait(timeout=3)
                raise AssertionError("The follower ended while its run was running")
            except subprocess.TimeoutExpired:
                process.send_signal(signal.SIGINT)
            assert process.wait(timeout=TIMEOUT) != 0
        assert row(RUN) == before

        with follow("--after", "2", "--limit", "1") as process:
            write(lambda db: put_event(db, RUN, 3, "fixture.live", {"n": 3}))
            assert line(process)["kind"] == "fixture.live"
            assert process.communicate(timeout=TIMEOUT)[1] == b"" and process.returncode == 0

        # A reader waits for another process that holds the database, both when it
        # opens the file and when it looks for more events.
        @contextmanager
        def locked():
            with closing(sqlite3.connect(state, timeout=TIMEOUT, isolation_level=None)) as db:
                assert db.execute("PRAGMA journal_mode").fetchone() == ("delete",)
                db.execute("BEGIN EXCLUSIVE")
                yield db
                db.execute("COMMIT")

        def waits(process):
            try:
                process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                return
            raise AssertionError(("The reader did not wait for the lock", process.communicate()))

        with locked():
            process = subprocess.Popen([binary, "runs", "logs", RUN, *sql], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV)
            waits(process)
        output, diagnostics = process.communicate(timeout=TIMEOUT)
        assert process.returncode == 0 and len(output.splitlines()) == len(events) + 1, (output, diagnostics)
        with follow("--after", "2", "--limit", "2") as process:
            assert line(process)["kind"] == "fixture.live"
            with locked() as db:
                waits(process)
                put_event(db, RUN, 4, "fixture.unlocked", {})
            assert line(process)["kind"] == "fixture.unlocked"
            # A read that hit the lock and was retried leaves a warning.
            assert process.communicate(timeout=TIMEOUT)[1] == b"" and process.returncode == 0

        # A followed read that stops at its limit names the cursor too.
        with follow("--limit", "1") as process:
            output, diagnostics = process.communicate(timeout=TIMEOUT)
            assert process.returncode == 0 and json.loads(output) == events[0], (output, diagnostics)
            assert diagnostics.endswith(b"continue with --after 0\n"), diagnostics

        for sequence, status in ((5, "completed"), (6, "failed"), (7, "cancelled")):
            write(lambda db: db.execute("UPDATE smithers_native_state SET revision=revision+1, payload=? WHERE id=?",
                                        (document(RUN, "running"), address(RUN))))
            with follow("--after", str(sequence - 1)) as process:
                def settle(db):
                    put_event(db, RUN, sequence, "fixture.settled", {"status": status})
                    db.execute("UPDATE smithers_native_state SET revision=revision+1, payload=? WHERE id=?", (document(RUN, status), address(RUN)))

                write(settle)
                output, diagnostics = process.communicate(timeout=TIMEOUT)
                assert process.returncode == 0, diagnostics
                (last,) = [json.loads(text) for text in output.splitlines()]
                assert last["payload"] == {"status": status} and last["sequence"] == sequence
        print("installed run logs, page cursors, Watch agreement, live follow, settlement and refusals: passed")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("Usage: python3 test/run_logs_cli.py <installed-binary> <sqlite-library>")
    exercise(*sys.argv[1:])
