"""Run the installed Linux gateway against a synthetic loopback model and private SQLite."""
import argparse
import contextlib
import hashlib
import http.client
import http.server
import json
import pathlib
import select
import sqlite3
import subprocess
import tempfile
import threading
import time

GATEWAY_BEARER = "synthetic-native-gateway"
MODEL_BEARER = "synthetic-native-provider"
FLOW_ID = "fixture-markdown"
EVENT_FLOW = "fixture-event"
APPROVAL_FLOW = "fixture-approval"
CANCEL_FLOW = "fixture-cancel"

SOURCE = """```zig
const std = @import("std");
const sdk = @import("smithers");
pub fn main(init: std.process.Init) !void {
    var input: std.Io.Reader = .fixed("");
    var output = std.Io.File.stdout().writerStreaming(init.io, &.{});
    const client: sdk.Client = .{ .input = &input, .output = &output.interface };
    try client.done(.{ .value = 17 });
}
```
"""
PARK_SOURCE = SOURCE.replace('try client.done(.{ .value = 17 });', 'try client.park(.event, "Synthetic wait");')
APPROVAL_SOURCE = PARK_SOURCE.replace('.event, "Synthetic wait"', '.approval, "Synthetic confirmation"')

class Model(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        if self.path != "/v1/chat/completions" or self.headers.get("Authorization") != f"Bearer {MODEL_BEARER}":
            self.send_error(401)
            return
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        request = json.loads(raw)
        if request["model"] != "fixture" or request["stream"] is not True or request.get("tools") or request.get("max_tokens") != 4096:
            self.send_error(422)
            return
        prompt = "\n".join(item["content"] for item in request["messages"])
        if "synthetic Markdown" not in prompt:
            self.send_error(422)
            return
        source = SOURCE
        if "synthetic Markdown event" in prompt:
            if 'Resume input (JSON data)\n{"n":41,"present":null}' in prompt:
                source = SOURCE.replace("value = 17", "value = 41")
            elif "Resume input (JSON data)" in prompt:
                self.send_error(422)
                return
            else:
                source = PARK_SOURCE
                if self.server.hold_event:
                    self.server.event_request.set()
                    if not self.server.release_event.wait(10):
                        self.send_error(504)
                        return
        if "synthetic Markdown approval" in prompt:
            if 'Resume input (JSON data)\ntrue' in prompt:
                source = SOURCE.replace("value = 17", "value = 42")
            elif 'Resume input (JSON data)\nfalse' in prompt:
                source = SOURCE.replace("value = 17", "value = 13")
            else:
                source = APPROVAL_SOURCE
        if "synthetic Markdown cancel" in prompt:
            self.server.cancel_request.set()
            if not self.server.release_cancel.wait(10):
                self.send_error(504)
                return
        self.server.calls += 1
        events = [
            {"choices": [{"index": 0, "delta": {"content": source}}]},
            {"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]},
        ]
        body = ("".join("data: " + json.dumps(item) + "\n\n" for item in events) + "data: [DONE]\n\n").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def rpc(port, tag, payload):
    request = {"_tag": "Request", "id": "q", "tag": tag, "headers": [], "payload": payload}
    with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as connection:
        connection.request("POST", "/rpc", json.dumps(request) + "\n", {"Authorization": f"Bearer {GATEWAY_BEARER}"})
        response = connection.getresponse()
        body = response.read()
    assert response.status == 200, response.status
    return json.loads(body)["exit"]


def call(port, tag, payload):
    exit = rpc(port, tag, payload)
    assert exit["_tag"] == "Success", exit
    return exit["value"]


def settled(workspace, run, expected):
    deadline = time.monotonic() + 35
    address = "run-store/" + hashlib.sha256(run.encode()).hexdigest()
    while time.monotonic() < deadline:
        with sqlite3.connect(workspace) as sql:
            row = sql.execute(
                "SELECT json_extract(CAST(payload AS TEXT),'$.stateJson') FROM smithers_native_state "
                "WHERE id=?", (address,),
            ).fetchone()
        if row:
            result = json.loads(row[0])
            if result["status"] == expected:
                return result
            if result["status"] in {"completed", "failed", "cancelled"}:
                raise RuntimeError(f"run {run} settled as {result['status']} while waiting for {expected}")
        time.sleep(0.1)
    raise RuntimeError(f"run {run} failed to settle")


def approval_request(workspace, run):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        with sqlite3.connect(workspace) as sql:
            rows = sql.execute(
                "SELECT payload_json FROM flows_journal_events WHERE run_id=? AND event_type='control.approval.requested'",
                (run,),
            ).fetchall()
        if rows:
            assert len(rows) == 1
            return json.loads(rows[0][0])["payload"]
        time.sleep(0.1)
    raise RuntimeError(f"run {run} did not publish a confirmation request")


@contextlib.contextmanager
def gateway(command, environment):
    with subprocess.Popen(command, env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as process:
        passed = False
        try:
            assert select.select([process.stdout], [], [], 18)[0], "gateway startup timed out"
            address = process.stdout.readline().strip()
            if not address:
                raise RuntimeError(process.stderr.read(2048))
            yield int(address.rsplit(":", 1)[-1])
            passed = True
        finally:
            if process.poll() is None:
                process.terminate()
            _, diagnostics = process.communicate(timeout=7)
            assert MODEL_BEARER not in diagnostics and GATEWAY_BEARER not in diagnostics
            if passed and process.returncode not in {143, -15}:
                raise RuntimeError(diagnostics)


def exercise(args, server):
    with tempfile.TemporaryDirectory(prefix="smithers-markdown-") as tmp:
        root = pathlib.Path(tmp)
        workspace = root / "state.sqlite"
        create = [args.binary, "init-state", "--state", str(workspace), "--sqlite-library", args.sqlite]
        initialized = subprocess.run(create, capture_output=True, text=True, timeout=10)
        assert initialized.returncode == 0, initialized.stderr
        assert workspace.stat().st_mode & 0o777 == 0o600
        original = workspace.read_bytes()
        repeated = subprocess.run(create, capture_output=True, text=True, timeout=10)
        assert repeated.returncode != 0 and "PathAlreadyExists" in repeated.stderr
        assert workspace.read_bytes() == original
        assert sorted(entry.name for entry in root.iterdir()) == ["state.sqlite"]
        flows = root / "flows"
        folder = flows / FLOW_ID
        folder.mkdir(parents=True)
        scratch = root / "scratch"
        scratch.mkdir(mode=0o700)
        source = folder / "flow.mdx"
        model_port = server.server_port
        resource = f"http://127.0.0.1:{model_port}/fixture"
        source.write_text(
            f'---\ndescription: Local model fixture\nmodel: fixture-seat\ncapabilities: ["model:call:{resource}"]\n---\n'
            "Run the synthetic Markdown fixture.\n"
        )
        refused_flow = "fixture-wrong-model"
        other = flows / refused_flow
        other.mkdir()
        (other / "flow.mdx").write_text(source.read_text().replace(resource, resource + "-elsewhere"))
        event = flows / EVENT_FLOW
        event.mkdir()
        (event / "flow.mdx").write_text(source.read_text().replace("synthetic Markdown fixture", "synthetic Markdown event fixture"))
        approval = flows / APPROVAL_FLOW
        approval.mkdir()
        (approval / "flow.mdx").write_text(source.read_text().replace("synthetic Markdown fixture", "synthetic Markdown approval fixture"))
        cancel = flows / CANCEL_FLOW
        cancel.mkdir()
        (cancel / "flow.mdx").write_text(source.read_text().replace("synthetic Markdown fixture", "synthetic Markdown cancel fixture"))
        environment = {
            "PATH": "/usr/bin:/bin",
            "SMITHERS_TOKEN": GATEWAY_BEARER,
            "SMITHERS_MARKDOWN_MODEL_URL": f"http://127.0.0.1:{model_port}/v1/chat/completions",
            "SMITHERS_MARKDOWN_MODEL_TOKEN": MODEL_BEARER,
            "SMITHERS_MARKDOWN_MODEL": "fixture",
            "SMITHERS_MARKDOWN_SEAT": "fixture-seat",
            "SMITHERS_ZIG_ROOT": args.zig_root,
            "SMITHERS_BUBBLEWRAP": args.bwrap,
            "SMITHERS_CODEMODE_SCRATCH": str(scratch),
        }
        command = [
            args.binary, "serve", "--state", str(workspace), "--sqlite-library", args.sqlite,
            "--port", "0", "--flow-root", str(flows), "--write-control",
            "--allow-plan-decisions", "--run-markdown",
            "--allow-node-decisions",
        ]
        legacy = root / "legacy.sqlite"
        with contextlib.closing(sqlite3.connect(legacy)) as connection:
            connection.execute("CREATE TABLE legacy_runs (id TEXT PRIMARY KEY)")
        obsolete = command.copy()
        obsolete[obsolete.index("--state") + 1] = str(legacy)
        unsupported = subprocess.run(obsolete, capture_output=True, text=True, env=environment, timeout=5)
        assert unsupported.returncode != 0 and "UnsupportedDatabaseFile" in unsupported.stderr
        with contextlib.closing(sqlite3.connect(legacy)) as connection:
            assert connection.execute("PRAGMA journal_mode").fetchone() == ("delete",)
        bad = subprocess.run(command + ["--listen"], capture_output=True, text=True, env=environment, timeout=5)
        assert bad.returncode != 0 and "InvalidArguments" in bad.stderr
        public_scratch = root / "public-scratch"
        public_scratch.mkdir()
        public_scratch.chmod(0o755)
        rejected = subprocess.run(command, capture_output=True, text=True, timeout=10, env={
            **environment, "SMITHERS_CODEMODE_SCRATCH": str(public_scratch),
        })
        assert rejected.returncode != 0 and "listening" not in rejected.stdout and server.calls == 0
        with gateway(command, environment) as port:
            with contextlib.closing(sqlite3.connect(workspace)) as connection:
                assert connection.execute("PRAGMA journal_mode").fetchone() == ("wal",)
            card = call(port, "Plan", {"flowId": FLOW_ID, "idempotencyKey": "p", "input": {"args": "test"}})
            request = {"_tag": "Plan", "planId": card["planId"], "digest": card["digest"], "envelope": card["envelope"], "idempotencyKey": "run"}
            assert call(port, "Run", request)["_tag"] == "Parked"
            assert server.calls == 0
            assert call(port, "Approve", card["approval"])["_tag"] == "Accepted"
            unreachable = call(port, "Plan", {"flowId": refused_flow, "idempotencyKey": "other", "input": {"args": "test"}})
            assert call(port, "Approve", unreachable["approval"])["_tag"] == "Accepted"
            denied = rpc(port, "Run", {
                "_tag": "Plan", "planId": unreachable["planId"], "digest": unreachable["digest"],
                "envelope": unreachable["envelope"], "idempotencyKey": "out-of-scope-run",
            })
            assert denied["_tag"] == "Failure" and "Unauthorized" in json.dumps(denied), denied
            assert server.calls == 0
            accepted = call(port, "Run", request)
            assert accepted["_tag"] == "Accepted", accepted
            run_id = accepted["runId"]
            assert run_id == "run-1"
            assert settled(workspace, run_id, "completed")["result"] == {"value": 17}
            assert call(port, "Run", request)["_tag"] == "AlreadyApplied"
            assert server.calls == 1

            retry = {"_tag": "Retry", "runId": run_id, "step": FLOW_ID, "idempotencyKey": "retry"}
            again = call(port, "Run", retry)
            assert again["_tag"] == "Accepted"
            assert again["runId"] != run_id
            state = settled(workspace, again["runId"], "completed")
            assert state["retryOf"] == {"runId": run_id, "step": FLOW_ID}
            assert state["result"] == {"value": 17}
            assert call(port, "Run", retry)["_tag"] == "AlreadyApplied"
            assert server.calls == 2

            card = call(port, "Plan", {"flowId": EVENT_FLOW, "idempotencyKey": "event-plan", "input": {"args": "signal"}})
            assert call(port, "Approve", card["approval"])["_tag"] == "Accepted"
            event_run = call(port, "Run", {
                "_tag": "Plan", "planId": card["planId"], "digest": card["digest"], "envelope": card["envelope"],
                "idempotencyKey": "event-run",
            })["runId"]
            parked = settled(workspace, event_run, "suspended")
            assert parked["waiting"]["reason"] == "event" and server.calls == 3
            too_large = rpc(port, "Signal", {
                "runId": event_run, "idempotencyKey": "event-too-large",
                "signal": {"name": "cell-event", "payload": "x" * (16 * 1024)},
            })
            assert too_large["_tag"] == "Failure" and "NoMatchingWait" in json.dumps(too_large), too_large
            assert settled(workspace, event_run, "suspended")["waiting"]["token"] == parked["waiting"]["token"]
            signal = {
                "runId": event_run, "idempotencyKey": "event-accepted",
                "signal": {"name": "cell-event", "payload": {"present": None, "n": 41}},
            }
            accepted = call(port, "Signal", signal)
            assert accepted["_tag"] == "Accepted"
            assert settled(workspace, event_run, "completed")["result"] == {"value": 41}
            assert server.calls == 4

            server.hold_event = True
            queued_run = call(port, "Run", {
                "_tag": "Plan", "planId": card["planId"], "digest": card["digest"], "envelope": card["envelope"],
                "idempotencyKey": "event-queued-run",
            })["runId"]
            try:
                assert server.event_request.wait(5), "provider did not hold the first frame"
                assert call(port, "Signal", {
                    "runId": queued_run, "idempotencyKey": "event-early",
                    "signal": {"name": "cell-event", "payload": {"present": None, "n": 41}},
                })["_tag"] == "Accepted"
                with sqlite3.connect(workspace) as sql:
                    assert sql.execute("SELECT state FROM control_signal_commands WHERE run_id=?", (queued_run,)).fetchone() == ("pending",)
            finally:
                server.release_event.set()
            assert settled(workspace, queued_run, "completed")["result"] == {"value": 41}
            assert server.calls == 6

        with gateway(command, environment) as port:
            assert call(port, "Run", request)["_tag"] == "AlreadyApplied"
            assert call(port, "Run", retry)["_tag"] == "AlreadyApplied"
            assert call(port, "Signal", signal)["_tag"] == "AlreadyApplied"
            assert server.calls == 6

            card = call(port, "Plan", {"flowId": APPROVAL_FLOW, "idempotencyKey": "approval-plan", "input": {"args": "confirmation"}})
            assert call(port, "Approve", card["approval"])["_tag"] == "Accepted"
            for verdict, result in [("Approve", 42), ("Deny", 13)]:
                confirmation = call(port, "Run", {
                    "_tag": "Plan", "planId": card["planId"], "digest": card["digest"], "envelope": card["envelope"],
                    "idempotencyKey": f"native-{verdict}",
                })["runId"]
                held = settled(workspace, confirmation, "suspended")
                assert held["waiting"]["reason"] == "approval"
                decision = approval_request(workspace, confirmation)
                assert decision["target"]["runId"] == confirmation
                stale = {**decision, "target": {**decision["target"], "digest": "stale"}}
                refused = rpc(port, verdict, stale)
                assert refused["_tag"] == "Failure" and "PlanDigestMismatch" in json.dumps(refused), refused
                if verdict == "Approve":
                    with sqlite3.connect(workspace) as sql:
                        sql.execute("CREATE TRIGGER blocked_confirmation BEFORE DELETE ON control_run_resumes "
                                    "BEGIN SELECT RAISE(ABORT, 'synthetic acknowledgment failure'); END")
                    blocked = rpc(port, verdict, decision)
                    assert blocked["_tag"] == "Failure" and "PersistenceError" in json.dumps(blocked), blocked
                    assert settled(workspace, confirmation, "suspended")["waiting"]["token"] == held["waiting"]["token"]
                    with sqlite3.connect(workspace) as sql:
                        assert sql.execute("SELECT COUNT(*) FROM control_run_resumes WHERE run_id=?", (confirmation,)).fetchone() == (1,)
                        sql.execute("DROP TRIGGER blocked_confirmation")
                    assert call(port, verdict, decision)["_tag"] == "AlreadyApplied"
                else:
                    assert call(port, verdict, decision)["_tag"] == "Accepted"
                assert settled(workspace, confirmation, "completed")["result"] == {"value": result}
                with sqlite3.connect(workspace) as sql:
                    assert sql.execute("SELECT COUNT(*) FROM control_run_resumes WHERE run_id=?", (confirmation,)).fetchone() == (0,)
            assert server.calls == 10

            card = call(port, "Plan", {"flowId": CANCEL_FLOW, "idempotencyKey": "cancel-plan", "input": {"args": "cancel"}})
            assert call(port, "Approve", card["approval"])["_tag"] == "Accepted"
            active = call(port, "Run", {
                "_tag": "Plan", "planId": card["planId"], "digest": card["digest"], "envelope": card["envelope"],
                "idempotencyKey": "cancel-run",
            })["runId"]
            cancellation = {"runId": active, "idempotencyKey": "cancel-active"}
            try:
                assert server.cancel_request.wait(5), "provider did not hold the cancelled run"
                assert call(port, "Cancel", cancellation)["_tag"] == "Accepted"
                queued = call(port, "Run", {**request, "idempotencyKey": "after-cancel"})["runId"]
            finally:
                server.release_cancel.set()
            settled(workspace, active, "cancelled")
            assert settled(workspace, queued, "completed")["result"] == {"value": 17}
            repeated = call(port, "Cancel", cancellation)
            assert repeated["_tag"] == "Terminal" and repeated["status"] == "cancelled", repeated
            assert server.calls == 12
        assert not list(scratch.iterdir())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("sqlite")
    parser.add_argument("zig_root")
    parser.add_argument("bwrap")
    args = parser.parse_args()
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Model) as server:
        server.calls = 0
        server.hold_event = False
        server.event_request = threading.Event()
        server.release_event = threading.Event()
        server.cancel_request = threading.Event()
        server.release_cancel = threading.Event()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            exercise(args, server)
        finally:
            server.shutdown()
            thread.join()
    print("Installed gateway compiled Zig for Markdown runs, retry, signals, confirmations and cancellation")


if __name__ == "__main__":
    main()
