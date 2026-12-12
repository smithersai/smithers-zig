#!/usr/bin/env python3
"""Exercise installed transcript projections over a disposable SQLite journal."""

from contextlib import closing
import hashlib
import http.client
import json
import pathlib
import select
import sqlite3
import subprocess
import sys
import tempfile

secret = "synthetic-projection-fixture"
run = "projection-fixture"
other = "foreign-fixture"
selector = {"_tag": "transcript", "runId": run}
call_id = "cell-call-v1:" + "a" * 64


TIMEOUT = 12


def request(port, route, tag, payload, token=secret, headers=()):
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=TIMEOUT)
    fields = {"content-type": "application/x-ndjson"}
    if token is not None:
        fields["Authorization"] = f"Bearer {token}"
    request = {"_tag": "Request", "id": "1", "tag": tag, "headers": headers, "payload": payload}
    client.request("POST", route, json.dumps(request) + "\n", fields)
    return client, client.getresponse()

def read(client, reply, expected):
    with closing(client), closing(reply):
        assert reply.status == expected, reply.status
        return reply.read().decode()

def result(data):
    response, = [json.loads(line) for line in data.splitlines()]
    assert response["_tag"] == "Exit", response
    return response["exit"]

def frame(reply):
    message = json.loads(reply.readline(65536))
    assert message["_tag"] == "Chunk" and message["requestId"] == "1", message
    data, = message["values"]
    return data

def event(path, seq, kind, payload, partition=run):
    with sqlite3.connect(path) as db:
        db.execute("INSERT INTO flows_journal_events VALUES (?,?,?,?,?,?,?,?,?)",
                   (partition, seq, f"{partition}-{seq}", "fixture", seq, 500 + seq, kind, json.dumps(payload), "{}"))

def authoritative(phase, seq):
    inner = dict(version=1, phase=phase, callId=call_id, flowName="committed fixture",
                 identity=dict(runId=run, frame=2, cell="inert", ordinal=1, declaration="fixture", layers=["base"]))
    inner.update({"input": "fixture"} if phase == "invoked" else {"outcome": "success", "value": "receipt"})
    return dict(version=1, executionId="execution-fixture", generation=0, sequence=seq, emittedAtMs=580 + seq,
                eventType="flows.harness.call-fact.v1", sourceSequence=0,
                sourceId=f"call-fact-v1:{call_id}:{phase}", payload=inner)

def exercise(binary, library):
    with tempfile.TemporaryDirectory(prefix="smithers-action-projection-") as directory:
        state = pathlib.Path(directory) / "state.sqlite"
        sql = ["--state", str(state), "--sqlite-library", library]
        subprocess.run([binary, "init-state", *sql], check=True, timeout=TIMEOUT, capture_output=True,
                       env={"PATH": "/usr/bin:/bin"})

        with sqlite3.connect(state) as db:
            for partition in (run, other):
                key = "run-store/" + hashlib.sha256(partition.encode()).hexdigest()
                db.execute("INSERT INTO smithers_native_state VALUES (?,?,?)",
                           (key, 1, json.dumps({"runId": partition, "createdAtMs": 1}).encode()))

        event(state, 0, "control.agent.turn-opened", {"seat": "fixture-seat\r\nignored"})
        event(state, 1, "control.agent.cell-call-started", {"callId": call_id, "flowName": "provisional fixture"})
        event(state, 0, "control.agent.resolved", {"text": "foreign fixture"}, other)
        process = subprocess.Popen([binary, "serve", *sql, "--port", "0"], stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True,
                                   env={"PATH": "/usr/bin:/bin", "SMITHERS_TOKEN": secret})
        try:
            ready, _, _ = select.select([process.stdout], [], [], TIMEOUT)
            assert ready, "The gateway did not report its bind address"
            banner = process.stdout.readline().strip()
            assert banner.startswith("smithers-zig serve listening on http://127.0.0.1:"), banner
            port = int(banner.split(":")[-1])
            payload = {"selector": selector}
            unauthorized = read(*request(port, "/projections", "Projection.Snapshot", payload, token=None), 401)
            assert "unauthorized" in unauthorized
            mismatched = result(read(*request(port, "/projections", "Projection.Snapshot", payload,
                                             headers=[["authorization", "Bearer unrelated-fixture"]]), 200))
            assert mismatched["cause"][0]["error"]["_tag"] == "/control/Unauthorized", mismatched

            first = result(read(*request(port, "/projections", "Projection.Snapshot", payload), 200))["value"]
            assert first["rows"][0]["text"] == "turn opened · fixture-seat", first
            assert first["rows"][1]["text"] == "call provisional fixture", first
            assert first["cursor"]["value"] == 1 and first["cursor"]["offset"] == 0, first
            assert first["cursor"]["runId"] == run
            foreign_resume = {"selector": {"_tag": "transcript", "runId": other}, "after": first["cursor"]}
            denied = result(read(*request(port, "/projections", "Projection.Subscribe", foreign_resume), 200))
            assert denied["cause"][0]["error"]["code"] == "malformed_request", denied

            client, reply = request(port, "/projections", "Projection.Subscribe", payload)
            with closing(client), closing(reply):
                assert reply.status == 200 and reply.headers["Transfer-Encoding"] == "chunked", reply.headers
                assert frame(reply)["_tag"] == "snapshot-start"
                assert frame(reply)["row"]["text"] == "turn opened · fixture-seat"
                assert frame(reply)["row"]["text"] == "call provisional fixture"
                assert frame(reply)["_tag"] == "snapshot-end"
                event(state, 2, "control.engine.event", authoritative("invoked", 0))
                event(state, 3, "control.engine.event", authoritative("invoked", 1))
                event(state, 4, "control.engine.event", authoritative("settled", 2))
                reset = frame(reply)
                assert reset["_tag"] == "snapshot-start" and reset["cursor"]["value"] == 2, reset
                assert frame(reply)["row"]["text"] == "turn opened · fixture-seat"
                fixed = frame(reply)["row"]
                assert fixed["text"] == "call committed fixture" and fixed["sequence"] == 1, fixed
                assert frame(reply)["_tag"] == "snapshot-end"
                skipped = frame(reply)
                assert skipped["_tag"] == "delta" and skipped["delta"] == [] and skipped["cursor"]["value"] == 3, skipped
                settled = frame(reply)
                assert settled["delta"][0]["text"] == "  -> ok" and settled["cursor"]["value"] == 4, settled

            client, reply = request(port, "/projections", "Projection.Subscribe", {"selector": selector, "after": reset["cursor"]})
            with closing(client), closing(reply):
                assert reply.status == 200
                assert frame(reply) == skipped
                assert frame(reply) == settled

            watch = read(*request(port, "/rpc", "Watch", {"runId": run, "follow": False}), 200)
            kinds = [message["values"][0]["kind"] for line in watch.splitlines()
                     if (message := json.loads(line))["_tag"] == "Chunk"]
            assert kinds == ["control.agent.turn-opened", "control.agent.cell-call-started", "control.engine.event",
                             "control.engine.event", "control.engine.event"], kinds
            final = result(read(*request(port, "/projections", "Projection.Snapshot", payload), 200))["value"]
            assert [row["text"] for row in final["rows"]] == ["turn opened · fixture-seat", "call committed fixture", "  -> ok"]
            print("installed POST snapshot, live replacement, dropped record cursor, resume, foreign/missing authorization, raw Watch: passed")
        finally:
            if process.poll() is None:
                process.terminate()
            try:
                _, diagnostics = process.communicate(timeout=6)
            except subprocess.TimeoutExpired:
                process.kill()
                _, diagnostics = process.communicate(timeout=6)
            assert secret not in diagnostics


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("Usage: python3 test/serve_action_fact_watch_cli.py <installed-binary> <sqlite-library>")
    exercise(*sys.argv[1:])
