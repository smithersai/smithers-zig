"""Exercise an installed Control client against isolated NDJSON HTTP servers."""

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import select
import subprocess
import sys
import tempfile
from threading import Thread


EXE = str(Path(sys.argv[1]).resolve())
SQLITE = sys.argv[2]
TOKEN = "synthetic-smithers-control-bearer"
ENVIRONMENT = {"PATH": "/usr/bin:/bin", "SMITHERS_TOKEN": TOKEN}


def run(root, *args, env=None, code=0):
    result = subprocess.run(
        [EXE, *args], cwd=root, env=ENVIRONMENT if env is None else env,
        capture_output=True, text=True, timeout=15,
    )
    assert TOKEN not in result.stdout + result.stderr
    assert result.returncode == code, (result.returncode, result.stdout, result.stderr)
    return result


def frame(request, exit):
    return (json.dumps({"_tag": "Exit", "requestId": request, "exit": exit}) + "\n").encode()


class Fixture(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.calls.append((self.path, None))
        self.respond(b"unexpected GET", 400)

    def do_POST(self):
        mode = self.server.mode
        message = json.loads(self.rfile.read(int(self.headers["content-length"])))
        auth = self.headers.get("authorization")
        self.server.calls.append((self.path, message))
        if (self.path != "/prefix/rpc?mode=test" or self.headers.get("content-type") != "application/x-ndjson"
                or auth != f"Bearer {TOKEN}"):
            self.respond(b"invalid request headers", 400)
            return
        if mode == "redirect":
            self.respond(b"", 307, {"location": f"http://127.0.0.1:{self.server.server_port}/never-follow"})
            return
        if mode == "unauthorized-http":
            self.respond(b"", 401)
            return
        if mode == "oversize-http":
            self.respond(b"", 200, {"content-length": str(16 * 1024 * 1024 + 1)})
            return
        if mode == "unauthorized-rpc":
            error = {"_tag": "/control/Unauthorized", "code": "unauthorized", "message": TOKEN}
            self.respond(frame(message["id"], {"_tag": "Failure", "cause": [{"_tag": "Fail", "error": error}]}))
            return

        cursor = message["payload"].get("cursor")
        warning = {"code": "retired_root", "path": "/old/flows", "name": "earliest", "message": "Retired root"}
        if mode == "empty":
            page = {"_tag": "flows", "items": []}
        elif mode == "full":
            start = int(cursor or 0)
            end = start + message["payload"]["limit"]
            page = {
                "_tag": "flows",
                "items": [{"flowId": str(i), "description": "flow"} for i in range(start, end)],
            }
            if end < 50_000:
                page["nextCursor"] = str(end)
        elif cursor is None:
            page = {
                "_tag": "flows",
                "items": [
                    {"flowId": "first", "description": "First flow", "inputSchema": {"type": "string"}},
                    {"flowId": "system/internal", "description": "Hidden"},
                ],
                "warnings": [{**warning, "cause": {"_tag": "Error", "message": TOKEN}}],
                "nextCursor": "opaque:2",
            }
        else:
            page = {
                "_tag": "flows",
                "items": [{"flowId": "second", "description": "Second flow"}],
                "warnings": [{**warning, "name": "duplicate"}, {"code": "unreadable", "path": "/later", "message": "Unreadable"}],
            }
        identifier = message["id"]
        if mode == "wrong-id":
            identifier += 1
        if mode == "repeat-cursor":
            page["nextCursor"] = "opaque:2"
        if mode == "wrong-page":
            page["_tag"] = "runs"
        if mode == "unknown-warning":
            page["warnings"][0]["code"] = "unknown"
        encoded = frame(identifier, {"_tag": "Success", "value": page})
        if mode == "truncated":
            encoded = encoded[:-1]
        elif mode == "duplicate-exit":
            encoded += encoded
        elif mode == "short-content-length":
            self.respond(encoded, headers={"content-length": str(len(encoded) + 17)})
            return
        self.respond(encoded)

    def respond(self, body, status=200, headers=None):
        headers = {} if headers is None else headers
        self.send_response(status)
        self.send_header("content-type", "application/x-ndjson")
        self.send_header("content-length", headers.pop("content-length", str(len(body))))
        self.send_header("connection", "close")
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)


@contextmanager
def gateway(root):
    state = root / "state.sqlite"
    sql = ["--state", str(state), "--sqlite-library", SQLITE]
    run(root, "init-state", *sql)
    flows = root / "flows"
    discovery = flows / "gateway"
    discovery.mkdir(parents=True)
    (discovery / "flow.mdx").write_text("---\ndescription: Discovered through the Zig gateway\n---\nFixture body\n")
    with subprocess.Popen([EXE, "serve", *sql, "--port", "0", "--flow-root", str(flows)],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=ENVIRONMENT) as process:
        started = False
        try:
            assert select.select([process.stdout], [], [], 15)[0], "gateway startup timed out"
            banner = process.stdout.readline().strip()
            prefix = "smithers-zig serve listening on "
            assert banner.startswith(prefix), banner
            started = True
            yield banner[len(prefix):]
        finally:
            if process.poll() is None:
                process.terminate()
            _, diagnostics = process.communicate(timeout=10)
            assert TOKEN not in diagnostics
            if not started and diagnostics:
                print(diagnostics.strip(), file=sys.stderr)


def main():
    with tempfile.TemporaryDirectory(prefix="smithers-zig-remote-list-") as directory:
        root = Path(directory).resolve()
        client_root = root / "client"
        client_root.mkdir()
        with ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as server:
            server.calls = []
            server.mode = "ok"
            worker = Thread(target=server.serve_forever, daemon=True)
            worker.start()
            address = f"http://127.0.0.1:{server.server_port}/prefix///?mode=test#discard"
            try:
                env = {**ENVIRONMENT, "SMITHERS_REMOTE": "invalid-env-would-fail", "SMITHERS_TOKEN": f" {TOKEN} \t"}
                listing = json.loads(run(client_root, "--json", "--remote", address, "flow", "list", env=env).stdout)
                assert listing == {
                    "_tag": "flows",
                    "items": [
                        {"flowId": "first", "description": "First flow", "inputSchema": {"type": "string"}},
                        {"flowId": "second", "description": "Second flow"},
                    ],
                    "warnings": [
                        {"code": "retired_root", "path": "/old/flows", "name": "earliest", "message": "Retired root"},
                        {"code": "unreadable", "path": "/later", "message": "Unreadable"},
                    ],
                }, listing
                traces = [message for _, message in server.calls]
                expected = [
                    {"_tag": "Request", "id": 0, "tag": "List", "headers": [], "payload": {"_tag": "flows", "limit": 500}},
                    {"_tag": "Request", "id": 1, "tag": "List", "headers": [], "payload": {"_tag": "flows", "limit": 500, "cursor": "opaque:2"}},
                ]
                assert traces == expected, traces
                human = run(client_root, "workflow", "list", env={**ENVIRONMENT, "SMITHERS_REMOTE": address}).stdout
                assert human == "  first   First flow\n  second  Second flow\nRetired root\n", human
                factory = client_root / ".smithers" / "factory.json"
                factory.parent.mkdir()
                projection = {
                    "summary": "Remote catalog", "flows": [], "on": [],
                    "github": {"mirror": "none", "issues": "none", "changes": "none"},
                }
                factory.write_text(json.dumps(projection))
                assert json.loads(run(client_root, "ls", "--remote", address, "--json").stdout) == listing
                projection["flows"].append({
                    "id": "first", "description": "Local", "summary": "Featured remote", "featured": True,
                    "kind": "mdx", "path": "first", "model": None, "modelInvocable": True, "capabilities": [],
                })
                factory.write_text(json.dumps(projection))
                featured = json.loads(run(client_root, "ls", "--remote", address, "--json").stdout)
                assert featured["items"][0] == {**listing["items"][0], "featured": True, "summary": "Featured remote"}, featured
                factory.unlink()
                server.mode = "empty"
                assert run(client_root, "ls", "--remote", address).stdout == "No remote flows found.\n"
                server.mode = "full"
                server.calls.clear()
                full = json.loads(run(client_root, "ls", "--remote", address, "--json").stdout)
                assert len(server.calls) == 100 and len(full["items"]) == 50_000
                assert full["items"][-1]["flowId"] == "49999"
                for mode, failure in {
                    "redirect": "ProtocolFailed", "unauthorized-http": "Unauthorized", "unauthorized-rpc": "Unauthorized",
                    "wrong-id": "UnexpectedReply", "wrong-page": "UnexpectedFlowListing", "truncated": "ProtocolFailed",
                    "duplicate-exit": "UnexpectedReply", "oversize-http": "ProtocolFailed",
                    "short-content-length": "ProtocolFailed",
                    "repeat-cursor": "RepeatedFlowListingCursor", "unknown-warning": "UnexpectedFlowListing",
                }.items():
                    server.mode = mode
                    server.calls.clear()
                    denied = run(client_root, "ls", "--remote", address, "--json", code=1)
                    assert denied.stdout == "" and failure in denied.stderr, (mode, denied.stderr)
                    assert len(server.calls) == (2 if mode == "repeat-cursor" else 1), (mode, server.calls)
                server.calls.clear()
                wrong = run(client_root, "--remote", address, "ls", "--remote", address, code=2)
                assert "Usage:" in wrong.stdout and not server.calls
                rejected = run(client_root, "ls", "--remote", address, env={**ENVIRONMENT, "SMITHERS_TOKEN": "bad\r\ncredential"}, code=1)
                assert "InvalidRemoteCredential" in rejected.stderr and not server.calls
            finally:
                server.shutdown()
                worker.join(timeout=5)
        assert not (client_root / ".flows").exists()
        with gateway(root) as address:
            listing = json.loads(run(client_root, "--remote", address, "ls", "--json").stdout)
            assert [(item["flowId"], item["description"]) for item in listing["items"]] == [
                ("gateway", "Discovered through the Zig gateway")
            ], listing
            assert listing["items"][0]["inputSchema"]["schema"]["properties"]["args"]["type"] == "string", listing
            failure = run(client_root, "ls", "--remote", address, env={"PATH": "/usr/bin:/bin"}, code=1)
            assert "Unauthorized" in failure.stderr, failure.stderr
        assert not (client_root / ".flows").exists()
    print("Installed remote listing exercised Effect NDJSON and the native Control gateway")


if __name__ == "__main__":
    main()
