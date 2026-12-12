#!/usr/bin/env python3
"""Exercise an installed smithers-zig binary against a disposable local cache."""

import contextlib
import hashlib
import http.client
import pathlib
import select
import signal
import socket
import subprocess
import sys
import tempfile
import urllib.parse


READ = "Fixture-Read-Only-9968"
WRITE = "Fixture-Write-Only-7150"
NAMESPACE = "fixture/installed-cache"
ACTION = "/ac/pr-41%2Fplan"
ABANDONED = "/ac/pr-41%2Fcancelled"
BODY = b' { "result" : {"ok": true} } '
BLOB = b"fixture CAS storage"
CAS = "/cas/" + hashlib.sha256(BLOB).hexdigest()
TIMEOUT = 8


def run_once(argv, env):
    return subprocess.run(
        argv, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT
    )


def request(port, method, path, *, bearer=None, body=None, content_type=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=TIMEOUT)
    try:
        headers = {}
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
        if content_type:
            headers["Content-Type"] = content_type
        connection.request(method, path, body, headers)
        response = connection.getresponse()
        content = response.read()
        assert response.getheader("Smithers-Cache-Contract") == "result-only-v1"
        return response.status, content
    finally:
        connection.close()


@contextlib.contextmanager
def running(argv, env, root):
    process = subprocess.Popen(
        argv,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    startup = b""
    try:
        assert select.select([process.stdout], [], [], TIMEOUT)[0], "listener startup timeout"
        startup = process.stdout.readline()
        prefix = b"smithers-zig serve-cache listening on "
        assert startup.startswith(prefix), "listener did not announce a bound address"
        address = urllib.parse.urlparse(startup.removeprefix(prefix).strip().decode())
        assert address.scheme == "http" and address.hostname == "127.0.0.1" and address.port
        yield process, address.port
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGTERM)
        try:
            stdout, stderr = process.communicate(timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            raise AssertionError("listener did not join on SIGTERM") from None
        if startup:
            assert process.returncode == 128 + signal.SIGTERM, "unexpected listener exit status"
        logs = startup + stdout + stderr
        for private in (
            READ.encode(),
            WRITE.encode(),
            env["CACHE_READ_TOKEN"].encode(),
            env["CACHE_WRITE_TOKEN"].encode(),
            NAMESPACE.encode(),
            str(root).encode(),
            BODY,
            BLOB,
        ):
            assert private not in logs, "listener exposed request or configuration data"


def stop_during_upload(process, port):
    with socket.create_connection(("127.0.0.1", port), timeout=TIMEOUT) as peer:
        peer.sendall(
            (
                f"PUT {ABANDONED} HTTP/1.1\r\nHost: localhost\r\n"
                f"Authorization: Bearer {WRITE}\r\n"
                "Content-Type: application/json\r\nContent-Length: 4\r\n"
                "Expect: 100-continue\r\n\r\n"
            ).encode()
        )
        with peer.makefile("rb") as response:
            assert response.readline() == b"HTTP/1.1 100 Continue\r\n"
            assert response.readline() == b"\r\n"
            process.send_signal(signal.SIGTERM)
            assert process.wait(timeout=TIMEOUT) == 128 + signal.SIGTERM
            assert response.read(1) == b"", "shutdown left a request socket open"


def smoke(binary, library):
    command = [str(binary), "serve-cache"]
    assert run_once(command + ["--help"], {}).returncode == 0
    assert b"serve-cache" in run_once([str(binary), "--help"], {}).stdout
    env = {
        "CACHE_READ_TOKEN": hashlib.sha256(READ.encode()).hexdigest(),
        "CACHE_WRITE_TOKEN": hashlib.sha256(WRITE.encode()).hexdigest(),
    }
    with tempfile.TemporaryDirectory(prefix="smithers-native-cache-") as temp:
        root = pathlib.Path(temp).resolve()
        argv = command + [
            "--cache-root",
            str(root),
            "--sqlite-library",
            str(library),
            "--namespace",
            NAMESPACE,
            "--port",
            "0",
        ]
        wrong_host = run_once(argv + ["--host", "0.0.0.0"], env)
        assert wrong_host.returncode == 1 and b"InvalidCacheHost" in wrong_host.stderr
        plaintext = run_once(
            argv, {"SMITHERS_CACHE_READ_TOKEN": READ, "SMITHERS_CACHE_WRITE_TOKEN": WRITE}
        )
        assert plaintext.returncode == 1 and b"CacheReadVerifierRequired" in plaintext.stderr
        same = run_once(argv, {**env, "CACHE_WRITE_TOKEN": env["CACHE_READ_TOKEN"]})
        assert same.returncode == 1 and b"SameVerifiers" in same.stderr
        assert not any(root.iterdir()), "rejected configuration initialized storage"

        with running(argv, env, root) as (process, port):
            assert request(port, "GET", "/healthz") == (200, b'{"ok":true}')
            assert request(port, "HEAD", "/healthz") == (200, b"")
            assert request(port, "GET", ACTION) == (401, b"")
            assert request(port, "PUT", ACTION, bearer=READ, body=BODY, content_type="application/json")[0] == 403
            assert request(port, "PUT", ACTION, bearer=WRITE, body=BODY, content_type="application/json") == (
                201,
                b'{"keyDigest":"pr-41/plan"}',
            )
            assert request(port, "PUT", CAS, bearer=WRITE, body=BLOB, content_type="application/octet-stream") == (201, b"")
            stop_during_upload(process, port)

        with running(argv, {**env, "CACHE_READ_NAMESPACE_PREFIX": "pr-41/"}, root) as (_, port):
            assert request(port, "GET", ACTION, bearer=READ) == (200, BODY)
            assert request(port, "GET", ABANDONED, bearer=READ) == (404, b"")
            assert request(port, "GET", CAS, bearer=READ)[0] == 403
            assert request(port, "GET", CAS, bearer=WRITE) == (200, BLOB)
            assert request(port, "GET", "/ac/other%2Fplan", bearer=READ)[0] == 403
            assert request(port, "PUT", ACTION, bearer=WRITE, body=BODY, content_type="application/json") == (200, b"")
            different = b'{"result":{"ok":false}}'
            assert request(port, "PUT", ACTION, bearer=WRITE, body=different, content_type="application/json") == (409, b"")
    print("serve-cache installed CLI smoke passed")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("Usage: python3 test/serve_cache_cli.py <installed-binary> <sqlite-library>")
    smoke(pathlib.Path(sys.argv[1]).resolve(strict=True), pathlib.Path(sys.argv[2]).absolute())
