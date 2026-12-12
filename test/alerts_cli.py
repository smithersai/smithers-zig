"""Installed alerts against disposable project journals and loopback providers."""

import contextlib
import http.server
import json
import os
import pathlib
import pwd
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading


def main(argv):
    binary, library = (str(pathlib.Path(path).absolute()) for path in argv)
    token = "123456:SYNTHETIC_BOT_TOKEN"
    email_key = "re_SYNTHETIC_EMAIL_KEY"
    telegram = {"SMITHERS_ALERT_TELEGRAM_TOKEN": token}
    email = {"SMITHERS_ALERT_EMAIL_API_KEY": email_key}
    received, statuses = [], []

    class Provider(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            received.append((self.path, self.headers["Host"], self.headers["Authorization"], data))
            status = statuses.pop(0) if statuses else 200
            response = json.dumps({"ok": True, "id": "mail-fixture", "result": {"message_id": 42}}).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

        def log_message(self, *_args):
            pass

    class Ipv6Provider(http.server.ThreadingHTTPServer):
        address_family = socket.AF_INET6

    with tempfile.TemporaryDirectory(prefix="smithers-alerts-") as directory, http.server.ThreadingHTTPServer(("127.0.0.1", 0), Provider) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            root = pathlib.Path(directory).resolve()
            port = server.server_address[1]
            telegram_settings = {"chatId": "-1001234567890", "url": f"http://127.0.0.1:{port}"}
            email_settings = {"from": "alerts@example.com", "to": ["oncall@example.com"], "url": f"http://localhost:{port}/"}

            def project(name):
                path = root / name
                (path / ".smithers").mkdir(parents=True)
                return path

            def configure(path, value):
                (path / ".smithers" / "alerts.json").write_text(value if isinstance(value, str) else json.dumps(value))

            def invoke(path, action, *args, env=None, status=0, human=False, cwd=None, explicit=True):
                chosen = ("--root", str(path)) if explicit else ()
                audience = ("--audience", "human", "--silent") if human else ("--json",)
                result = subprocess.run(
                    (binary, "alerts", action, *chosen, "--sqlite-library", library, "--run", "probe-owner", *audience, *args),
                    cwd=cwd or path,
                    env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", **(env or {})},
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                assert token not in result.stdout + result.stderr
                assert email_key not in result.stdout + result.stderr
                assert result.returncode == status, (result.stdout, result.stderr)
                return result

            def report(path, state="failing", probe="site-freshness", **options):
                return json.loads(invoke(path, "report", "--probe", probe, "--state", state, "--summary", "fixture is stale", **options).stdout)

            def listing(path, **options):
                return json.loads(invoke(path, "list", **options).stdout)["alerts"]

            demo = project("demo")
            assert report(demo) == {
                "runId": "probe-owner", "probe": "site-freshness", "state": "failing", "destination": "none",
                "note": "no destination configured; recorded only", "delivered": [], "failed": [], "refused": [], "suppressed": [],
            }
            assert listing(demo)[0]["state"] == "raised"
            assert (demo / ".flows" / "control.db").is_file()
            assert not (demo / ".flows" / "engine.db").exists()
            configure(demo, {"telegram": telegram_settings, "defaults": {"owner": "oncall"}, "probes": {"site-freshness": {"afterMs": 0, "severity": "critical"}}})
            assert report(demo)["note"] == "telegram is configured but SMITHERS_ALERT_TELEGRAM_TOKEN is not set; recorded only"
            assert not received
            first = report(demo, env=telegram)
            (delivered,) = first["delivered"]
            alert_id = delivered["alertId"]
            assert first["destination"] == "telegram" and delivered["severity"] == "critical"
            assert alert_id.endswith(":s0") and delivered["summary"] == "fixture is stale"
            assert len(received) == 1
            path, _, _, body = received[0]
            assert path == f"/bot{token}/sendMessage" and f"Alert: {alert_id}" in body["text"]
            assert report(demo, env=telegram)["suppressed"][0]["alertId"] == alert_id
            assert len(received) == 1
            assert listing(demo)[0]["state"] == "delivered"
            error = json.loads(invoke(demo, "ack", "--id", "alert:unknown", status=1).stdout)["error"]
            assert error["code"] == "alert_not_open" and "No open alert on run probe-owner has the id" in error["message"]
            responder = pwd.getpwuid(os.geteuid()).pw_name
            taken = json.loads(invoke(demo, "ack", "--id", alert_id).stdout)
            assert taken == {"runId": "probe-owner", "alertId": alert_id, "by": responder, "acknowledged": True}
            invoke(demo, "ack", "--id", alert_id, "--by", "later responder")
            assert listing(demo)[0]["acknowledgedBy"] == responder
            with contextlib.closing(sqlite3.connect(demo / ".flows" / "control.db")) as database:
                outcomes = database.execute(
                    "SELECT event_type,count(*) FROM flows_journal_events WHERE run_id=? AND event_type IN (?,?) GROUP BY event_type ORDER BY event_type",
                    ("probe-owner", "flows.alerts.acknowledged", "flows.alerts.delivered"),
                ).fetchall()
            assert outcomes == [("flows.alerts.acknowledged", 1), ("flows.alerts.delivered", 1)]
            assert not report(demo, "ok", env=telegram)["delivered"]
            assert not listing(demo)
            statuses.extend([500, 200])
            assert len(report(demo, env=telegram)["failed"]) == 1
            assert listing(demo)[0]["state"] == "raised"
            assert report(demo, env=telegram)["delivered"][0]["alertId"] != alert_id

            mail = project("mail")
            configure(mail, {"email": email_settings, "telegram": telegram_settings})
            email_result = report(mail, env=email)
            assert email_result["destination"] == "email"
            path, host, authorization, body = received[-1]
            assert path == "/emails" and host == f"localhost:{port}" and authorization == f"Bearer {email_key}"
            assert body["subject"] == "[warning] site-freshness"
            row = listing(mail)[0]
            expected = f"alerts list\nsite-freshness  delivered  -  {row['since']}  {row['alertId']}  fixture is stale\n"
            assert invoke(mail, "list", human=True).stdout == expected
            result = invoke(mail, "report", "--probe", "site-freshness", "--state", "failing", env=email, human=True)
            assert result.stdout.startswith(f"alerts report\nRecorded site-freshness failing on probe-owner.\nAlready paged or acknowledged: site-freshness {row['alertId']}\nNext:\n")
            child = mail / "nested"
            child.mkdir()
            assert listing(mail, cwd=child, explicit=False) == [row]
            configure(mail, {"email": email_settings})
            assert report(mail, probe="disk-space")["note"] == "email is configured but SMITHERS_ALERT_EMAIL_API_KEY is not set; recorded only"

            if socket.has_ipv6:
                with Ipv6Provider(("::1", 0), Provider) as ipv6:
                    worker = threading.Thread(target=ipv6.serve_forever, daemon=True)
                    worker.start()
                    try:
                        ipv6_port = ipv6.server_address[1]
                        ipv6_project = project("ipv6")
                        configure(ipv6_project, {"email": {**email_settings, "url": f"http://[::1]:{ipv6_port}"}})
                        assert len(report(ipv6_project, env=email)["delivered"]) == 1
                        assert received[-1][1] == f"[::1]:{ipv6_port}"
                    finally:
                        ipv6.shutdown()
                        worker.join(timeout=10)

            schedule = project("schedule")
            configure(schedule, {"probes": {"site-freshness": {"afterMs": 3600000}}})
            report(schedule)
            report(schedule, probe="disk-space")
            assert [item["condition"] for item in listing(schedule)] == ["disk-space"]

            count = len(received)
            for index, (value, field) in enumerate([
                ("{", "is not valid JSON"),
                ({"probes": {"site-freshness": {"afterMs": -1}}}, "afterMs"),
                ({"telegram": {"chatid": "-1001234567890"}}, "chatid"),
                ({"telegram": {"chatId": "-1001234567890", "url": "https://example.invalid"}}, "url"),
                ({"email": {"to": [], "from": "alerts@example.com"}}, "to"),
            ]):
                refused = project(f"bad-{index}")
                configure(refused, value)
                result = invoke(refused, "report", "--probe", "site-freshness", "--state", "failing", env=telegram, status=2)
                error = json.loads(result.stdout)["error"]
                assert error["code"] == "UsageError" and ".smithers/alerts.json" in error["message"] and field in error["message"]
                assert not (refused / ".flows").exists()
            missing = project("unreadable")
            (missing / ".smithers" / "alerts.json").mkdir()
            assert "Cannot read .smithers/alerts.json" in invoke(missing, "list", status=2).stdout
            invalid = project("invalid-state")
            assert "state" in invoke(invalid, "report", "--probe", "site-freshness", "--state", "broken", status=2).stderr
            assert "--remote is not supported" in invoke(invalid, "list", env={"SMITHERS_REMOTE": "https://example.invalid"}, status=1).stdout
            assert json.loads(invoke(invalid, "list", env={"SMITHERS_BACKEND": "postgres"}, status=1).stdout)["error"]["code"] == "unsupported_database"
            assert not (invalid / ".flows").exists()
            assert len(received) == count
        finally:
            server.shutdown()
            thread.join(timeout=10)
    print("Installed alerts verified on disposable control journals and loopback providers")


if __name__ == "__main__":
    main(sys.argv[1:])
