"""Exercise installed graph projections, MCP discovery and help without a database."""

import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest


EXE = str(Path(sys.argv[1]).resolve())
MANIFEST = {
    "version": 1, "current_package": "app",
    "packages": [{"path": "app", "targets": [
        {"name": "compile", "rule": "ZigBuild", "kinds": ["build"]},
        {"name": "test", "rule": "ZigTest", "kinds": ["test"],
         "dependencies": [{"pattern": ":compile"}]},
    ]}],
}


class TargetCli(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "packages.json"
        self.path.write_text(json.dumps(MANIFEST))

    def cli(self, *args, stdin="", expected=0, env=None):
        reply = subprocess.run([EXE, *args], cwd=self.path.parent, timeout=15,
                               text=True, input=stdin, capture_output=True, env=env)
        self.assertEqual(reply.returncode, expected, (args, reply.stderr, reply.stdout))
        if expected == 0:
            self.assertEqual(reply.stderr, "")
        return reply.stdout

    def graph(self, *args):
        return self.cli("graph", "--packages", self.path.name, *args)

    def test_readme(self):
        diagram = self.graph("//app:test", "--mermaid")
        self.assertIn('["//app:compile\\nZigBuild"]', diagram)
        self.assertIn('["//app:test\\nZigTest"]', diagram)

    def test_relative_json(self):
        data = json.loads(self.graph(":test", "--json", "--mermaid"))
        self.assertEqual(data["graph"] + "\n", self.graph(":test", "--mermaid"))
        self.assertEqual(data["roots"], ["//app:test"])
        self.assertEqual([t["label"] for t in data["targets"]], data["roots"])
        self.assertEqual(data["graph"].count('["'), 2)

    def test_text_and_index_preserve_selection(self):
        self.assertEqual(self.graph(":test"), "//app:test\n  -data-> //app:compile\n")
        index = json.loads(self.cli("index", "--packages", self.path.name, ":test", "--json"))
        self.assertEqual(index["targets"], json.loads(self.graph(":test", "--json"))["targets"])

    def test_mermaid_not_an_index_format(self):
        self.cli("index", "--packages", self.path.name, "--mermaid", expected=1)

    def test_selector_only_adds_direct_matches(self):
        app = {"path": "app", "targets": [{"name": "test", "dependencies": [
            {"pattern": "//deps/...", "target": "check", "kind": "gates"}]}]}
        deps = [{"path": path, "targets": [{"name": "check"}, {"name": "other"}]}
                for path in ("deps", "deps/nested")]
        self.path.write_text(json.dumps({"packages": [app, *deps]}))
        diagram = self.graph("//app:test", "--mermaid")
        self.assertEqual(diagram.count('["'), 3)
        self.assertIn("//deps/nested:check", diagram)
        self.assertIn("//deps:check", diagram)
        self.assertNotIn("other", diagram)

    def test_diamond(self):
        app = {"path": "app", "targets": [
            {"name": n, "dependencies": [{"pattern": "//lib:x"}]} for n in "ab"]}
        lib = {"path": "lib", "targets": [{"name": "x"}]}
        results = []
        for order in ([app, lib], [lib, app]):
            self.path.write_text(json.dumps({"packages": order}))
            results.append(self.graph("//app:*", "--mermaid"))
        self.assertEqual(*results)
        self.assertEqual(results[0].count("//lib:x"), 1)
        self.assertEqual(results[0].count("-->|data|"), 2)

    def test_mcp_diagram(self):
        messages = [
            {"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18",
             "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}},
            {"method": "notifications/initialized"},
            {"id": 2, "method": "tools/call", "params": {
             "name": "get_tool_details", "arguments": {"name": "graph"}}},
            {"id": 3, "method": "tools/call", "params": {
             "name": "call_read_tool", "arguments": {"name": "graph", "arguments": {
                 "pattern": ":test", "mermaid": True}}}},
        ]
        frames = "".join(json.dumps({"jsonrpc": "2.0", **message}) + "\n" for message in messages)
        out = self.cli("--mcp", "--packages", self.path.name, stdin=frames)
        replies = [json.loads(line) for line in out.splitlines()]
        self.assertEqual([r["id"] for r in replies], [1, 2, 3])
        self.assertFalse(replies[1]["result"].get("isError"))
        data = replies[2]["result"]["structuredContent"]
        self.assertEqual(data, json.loads(self.graph(":test", "--mermaid", "--json")))
        self.assertIn("//app:compile", data["graph"])

    def test_generated_edges(self):
        # Independent set oracle for endpoint coverage, duplicates and hidden edges.
        rng = random.Random(46)
        for _ in range(24):
            names = [f"t{i}" for i in range(1 + rng.randrange(16))]
            edges = {(rng.choice(names), rng.choice(("gates", "data", "key_only", "services")))
                     for _ in range(rng.randrange(30))}
            deps = [{"pattern": ":" + n, "kind": k} for n, k in sorted(edges)]
            rng.shuffle(deps)
            targets = [{"name": "start", "dependencies": deps + deps[:2]}]
            targets.extend({"name": n} for n in names)
            self.path.write_text(json.dumps({"packages": [{"path": "g", "targets": targets}]}))
            data = json.loads(self.graph("//g:start", "--json", "--mermaid"))
            visible = {("//g:" + n, k) for n, k in edges if k != "key_only"}
            labels = {"//g:start"} | {n for n, _ in visible}
            ids = {"n_" + label.encode().hex(): label for label in labels}
            lines = data["graph"].splitlines()[1:]
            declarations = [line.strip() for line in lines if '["' in line]
            self.assertCountEqual(declarations, [f'{i}["{label}\\n{label.split(":")[1]}"]'
                                                 for i, label in ids.items()])
            actual = []
            for line in lines:
                if "-->" in line:
                    left, kind, right = line.split()
                    self.assertEqual(ids[left], "//g:start")
                    actual.append((ids[right], kind[4:-1]))
            self.assertCountEqual(actual, visible)

    def test_target_help(self):
        for command in ("graph", "index"):
            with self.subTest(command=command):
                text = self.cli(command, "--help")
                self.assertIn("smithers-zig " + command + " --packages", text)
                self.assertEqual("--mermaid" in text, command == "graph")
                self.assertTrue(text.endswith("\n"))

    def test_help_without_runner_or_database(self):
        self.path.unlink()
        for command, syntax, requirements in (
            ("codemode", "<source.zig>", ("SMITHERS_ZIG_ROOT", "SMITHERS_BUBBLEWRAP", "SMITHERS_CODEMODE_SCRATCH")),
            ("serve", "--state <database> --sqlite-library <library>", ("--listen", "SMITHERS_TOKEN")),
        ):
            with self.subTest(command=command):
                text = self.cli(command, "--help", env={})
                self.assertTrue(text.startswith(f"Usage: smithers-zig {command} {syntax}"))
                for requirement in requirements:
                    self.assertIn(requirement, text)
                self.assertEqual(list(self.path.parent.iterdir()), [])

    def test_runs_help(self):
        text = self.cli("runs", "--help")
        self.assertIn("runs list|count", text)
        self.assertIn("runs logs <run-id>", text)

    def test_run_logs_help(self):
        text = self.cli("runs", "logs", "--help")
        self.assertTrue(text.startswith("Usage: smithers-zig runs logs <run-id> --state"))
        for flag in ("--after-offset", "--limit", "--follow"):
            self.assertIn(flag, text)

    def test_listing_help(self):
        for command in (("ps",), ("runs", "list"), ("runs", "count")):
            with self.subTest(command=command):
                text = self.cli(*command, "--help")
                self.assertIn("smithers-zig " + " ".join(command) + " --state", text)
                self.assertIn("--flow", text)
                self.assertEqual("--cursor" in text, command[-1] != "count")
                self.assertTrue(text.endswith("\n"))

    def test_malformed_commands_still_fail(self):
        for command in ("graph", "index", "ps", "runs list", "runs count", "runs logs", "serve"):
            with self.subTest(command=command):
                self.cli(*command.split(), "--bad-flag", "--help", expected=1)
        self.cli("codemode", "--bad-flag", "--help", expected=2)


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]])
