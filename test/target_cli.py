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

    def query(self, *args, **kwargs):
        return self.cli("query", "--packages", self.path.name, *args, **kwargs)

    def test_query_examples(self):
        self.assertEqual(self.query("deps(//app:test)"),
                         "//app:test depends on 1 target\n  //app:compile\n")
        reverse = json.loads(self.query("rdeps(//app:compile)", "--json"))
        self.assertEqual(reverse, {"query": "rdeps(//app:compile)",
                                   "root": "//app:compile", "dependents": ["//app:test"]})
        self.assertEqual(json.loads(self.query("--json"))["targets"],
                         json.loads(self.graph("//...", "--json"))["targets"])
        self.assertIn("rdeps(label)", self.cli("query", "--help"))
        self.assertEqual(self.query("deps(//app:*)", expected=1), "")
        self.assertEqual(self.query("--mermaid", expected=1), "")

    def test_owners_walk_each_ancestor_and_honor_the_workspace_fallback(self):
        def record(path, names=(), stop=False, policy="human-approve", upstream=()):
            return {"path": path, "owners": names, "noparent": stop,
                    "agentPolicy": policy, "upstream": upstream}

        rows = [
            record("", ["root"]),
            record("lib", ["team:lib", "shared"], True),
            record("lib/s", ["unrelated"]),
            record("lib/sub", ["shared", "case"], False, "deny", ["", "lib"]),
        ]
        data = {
            "version": 2, "current_package": "lib/sub",
            "packages": [{"path": "lib/sub", "targets": [{"name": "default"}, {"name": "test"}]}],
            "ownership": {"workspaceOwners": ["team:all"], "packages": rows},
        }
        self.path.write_text(json.dumps(data))
        expected = [
            {"owner": "case", "role": "approve", "reasons": ["direct"]},
            {"owner": "shared", "role": "approve", "reasons": ["direct", "inherited from //lib"]},
            {"owner": "team:lib", "role": "approve", "reasons": ["inherited from //lib"]},
        ]
        for pattern in ("//lib/sub", ":test", "//lib/sub:default", "//lib/...:test"):
            expr = f"owners({pattern})"
            with self.subTest(pattern=pattern):
                value = json.loads(self.query(expr, "--json"))
                self.assertEqual(value, {"query": expr, "package": "//lib/sub", "agentPolicy": "deny",
                                         "owners": expected, "upstream": ["//", "//lib"]})
        self.assertEqual(self.query("owners(//lib/sub:*)", expected=1), "")

        # Reject conflicting declarations instead of silently choosing one.
        rows.append(record("lib/sub", stop=True))
        self.path.write_text(json.dumps(data))
        self.assertEqual(self.query("owners(:test)", "--json", expected=1), "")
        rows.pop()

        # A package with per-file rules can stop inheritance and still have
        # no default owners. The workspace fallback applies in this case.
        rows[-1] = record("lib/sub", stop=True)
        self.path.write_text(json.dumps(data))
        value = json.loads(self.query("owners(:test)", "--json"))
        self.assertEqual(value["owners"], [{"owner": "team:all", "role": "approve", "reasons": ["workspace"]}])
        data["ownership"]["workspaceOwners"] = []
        self.path.write_text(json.dumps(data))
        self.assertEqual(self.query("owners(:test)"), "//lib/sub agents: human-approve\n  no owners\n")

    def test_owners_do_not_invent_a_policy_for_older_snapshots(self):
        self.assertIn("owners(label)", self.cli("query", "--help"))
        self.assertEqual(self.query("owners(:test)", expected=1), "")
        self.assertEqual(self.query("owners(:compile)", "--json", expected=1), "")

    def test_owners_compare_paths_in_utf16_order_and_skip_non_ancestors(self):
        path = "tools/" + "nested/" * 1024 + "cli"
        upstream = ["B", "a", "a-b", "a/b", "\U0001f600", "\ue000"]
        declarations = [
            {"path": p, "owners": [], "noparent": False,
             "agentPolicy": "human-approve", "upstream": []}
            for p in [*upstream, "tools", "tools/nest", path]
        ]
        declarations[-3]["owners"] = ["alice", "Zed", "team:kit"]
        declarations[-2]["owners"] = ["wrong-prefix"]
        declarations[-1]["upstream"] = upstream
        data = {
            "version": 2,
            "packages": [{"path": path, "targets": [{"name": "default"}]}],
            "ownership": {"workspaceOwners": [], "packages": declarations},
        }
        self.path.write_text(json.dumps(data))
        expr = f"owners(//{path})"
        report = json.loads(self.query(expr, "--json"))
        self.assertEqual([row["owner"] for row in report["owners"]], ["Zed", "alice", "team:kit"])
        self.assertEqual(report["upstream"], [f"//{p}" for p in upstream])
        declarations[-1]["upstream"] = sorted(upstream)
        self.path.write_text(json.dumps(data))
        self.assertEqual(self.query(expr, "--json", expected=1), "")

    def test_query_follows_declared_edges_in_both_directions(self):
        # Independent transitive closure over a graph with a shared target,
        # two different edge kinds, a self-loop, a cycle and a disconnected row.
        edges = [
            ("default", "a", "gates"), ("default", "b", "data"),
            ("default", "a", "data"), ("b", "c", "services"),
            ("a", "c", "data"), ("c", "a", "gates"), ("a", "a", "data"),
            ("c", "hidden", "key_only"), ("b", "c", "services"),
        ]
        names = ["default", "hidden", "a", "b", "c"]

        def label(name):
            return f"//app:{name}"

        visible = {(a, b, k) for a, b, k in edges if k != "key_only"}
        reaches = {(a, b) for a, b, _ in visible}
        for via in names:
            reaches |= {(a, b) for a in names for b in names
                        if (a, via) in reaches and (via, b) in reaches}
        targets = [
            {"name": name, "dependencies": [
                {"pattern": ":" + b, "kind": kind}
                for a, b, kind in edges if a == name]}
            for name in names
        ]
        self.path.write_text(json.dumps({"packages": [{"path": "app", "targets": targets}]}))
        for name in names:
            pattern = "//app" if name == "default" else label(name)
            expected = sorted(label(b) for a, b in reaches if a == name and a != b)
            reverse = sorted(label(a) for a, b in reaches if b == name and a != b)
            deps = json.loads(self.query(f"deps({pattern})", "--json"))
            self.assertEqual(deps, {
                "query": f"deps({pattern})", "root": label(name),
                "dependencies": expected,
                "edges": [{"from": label(a), "to": label(b), "kind": kind}
                          for a, b, kind in sorted(visible) if a == name],
            })
            self.assertEqual(json.loads(self.query(f"rdeps({pattern})", "--json")), {
                "query": f"rdeps({pattern})", "root": label(name), "dependents": reverse,
            })

    def test_query_handles_a_deep_chain_without_recursing(self):
        size = 3000
        targets = [{"name": f"t{i}", "dependencies": [{"pattern": f":t{i - 1}"}] if i else []}
                   for i in range(size)]
        self.path.write_text(json.dumps({"packages": [{"path": "", "targets": targets}]}))
        deps = json.loads(self.query(f"deps(//:t{size - 1})", "--json"))
        self.assertEqual(deps["dependencies"], sorted(f"//:t{i}" for i in range(size - 1)))
        reverse = json.loads(self.query("rdeps(//:t0)", "--json"))
        self.assertEqual(reverse["dependents"], sorted(f"//:t{i}" for i in range(1, size)))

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
        for command in ("graph", "index", "query"):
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
