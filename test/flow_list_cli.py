"""Check local catalog aliases, schemas, and discovery without a state database."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


EXE = str(Path(sys.argv[1]).resolve())


def run(cwd: Path, *args: str, code: int = 0, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    result = subprocess.run(
        [EXE, *args],
        cwd=cwd,
        env=env if env is not None else {"PATH": "/usr/bin:/bin"},
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert result.returncode == code, (result.returncode, result.stdout, result.stderr)
    return result


def factory_row(flow_id: str, summary: str | None, featured: bool) -> dict:
    return {
        "id": flow_id,
        "description": "Stale projected description",
        "summary": summary,
        "featured": featured,
        "kind": "mdx",
        "path": f".smithers/flows/{flow_id}/flow.mdx",
        "capabilities": [],
        "model": None,
        "modelInvocable": True,
    }


def check_presentations(root: Path, working: Path, discovered: dict) -> None:
    directory = root / ".smithers"
    factory_path = directory / "factory.json"
    home_path = directory / "home.json"
    (directory / "FACTORY.ts").write_text("throw new Error('should never be evaluated')\n")

    factory = {
        "apiVersion": 1,
        "summary": "Example project",
        "flows": [
            factory_row("review", "Review first", True),
            factory_row("missing", "Ignore undiscovered flows", True),
            factory_row("prepare", None, False),
        ],
        "on": [{"event": "schedule:every day", "flow": "prepare", "payload": {"args": ""}}],
        "github": {"mirror": "none", "issues": "none", "changes": "none"},
        "contributes": {"triggers": [{"on": "cron", "flow": "prepare", "title": "Daily", "cron": "0 0 * * *", "maxCatchUp": 1000}]},
    }
    factory_path.write_text(json.dumps(factory))
    review_app = {"flow": "review", "title": "Review", "picture": "review"}
    issue_app = {"flow": "issues.prepare", "title": "🔧 Prepare", "picture": "issue"}
    home = {
        "docs": "https://example.test/llms.txt",
        "contributors": "role",
        "sections": [
            {"title": "Tools", "audience": "maintainer", "blocks": [{"type": "app", **review_app}]},
            {"blocks": [
                {"type": "app", **issue_app},
                {"type": "links", "links": [{"label": "Guide", "url": "/guide"}]},
                {"type": "releases", "releases": [{"name": "V1", "url": "https://example.test/v1", "date": "2024-02-29"}]},
            ]},
        ],
    }
    home_path.write_text(json.dumps(home))
    presented = json.loads(run(working, "ls", "--json").stdout)
    assert presented == {
        "_tag": "flows",
        "items": [
            {"flowId": "review", "description": "Review fixture", "featured": True, "summary": "Review first"},
            {"flowId": "prepare", "description": "Prepare fixture"},
        ],
        "warnings": discovered["warnings"],
        "apps": [review_app, issue_app],
    }, presented
    assert run(working, "ls").stdout == (
        "* review   Review first\n"
        "  prepare  Prepare fixture\n"
        "apps:\n"
        "  Review      review\n"
        "  🔧 Prepare  issues.prepare\n"
    )

    # Node's file decoder replaces malformed UTF-8. JSON.parse separately
    # preserves escaped UTF-16 units, which the JSON output must re-escape.
    legacy_summary = "Legacy \ud83d"
    factory["flows"][0]["summary"] = legacy_summary
    factory_path.write_bytes(json.dumps(factory).encode().replace(b"Legacy", b"Legac\xffy"))
    legacy_title = "First \udfff and 🔧"
    home_path.write_bytes(
        json.dumps({"blocks": [{"type": "app", **review_app, "title": legacy_title}]}).encode().replace(b"First", b"Fir\xe2\x82st")
    )
    legacy = run(working, "ls", "--json").stdout
    decoded = json.loads(legacy)
    assert decoded["items"][0]["summary"] == "Legac�y \ud83d", decoded
    assert decoded["apps"][0]["title"] == "Fir�st \udfff and 🔧", decoded
    assert "\\ud83d" in legacy and "\\udfff" in legacy, legacy
    human = run(working, "ls").stdout
    assert "Legac�y �" in human and "Fir�st � and 🔧" in human, human
    for malformed in (b"\xc0\x80", b"\xc1\xbf", b"\xf5\x80\x80\x80", b"\xf6\x80\x81", b"\xf7\x80"):
        broken = json.dumps({"blocks": [{"type": "app", **review_app, "title": "BROKEN"}]}).encode()
        home_path.write_bytes(broken.replace(b"BROKEN", malformed))
        admitted = json.loads(run(working, "ls", "--json").stdout)
        assert admitted["apps"][0]["title"] == "�" * len(malformed), admitted
    factory["flows"][0]["summary"] = "Review first"
    factory_path.write_text(json.dumps(factory))

    terminal_title = "A\u202e\x9b\\\t"
    escaped_title = "A\\u202e\\x9b\\\\\\x09"
    home_path.write_text(json.dumps({"blocks": [
        {"type": "app", **review_app, "title": terminal_title}, {"type": "app", **issue_app, "title": "B"},
    ]}))
    terminal = run(working, "ls").stdout.split("apps:\n", 1)[1].splitlines()
    assert terminal == [f"  {escaped_title}  review", "  B" + " " * (len(escaped_title) + 1) + "issues.prepare"], terminal

    # Relative paths and valid international hosts still admit the whole home.
    for address, admitted in (
        ("https://bücher.example/", True), ("https://１２７.０.０.１/", True),
        ("https://１２７.０.０.２５６/", False), ("https://a／b/", False),
        ("https://a\u200db/", False), ("https://%C2%AD/", False), ("https://xn--8i7caa/", False),
    ):
        home_path.write_text(json.dumps({"blocks": [
            {"type": "app", **review_app}, {"type": "links", "links": [{"label": "Docs", "url": address}]},
        ]}))
        listing = json.loads(run(working, "ls", "--json").stdout)
        assert ("apps" in listing) == admitted, (address, listing)

    # Any invalid generated block makes the home absent, without hiding flows.
    home["sections"][1]["blocks"][2]["releases"][0]["date"] = "2025-02-29"
    home_path.write_text(json.dumps(home))
    assert "apps" not in json.loads(run(working, "ls", "--json").stdout)
    home_path.write_text(json.dumps({"blocks": [{"type": "app", **review_app}], "sections": []}))
    assert "apps" not in json.loads(run(working, "ls", "--json").stdout)
    home_path.write_text(json.dumps({"blocks": [{"type": "app", **review_app}]}))
    assert json.loads(run(working, "ls", "--json").stdout)["apps"] == [review_app]

    # Parsed input also has a structural limit, independent of the file size.
    small_home = home_path.read_text()
    home_path.write_text(small_home[:-1] + ', "extra": ' + '[' * 128 + '0' + ']' * 128 + '}')
    assert "apps" not in json.loads(run(working, "ls", "--json").stdout)
    home_path.write_text(small_home)
    with home_path.open("ab") as oversized:
        oversized.truncate(16 * 1024 * 1024 + 1)
    assert "apps" not in json.loads(run(working, "ls", "--json").stdout)
    home_path.write_text(json.dumps({"blocks": [{"type": "app", **review_app}] * 50_001}, separators=(",", ":")))
    overflow = json.loads(run(working, "ls", "--json").stdout)
    assert overflow["items"] == presented["items"] and "apps" not in overflow, overflow
    home_path.write_text(small_home)

    oversized_factory = json.dumps(factory).encode().replace(b"Review first", b"\xff" * (6 * 1024 * 1024), 1)
    factory_path.write_bytes(oversized_factory)
    assert json.loads(run(working, "ls", "--json").stdout) == {**discovered, "apps": [review_app]}

    # Reject malformed factory policy without discarding the independently admitted apps.
    factory["github"]["changes"] = "land"
    factory_path.write_text(json.dumps(factory))
    assert json.loads(run(working, "ls", "--json").stdout) == {**discovered, "apps": [review_app]}
    factory_path.write_text("{")
    home_path.unlink()
    external_home = root / "external-home.json"
    external_home.write_text(json.dumps({"blocks": [{"type": "app", **review_app}]}))
    home_path.symlink_to(external_home)
    assert json.loads(run(working, "ls", "--json").stdout) == discovered
    home_path.unlink()
    os.link(external_home, home_path)
    assert json.loads(run(working, "ls", "--json").stdout) == discovered
    home_path.unlink()
    os.mkfifo(home_path)
    assert json.loads(run(working, "ls", "--json").stdout) == discovered

    # An explicitly selected root can expose apps before a flow directory exists.
    empty = root / "empty"
    (empty / ".smithers").mkdir(parents=True)
    (empty / ".smithers" / "home.json").write_text(external_home.read_text())
    assert json.loads(run(working, "ls", "--root", str(empty), "--json").stdout) == {
        "_tag": "flows", "items": [], "apps": [review_app],
    }
    linked = root / "linked"
    linked.mkdir()
    (linked / ".smithers").symlink_to(empty / ".smithers", target_is_directory=True)
    assert json.loads(run(working, "ls", "--root", str(linked), "--json").stdout) == {"_tag": "flows", "items": []}


def check_frontmatter_discovery() -> None:
    # One catalog scan checks independent fixtures without a database or factory.
    cases = {
        "tabbed": ("description: Tab fixture\n\t\nmetadata: {}", "Tab fixture"),
        "nested": ("metadata:\n  owner: docs\n  \t\n  text: &text Nested fixture\ndescription: *text", "Nested fixture"),
        "comment": ("description: Read first, 'then review # internal note", "Read first, 'then review"),
        "possessive": ("description: Check the editor's list # internal", "Check the editor's list"),
        "attached": ("description: Review issue#42 today # internal", "Review issue#42 today"),
        "double": ('description: &text "Review issue # 42" # internal', "Review issue # 42"),
        "single": ("description: &text 'Editor''s # list' # internal", "Editor's # list"),
        "alias": ('metadata: {label: &text "Queue # one"}\ndescription: *text', "Queue # one"),
        "key": ("metadata: {build:target: &text Build docs}\ndescription: *text", "Build docs"),
        "inline": ("{description: Inline fixture, metadata: {area:docs: guide}, capabilities: []}", "Inline fixture"),
        "quoted": ('description: "Sort pages, \'draft # first\'" # internal', "Sort pages, 'draft # first'"),
        "literal": ("description: |-\n  alpha\n    \n  beta", "alpha\n  \nbeta"),
    }
    invalid = {
        "indented": "description: Bad indentation\nmetadata:\n\towner: docs",
        "unclosed": "description: Unclosed fixture\nmetadata: {area:docs: guide",
    }
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        (root / ".jj").mkdir()
        sources = {name: source for name, (source, _) in cases.items()}
        for name, source in {**sources, **invalid}.items():
            flow = root / ".smithers" / "flows" / name
            flow.mkdir(parents=True)
            if not source.startswith("{"):
                source += "\ncapabilities: []"
            (flow / "flow.mdx").write_text(f"---\n{source}\n---\nBODY-SENTINEL\n")
        raw = run(root, "ls", "--json").stdout
        document = json.loads(raw)
        actual = {item["flowId"]: item["description"] for item in document["items"]}
        expected = {name: description for name, (_, description) in cases.items()}
        assert actual == expected, (actual, document.get("warnings"))
        assert {Path(w["path"]).parent.name for w in document["warnings"]} == set(invalid)
        assert "BODY-SENTINEL" not in raw and "internal" not in raw


def main() -> None:
    check_frontmatter_discovery()
    with tempfile.TemporaryDirectory(prefix="smithers-zig-list-") as temporary:
        root = Path(temporary).resolve()
        working = root / "child"
        working.mkdir()
        (root / ".jj").mkdir()
        assert json.loads(run(working, "ls", "--json").stdout) == {"_tag": "flows", "items": []}
        assert run(working, "ls").stdout == "No flows discovered under .smithers/flows/.\n"

        flows = root / ".smithers" / "flows"
        review = flows / "review"
        review.mkdir(parents=True)
        (review / "flow.mdx").write_text("---\ndescription: Review fixture\n---\nBODY-SENTINEL\n")
        skill = flows / "prepare"
        skill.mkdir()
        (skill / "SKILL.md").write_text("---\nname: prepare\ndescription: Prepare fixture\n---\nBODY-SENTINEL\n")
        reserved = flows / "system" / "hidden"
        reserved.mkdir(parents=True)
        (reserved / "flow.mdx").write_text("---\ndescription: A reserved fixture\n---\nBODY-SENTINEL\n")
        invalid = flows / "invalid"
        invalid.mkdir()
        (invalid / "flow.mdx").write_text("---\ndescription: [invalid]\n---\nBODY-SENTINEL\n")

        raw = run(working, "ls", "--json").stdout
        document = json.loads(raw)
        assert [item["flowId"] for item in document["items"]] == ["prepare", "review"], document
        assert [item["description"] for item in document["items"]] == ["Prepare fixture", "Review fixture"], document
        for item in document["items"]:
            assert item["inputSchema"]["schema"]["properties"]["args"]["type"] == "string", item
        assert any(warning["path"].endswith("/invalid/flow.mdx") for warning in document["warnings"]), document
        assert "BODY-SENTINEL" not in raw and "A reserved fixture" not in raw
        assert json.loads(run(working, "--json", "flow", "list", "--root", str(root)).stdout) == document
        assert json.loads(run(working, "workflow", "list", "--json").stdout) == document

        human = run(working, "ls").stdout
        assert "prepare  Prepare fixture" in human and "review   Review fixture" in human, human
        diagnostic = json.loads(run(working, "doctor", "--json").stdout)
        assert diagnostic["checks"][0]["detail"] == "2 flows discovered", diagnostic
        assert not (root / ".flows").exists()
        check_presentations(root, working, document)

        assert "Usage:" in run(working, "ls", "--unrecognised", code=2).stdout
        refused = run(working, "ls", "--json", code=1, env={"SMITHERS_REMOTE": "remote-fixture"})
        assert "RemoteFlowListingUnavailable" in refused.stderr
        assert refused.stdout == ""

    print("Installed flow listing covers metadata, warnings, featured flows, and homepage apps")


if __name__ == "__main__":
    main()
