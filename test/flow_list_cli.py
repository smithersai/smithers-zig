"""Check local catalog aliases, schemas, and discovery without a state database."""

import json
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


def main() -> None:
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

        assert "Usage:" in run(working, "ls", "--unrecognised", code=2).stdout
        refused = run(working, "ls", "--json", code=1, env={"SMITHERS_REMOTE": "remote-fixture"})
        assert "RemoteFlowListingUnavailable" in refused.stderr

    print("Installed flow listing shares doctor discovery, hides reserved names, and emits schemas and warnings")


if __name__ == "__main__":
    main()
