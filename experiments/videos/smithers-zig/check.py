#!/usr/bin/env python3
"""Checks for the bundle and, optionally, its inputs and rendered files.

  check.py                              layout, captions, duration, evidence consistency
  check.py --source DIR                 also compare excerpts, ledger, line and test counts with the pinned tree
  check.py --history DIR                also recount commits per day from a git clone of smithers-zig
  check.py --videos DIR                 also probe the MP4s
"""
import argparse, collections, json, os, pathlib, re, subprocess, sys
import kit, render

NOTES = []


def ok(condition, what):
    if not condition:
        raise SystemExit(f"FAIL {what}")
    NOTES.append(what)


def layout(name):
    """Draw twice a second plus each scene's last frame. Text outside its box raises kit.Overflow."""
    scenes = render.scenes(name)
    count = 0
    for scene in scenes:
        for t in [n / 2 for n in range(int(scene.length * 2) + 1) if n / 2 < scene.length] + [scene.length - .01]:
            kit.frame(scene, t)
            count += 1
    ok(True, f"{name}: {count} sampled frames with no text or panel out of bounds")


def captions(name):
    scenes = render.scenes(name)
    cues = kit.cues(scenes)
    total = sum(s.length for s in scenes)
    ok(45 <= total <= 90, f"{name}: {total:.1f}s is within 45-90s")
    ok(cues[0][0] == 0 and abs(cues[-1][1] - total) < .01, f"{name}: captions span the whole video")
    ok(all(abs(a[1] - b[0]) < .01 for a, b in zip(cues, cues[1:])), f"{name}: no caption gap or overlap")
    pace = max(len(text) / (b - a) for a, b, text in cues)
    ok(pace <= 20, f"{name}: fastest caption reads at {pace:.1f} characters a second")
    ok((kit.ROOT / "captions" / f"{name}.vtt").read_text() == kit.vtt(scenes), f"{name}: VTT matches the scene source")


def evidence():
    got = kit.load("captured.json")
    p, e = got["product"], got["engineering"]
    ok(all(p[k]["exit"] == 0 for k in ("version", "index", "graph", "graph_all", "json")), "product commands exited 0")
    ok(len(json.loads(p["json"]["stdout"])["edges"]) == 3 and p["files_after"] == ["packages.json"], "3 edges, no new files")
    ok(p["broken"]["exit"] == 1 and not p["broken"]["stdout"], "broken manifest exits 1 with empty stdout")
    ok([e[k]["status"] for k in ("reply", "bad_host", "bad_origin", "bad_body")] == [200, 421, 403, 400], "gateway status codes")
    value = json.loads(e["reply"]["body"])["exit"]["value"]
    ok(len(value["items"]) == 2 and value["nextCursor"], "reply has two runs and a cursor")


def source(tree):
    sys.path.insert(0, str(kit.ROOT / "evidence"))
    import excerpts
    ok(excerpts.build(tree) == kit.load("excerpts.json"), "excerpts match the source verbatim")
    state = kit.load("state.json")
    ledger = (tree / "PORTING.md").read_text()
    seen = {k: len(re.findall(rf"\| {k} \|", ledger)) for k in ("Verified", "Partial")}
    units, done = (sum(v[i] for v in state["ledger"].values()) for i in (0, 1))
    ok(seen == {"Verified": done, "Partial": units - done}, f"ledger rows {seen}")
    text = [f.read_text() for f in (tree / "src").rglob("*.zig")]
    lines = sum(t.count("\n") for t in text)
    tests = sum(len(re.findall(r'^test (?:"|\{|[a-zA-Z])', t, re.M)) for t in text)
    last = state["snapshots"][-1]
    ok((lines, tests) == (last["lines"], last["tests"]), f"{lines} lines and {tests} tests")


def history(repo):
    log = subprocess.run(["git", "-C", repo, "log", kit.SHA, "--date=format-local:%d", "--format=%cd"],
                         env={**os.environ, "TZ": "America/Los_Angeles"}, capture_output=True, text=True, check=True)
    days = collections.Counter(log.stdout.split())
    want = {k: v for k, v in kit.load("state.json")["commits_by_day"].items() if v}
    ok(dict(days) == want, f"commits per day {dict(sorted(days.items()))}")


def videos(folder):
    for name in render.VIDEOS:
        probe = subprocess.run(["ffprobe", "-v", "error", "-count_packets", "-show_streams", "-show_format", "-of", "json",
                                str(folder / f"{name}.mp4")], capture_output=True, text=True, check=True)
        data = json.loads(probe.stdout)
        ok([s["codec_type"] for s in data["streams"]] == ["video"], f"{name}.mp4: one video stream, no audio")
        v = data["streams"][0]
        total = sum(s.length for s in render.scenes(name))
        ok((v["width"], v["height"], v["avg_frame_rate"], v["pix_fmt"]) == (1280, 720, "24/1", "yuv420p"),
           f"{name}.mp4: 1280x720 at 24 fps, yuv420p")
        ok(int(v["nb_read_packets"]) == round(total * kit.FPS) and abs(float(data["format"]["duration"]) - total) < .05,
           f"{name}.mp4: {data['format']['duration']}s, {v['nb_read_packets']} frames")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ("source", "history", "videos"):
        ap.add_argument(f"--{name}", type=pathlib.Path)
    a = ap.parse_args()
    evidence()
    for name in render.VIDEOS:
        captions(name)
        layout(name)
    for name in ("source", "history", "videos"):
        if getattr(a, name):
            globals()[name](getattr(a, name))
    print("\n".join(f"ok   {n}" for n in NOTES))


if __name__ == "__main__":
    main()
