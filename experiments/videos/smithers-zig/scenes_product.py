"""Product: ask a build graph what a test needs, then prove the answer."""
import json
from kit import BLUE, INK, LINE, MUTED, PANEL, ROOT, RUST, Scene, load, width

P = load("captured.json")["product"]
MANIFEST = (ROOT / "evidence" / "packages.json").read_text().rstrip().split("\n")
EDGES = json.loads(P["json"]["stdout"])["edges"]
SPOTS = {"//app:test": (930, 170), "//app:compile": (760, 330), "//app:lint": (1090, 330), "//lib:compile": (760, 490)}


def typed(command, k):
    return "$ " + command[:round(len(command) * k)]


def command(result):
    return "smithers-zig " + " ".join(result["args"])


def out(result):
    return result["stdout"].rstrip("\n").replace("\t", "   ").split("\n")


def graph(c, nodes, edges, spots=SPOTS):
    """nodes: {label: k}; edges: [(from, to, kind, k)]"""
    for a, b, kind, k in edges:
        (ax, ay), (bx, by) = spots[a], spots[b]
        c.arrow([(ax, ay + 28), (ax, (ay + by) / 2), (bx, (ay + by) / 2), (bx, by - 32)],
                RUST if kind == "gates" else BLUE, k, 3)
        c.text(bx + 14, by - 58, kind, "mono", 17, RUST if kind == "gates" else BLUE, k)
    for name, k in nodes.items():
        x, y = spots[name]
        w = width(name, "mono", 19) + 40
        c.panel(x - w / 2, y - 28, w, 56, k)
        c.text(x, y, name, "mono", 19, INK, k, "mm", PANEL)


def question(c, t):
    c.text(56, 116, "Changing a library.", "head", 44, INK, t.k(0))
    c.text(56, 176, "What does my test", "head", 44, INK, t.k(0, .3))
    c.text(56, 226, "really depend on?", "head", 44, INK, t.k(0, .3))
    c.text(56, 330, "Two read-only commands answer it:", "sans", 23, INK, t.k(1))
    c.text(56, 372, "smithers-zig index", "monob", 23, BLUE, t.k(1, .3))
    c.text(56, 410, "smithers-zig graph", "monob", 23, BLUE, t.k(1, .6))
    c.text(56, 476, "They run no targets.", "sans", 23, INK, t.k(1, .9))
    graph(c, {n: t.k(0, .4 + .3 * i) for i, n in enumerate(SPOTS)}, [])


def build(c, t):
    k = t.k(0, .3, 1.0)
    rows = [typed("zig version", k)] + (["0.17.1"] if k >= 1 else [])
    if t.at(1) > 0:
        rows.append(typed("zig build", t.k(1, .1, .7)))
    if t.at(1) > 1:
        rows.append(typed("zig-out/bin/smithers-zig --version", t.k(1, 1, 1)))
    if t.at(1) > 2.2:
        rows += out(P["version"])
    c.code(56, 120, 1168, rows + [""] * (6 - len(rows)), "terminal, in a checkout of 13f59cea", 22)
    c.text(56, 420, "Match the Zig version first.", "bold", 26, INK, t.k(0, .8))
    c.text(56, 460, "The project pins 0.17.1 in README.md, build.zig.zon and CI.", "sans", 22, MUTED, t.k(0, .8))


def manifest(c, t):
    marks, mk = (), 1
    if t.at(2) >= 0:
        marks, mk = (6, 9, 10), t.k(2)
    elif t.at(1) >= 0:
        marks, mk = (5, 7, 8, 13), t.k(1)
    c.code(56, 100, 800, MANIFEST, "packages.json", 16, t.k(0), marks, step=23, mark_k=mk)
    c.text(890, 130, "Input", "bold", 26, INK, t.k(0))
    c.text(890, 170, "2 packages, 4 targets", "sans", 21, MUTED, t.k(0))
    c.text(890, 250, "Each target names a", "sans", 21, INK, t.k(1))
    c.text(890, 280, "rule and its kinds.", "sans", 21, INK, t.k(1))
    c.text(890, 360, "Dependencies are label", "sans", 21, INK, t.k(2))
    c.text(890, 390, "patterns. Edges are data", "sans", 21, INK, t.k(2))
    c.text(890, 420, "unless marked as gates.", "sans", 21, INK, t.k(2))


def index(c, t):
    k = t.k(0, .3, 1.6)
    rows = [typed(command(P["index"]), k)]
    if k >= 1:
        rows += out(P["index"])[:max(0, int((t.at(0) - 2.0) / .25) + 1)]
    c.code(56, 120, 1168, rows + [""] * (6 - len(rows)), "terminal", 22)
    c.text(56, 420, "//...", "monob", 26, BLUE, t.k(1))
    c.text(170, 422, "every package", "sans", 23, INK, t.k(1))
    c.text(56, 466, "label", "monob", 26, BLUE, t.k(1, .3))
    c.text(170, 468, "package path, colon, target name; then the rule", "sans", 23, INK, t.k(1, .3))


def answer(c, t):
    full = out(P["graph_all"])
    k = t.k(0, .3, 1.4)
    rows = [typed("smithers-zig graph \\", k)] + ([ "    --packages packages.json //..."] if k >= 1 else [])
    if t.at(0) > 2:
        rows += full
    c.code(56, 110, 530, rows + [""] * (10 - len(rows)), "terminal", 19)
    graph(c, {n: t.k(0, 2 + .1 * i) for i, n in enumerate(SPOTS)},
          [(e["from"], e["to"], e["kind"], t.k(1, .3 + i * .7, .6)) for i, e in enumerate(EDGES)])


def proof(c, t):
    rows = [(f"exit status {P['json']['exit']}", "the manifest parsed and every label resolved", 0),
            (f"{len(EDGES)} edges in the --json output", "one per declared dependency", 1),
            ("folder: " + ", ".join(P["files_after"]), "nothing built, nothing written", 2)]
    for i, (fact, why, cue) in enumerate(rows):
        y = 116 + i * 150
        k = t.k(cue)
        c.panel(56, y, 1168, 126, k)
        if k > 0:
            c.line([(92, y + 64), (106, y + 78), (134, y + 46)], BLUE, t.k(cue, .3), 6)
        c.text(176, y + 26, fact, "monob", 25, INK, k, on=PANEL)
        c.text(176, y + 70, why, "sans", 22, MUTED, k, on=PANEL)


def broken(c, t):
    c.code(56, 110, 1168, ['  "dependencies": [{ "pattern": "//lib:complie" }]'], "broken.json, one letter pair swapped", 22,
           t.k(0), (0,))
    k = t.k(1, .2, 1.4)
    rows = [typed(command(P["broken"]), k)]
    if t.at(1) > 1.8:
        rows += P["broken"]["stderr"].strip().split("\n") + [f"exit status {P['broken']['exit']}"]
    c.code(56, 250, 1168, rows + [""] * (3 - len(rows)), "terminal", 22, t.k(1))
    c.text(56, 440, "Refused, with no partial graph.", "bold", 26, RUST, t.k(1, 2.0))
    c.text(56, 480, "The error names the kind of fault, but not the label. Check patterns by hand.", "sans", 22, INK, t.k(2))


def recap(c, t):
    for i, (a, b) in enumerate([("Describe", "packages, targets and edges in packages.json"),
                                ("List", "index --packages packages.json //..."),
                                ("Trace", "graph --packages packages.json //app:test"),
                                ("Trust", "exit 0, expected edge count, broken label refused")]):
        y = 128 + i * 104
        k = t.k(0, .3 * i)
        c.text(56, y, a, "head", 44, BLUE, k)
        c.text(330, y + 12, b, "mono" if i in (1, 2) else "sans", 24, INK, k)
        c.rect(56, y + 72, 1224, y + 73, LINE, k)


SRC = "Run on 25 Dec 2026 with smithers-zig built from 13f59cea; "
SCENES = [
    Scene("Ask the build graph, without building", question, [
        "You are about to change a library. Which tests and builds sit on top of it?",
        "smithers-zig can answer from a manifest, using two read-only commands."],
        "Source: README.md, Target inspection, @ 13f59cea"),
    Scene("Step 1: build the tool", build, [
        "Start with Zig 0.17.1. The project pins that exact version.",
        "Run zig build, then ask the binary for its version."],
        "Output: evidence/captured.json; Zig 0.17.1 came from the ziglang package on PyPI"),
    Scene("Step 2: describe the targets", manifest, [
        "The input is one JSON file. This one has two packages and four targets.",
        "Every target has a name, a rule and the kinds of work it does.",
        "Here the test depends on compile, and lint is marked as a gate."],
        "Input: evidence/packages.json, written for this tutorial"),
    Scene("Step 3: list what exists", index, [
        "index with the pattern //... lists every target in every package.",
        "Each line is a label followed by the rule behind it."],
        SRC + "verbatim output, tabs shown as spaces"),
    Scene("Step 4: trace the edges", answer, [
        "graph prints each target with the edges leaving it.",
        "Read upward: lib feeds app compile, which feeds the test. Lint is a gate."],
        SRC + "verbatim output; diagram redrawn from the --json edges"),
    Scene("How to tell it worked", proof, [
        "First, the exit status is zero.",
        "Second, the JSON output has three edges, matching three declared dependencies.",
        "Third, the folder still holds only the manifest. No target ran."],
        SRC + "evidence/captured.json"),
    Scene("Now break it on purpose", broken, [
        "Misspell one label to see a failure.",
        "The command exits with status one and prints an error instead of a graph.",
        "The message does not say which label is wrong, so keep manifests small."],
        SRC + "verbatim stderr"),
    Scene("The whole loop", recap, [
        "Describe, list, trace, then check the exit status and the edge count."],
        "Rerun: evidence/capture.py"),
]
