"""State: what the port is, how far it is, and what nobody can see yet."""
from kit import BLUE, INK, LINE, MUTED, PALE, PANEL, RUST, Scene, ease, load

S = load("state.json")
UNITS = sum(n for n, _ in S["ledger"].values())
DONE = sum(v for _, v in S["ledger"].values())
COMMITS = sum(S["commits_by_day"].values())
FIRST, LAST = S["snapshots"][0], S["snapshots"][-1]
UP = S["upstream"]


def ledger(c, t):
    c.text(56, 112, str(DONE), "head", 150, BLUE, t.k(1))
    c.text(56, 290, f"of {UNITS} units Verified", "bold", 26, INK, t.k(1, .2))
    c.text(56, 326, f"{UNITS - DONE} are Partial", "sans", 22, MUTED, t.k(1, .4))
    c.text(56, 392, "Verified means the whole", "sans", 20, INK, t.k(2))
    c.text(56, 420, "scoped public contract was", "sans", 20, INK, t.k(2))
    c.text(56, 448, "checked against the pinned", "sans", 20, INK, t.k(2))
    c.text(56, 476, "upstream source.", "sans", 20, INK, t.k(2))
    y = 112
    n = 0
    for name, (count, verified) in S["ledger"].items():
        c.text(470, y, name, "sans", 19, INK, t.k(0, .1 + n * .1))
        for i in range(count):
            x = 470 + i * 25
            k = t.k(0, .2 + n * .1 + i * .02, .4)
            if i < verified:
                c.rect(x, y + 28, x + 21, y + 49, LINE, k)
                c.rect(x, y + 28, x + 21, y + 49, BLUE, t.k(1, .1 * i), on=LINE)
            else:
                c.rect(x, y + 28, x + 21, y + 49, LINE, k)
        n += 1
        y += 75


def burst(c, t):
    days = list(S["commits_by_day"].items())
    base, top = 480, 175
    c.text(56, 100, "Commits per day, December 2026 (Pacific time)", "sans", 20, MUTED, t.k(0))
    for i, (day, count) in enumerate(days):
        x = 70 + i * 90
        h = (base - top) * count / 311 * ease(t.k(0, .2 + i * .1, .8))
        c.rect(x, base - h, x + 56, base, BLUE)
        c.text(x + 28, base + 14, day, "sans", 20, MUTED, t.k(0), "ma")
        c.text(x + 28, base - h - 28, str(count), "bold", 20, INK if count else MUTED, t.k(0, .8 + i * .1), "ma")
    c.rect(56, base, 700, base + 2, LINE, t.k(0))
    c.text(780, 100, "End of", "sans", 20, MUTED, t.k(1))
    for i, snap in enumerate((FIRST, LAST)):
        c.text(1020 + i * 190, 100, snap["day"], "sans", 20, MUTED, t.k(1), "ra")
    rows = [("Test declarations", "tests", 1), ("Lines of Zig in src", "lines", 1), ("Verified units", "verified", 2)]
    for r, (label, key, cue) in enumerate(rows):
        y = 150 + r * 118
        k = t.k(cue, .15 * r if cue == 1 else 0)
        tone = RUST if key == "verified" else INK
        c.text(780, y, label, "sans", 20, INK, k)
        c.text(1020, y + 32, f"{FIRST[key]:,}", "head", 36, tone, k, "ra")
        c.text(1210, y + 32, f"{LAST[key]:,}", "head", 36, tone, k, "ra")
        c.rect(780, y + 92, 1210, y + 93, LINE, k)


def target(c, t):
    left, right = 130, 1150
    span = 14.0  # 11 to 25 December

    def x(day):
        return left + (day - 11) / span * (right - left)

    c.text(56, 118, "smithers (TypeScript, upstream)", "bold", 22, INK, t.k(0))
    c.line([(x(11), 200), (x(24.9), 200)], RUST, t.k(1, 0, 2.0), 6)
    c.text(56, 330, "smithers-zig (this port)", "bold", 22, INK, t.k(0))
    c.line([(x(11.3), 412), (x(17.7), 412)], BLUE, t.k(0, .3, 1.0), 6)
    if t.k(0) >= 1:
        c.dot(x(11.17), 200, 9, INK)
    c.text(x(11.17), 226, "pinned commit 22e35152", "mono", 17, INK, t.k(0, .3), "la")
    c.text(x(11.17), 252, "11 Dec", "sans", 18, MUTED, t.k(0, .3), "la")
    if t.k(1, 1.5) >= 1:
        c.dot(x(24.9), 200, 9, RUST)
    c.text(x(24.9), 226, f"+{UP['commits_after_pin']:,} commits", "head", 32, RUST, t.k(1, 1.5), "ra")
    c.text(x(24.9), 268, "by 24 Dec", "sans", 18, MUTED, t.k(1, 1.5), "ra")
    c.text(x(17.7), 436, "latest commit 13f59cea", "mono", 17, INK, t.k(0, .8), "ra")
    c.text(x(17.7), 462, "17 Dec", "sans", 18, MUTED, t.k(0, .8), "ra")
    c.text(x(18.4), 402, "no port commits since", "sans", 20, MUTED, t.k(2))


def workflows(c, t):
    rows = [("Inspect a build graph", "index, graph, and an MCP server", 0),
            ("Serve run state", "read-only gateway over an existing SQLite file", 1),
            ("Evaluate a project", "eval run, baseline, compare (Linux sandbox)", 1),
            ("Run approved Markdown flows", "loopback only, bearer token, Linux", 1)]
    for i, (name, note, cue) in enumerate(rows):
        y = 112 + i * 86
        k = t.k(cue, .25 * i if cue else .1)
        c.panel(56, y, 1168, 70, k)
        c.text(84, y + 22, name, "bold", 23, INK, k, on=PANEL)
        c.text(540, y + 24, note, "sans", 20, MUTED, k, on=PANEL, fit=660)
    c.text(56, 484, "CI runs on Ubuntu 24.04 and macOS 26. This session could not read run results.", "sans", 20, INK, t.k(2))


def adoption(c, t):
    c.text(56, 104, "Asked", "sans", 19, MUTED, t.k(0))
    c.text(430, 104, "Answer on 25 Dec 2026", "sans", 19, MUTED, t.k(0))
    rows = [("Users", "UNAVAILABLE", "no primary source publishes it", 0),
            ("Stars, forks, issues", "UNAVAILABLE", "GitHub API refused anonymous access here", 0),
            ("Package downloads", "UNAVAILABLE", "npm download counts were not reachable", 0),
            ("Tagged versions", "0", "git tags; the only branch is main", 1),
            ("Commit author names", "1", f"across all {COMMITS} commits", 1)]
    for i, (name, value, why, cue) in enumerate(rows):
        y = 140 + i * 82
        k = t.k(cue, .2 * (i if cue == 0 else i - 3))
        c.rect(56, y, 1224, y + 1, LINE, k)
        c.text(56, y + 26, name, "bold", 23, INK, k)
        c.text(430, y + 26, value, "bold", 23, RUST if value == "UNAVAILABLE" else INK, k)
        c.text(660, y + 28, why, "sans", 20, MUTED, k, fit=564)


def field(c, t):
    heads = [(56, "npm package"), (470, "Project"), (740, "Latest"), (880, "Published"), (1070, "On npm since")]
    for x, head in heads:
        c.text(x, 104, head, "sans", 19, MUTED, t.k(0))
    for i, row in enumerate(S["npm"]):
        y = 138 + i * 62
        k = t.k(0, .1 + i * .12)
        if i == 0:
            c.rect(44, y, 1236, y + 60, PALE, t.k(1))
        back = PALE if i == 0 and t.k(1) > .5 else "#EAEFF2"
        c.rect(56, y, 1224, y + 1, LINE, k)
        c.text(56, y + 19, row["name"], "mono", 20, INK, k, on=back)
        c.text(470, y + 18, row["by"], "bold", 20, INK, k, on=back)
        c.text(740, y + 19, row["latest"], "mono", 20, INK, k, on=back)
        c.text(880, y + 19, row["published"], "mono", 20, INK, k, on=back)
        c.text(1070, y + 19, row["created"], "mono", 20, INK, k, on=back)
    c.text(56, 530, "smithers-zig itself has no npm release. Its smthrs tarball is a local build.", "bold", 21, INK, t.k(1, .3))


def close(c, t):
    c.text(56, 130, "Watch one number.", "head", 60, INK, t.k(0))
    for i in range(UNITS):
        x, y = 56 + (i % 43) * 27, 260 + (i // 43) * 34
        c.rect(x, y, x + 22, y + 28, BLUE if i < DONE else LINE, t.k(0, .2 + i * .008))
    c.text(56, 372, f"{DONE} / {UNITS} Verified", "head", 44, BLUE, t.k(0, .8))
    c.text(56, 450, "PORTING.md, updated in the same repository as the code", "sans", 22, MUTED, t.k(1))


SRC = "Source: smithersai/smithers-zig @ 13f59cea, "
SCENES = [
    Scene("Smithers in Zig: an incomplete port, by its own account", ledger, [
        "smithers-zig is an experiment: porting the headless Smithers packages to Zig.",
        f"Its own ledger tracks {UNITS} units. {DONE} are Verified and {UNITS - DONE} are Partial.",
        "Verified is a high bar, so Partial can still mean a tested subset."],
        SRC + "PORTING.md, 17 Dec 2026"),
    Scene(f"{COMMITS} commits in seven days, most of them on day one", burst, [
        f"All {COMMITS} commits landed between 11 and 17 December 2026.",
        "From the end of day one, tests grew by 353 and source by 71,455 lines.",
        "Volume is not parity: Verified units went from two to three."],
        "Source: git history of smithersai/smithers-zig, commits b9d68334 and 13f59cea; lines include tests and tables"),
    Scene("The target keeps moving", target, [
        "The port compares itself with one pinned upstream commit from 11 December.",
        f"By 24 December, upstream had added {UP['commits_after_pin']:,} commits after that pin.",
        "Matching the pin is not the same as matching today's Smithers."],
        "Source: git history of smithersai/smithers (22e35152..4610240e) and smithers-zig, read 25 Dec 2026"),
    Scene("What the command line covers today", workflows, [
        "The build graph commands work from one JSON file and run no targets.",
        "Other commands serve run state, run evaluations and execute approved flows.",
        "Continuous integration is configured for Linux and macOS."],
        SRC + "README.md and .github/workflows/ci.yml"),
    Scene("Adoption: mostly unavailable", adoption, [
        "Users, stars and downloads are unavailable here, so this video gives no estimate.",
        "Git does show zero tags and a single author name."],
        "Source: git ls-remote and git log on github.com/smithersai/smithers-zig, 25 Dec 2026"),
    Scene("The field it would enter", field, [
        "Teams choosing durable workflows today have several shipping npm packages.",
        "Upstream Smithers publishes smthrs. The Zig port has no npm release of its own."],
        "Source: registry.npmjs.org package metadata, read 25 Dec 2026; a list of alternatives, not a ranking"),
    Scene("What would change this picture", close, [
        f"The figure to follow is Verified units: {DONE} of {UNITS} on 17 December 2026.",
        "Until it climbs, treat smithers-zig as an experiment to read and test."],
        SRC + "PORTING.md"),
]
