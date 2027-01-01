# Sources

Read anonymously on 25 December 2026 (UTC). "Repository" is https://github.com/smithersai/smithers-zig at
`13f59ceaa09bf93155c110406efd59b457b342ad`, committed 17 December 2026 (Pacific).

## State

| Figure | Source | Method |
| --- | --- | --- |
| 85 units, 3 Verified, 82 Partial | Repository, `PORTING.md` | Table rows by status. The 6 excluded UI packages are not counted. |
| 450 commits; 311, 90, 1 and 48 a day; one author name; no tags; one branch | Repository git history, `git ls-remote` | Committer date in Pacific time |
| 1,503 to 1,856 test declarations; 300,929 to 372,384 lines | Commits `b9d68334` (end of 11 Dec) and `13f59cea` | `.zig` files under `src/`; lines include tests and generated tables |
| 1,650 upstream commits after the pin | https://github.com/smithersai/smithers | `git rev-list --count 22e35152356d4d1a9f46e8e93a26be620af7a1a6..4610240e6f75b58872a18c1364435d0aa4c5c5d7`; head dated 24 Dec 2026 |
| Command coverage, CI platforms | Repository, `README.md`, `.github/workflows/ci.yml` | Read, not all run |
| Package versions and dates | `https://registry.npmjs.org/<name>` for each package in `evidence/state.json` | `dist-tags.latest` and `time` |
| No `smithers-zig` npm package | https://registry.npmjs.org/smithers-zig | HTTP 404 |

Unavailable: users (no primary source found), stars, forks, issues and CI results (the GitHub API refused this
session), and npm downloads (`api.npmjs.org` was outside the session's network settings).

## Product

Commands follow the "Target inspection" section of `README.md`. The manifest is original. Output is in
`evidence/captured.json`. Zig 0.17.1 came from the `ziglang` 0.17.1 wheel on PyPI
(SHA-256 `ea6cc5d87b033cf0aedfbc8f9549a908cae6c50ac31f1698188fa48a74524b54`).

## Engineering

Every excerpt's file, line and text is in `evidence/excerpts.json`, checked against the pinned commit by
`check.py --source`. The request path is `src/gateway/http.zig:128`, `src/gateway.zig:146`, `src/control.zig:69`
and `:224`, `src/control/read.zig:51`, `src/control/sql_catalog.zig:73`, `src/run_store.zig:163` and
`src/engine_store_sql.zig:104`. Timings come from `evidence/capture.py` on a shared 4-core Linux machine.
