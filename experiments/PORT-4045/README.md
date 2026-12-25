# Fleet triage

This experiment answers one operator question from an existing native workspace database: which runs need me, and why?

At commit `13f59ce`, `runs list --status` re-parses every run document for each batch of candidates, and `runs count` does so for every page of 500. Both take time that grows with the square of the history. The CLI has no summary across runs and no grouping of failures.

## Decision: STAY on SQLite, and use it better

Filtering in SQL over four expression indexes beat the alternative architecture, a columnar in-memory projection refreshed by row revision, on the tasks an operator repeats. The projection is kept here as evidence.

All times are milliseconds for a complete process on 100,000 runs, unless marked as a session. Each run document takes about 3.5 KB on disk. The machine was a shared 4-core Linux VM with a warm page cache.

| Task | Original CLI | SQL, no schema change | SQL, four indexes | Projection |
| --- | --- | --- | --- | --- |
| Newest 25 runs | 444 | 445 | 2.6 | 849 |
| Newest 25 failed | 65,283 | 935 | 2.8 | 962 |
| Oldest 25 awaiting approval | over 120,000 | 1,162 | 2.7 | 983 |
| Count every run | over 120,000 | 876 | 5.8 | 973 |
| Board with failure groups | not available | 1,672 | 46.8 | 947 |
| Session: count failed after a commit elsewhere | not available | not measured | 0.45 | 93 |

The indexes added 6% to the database, took 3.3 s to build, and raised the median durable heartbeat commit from about 0.14 ms to 0.26 ms.

Reopen the decision in favour of the projection if, on a real workspace, the indexed board takes over 1 s, or if the indexes add over 1 ms to the median durable commit. Reject the indexes if any answer differs from the original on readable data. Neither limit was reached at 500,000 runs for reads. Write cost was measured at 100,000.

## Run it

Use Zig 0.17.1. Build the original CLI with `zig build -Doptimize=ReleaseFast` in the repository root, then in this directory:

```sh
zig build test
zig build -Doptimize=ReleaseFast
LIB=/usr/lib/x86_64-linux-gnu/libsqlite3.so.0
ORIGINAL=../../zig-out/bin/smithers-zig

mkdir /tmp/fleet-check /tmp/fleet-data
python3 check.py $ORIGINAL zig-out/bin $LIB /tmp/fleet-check
for phase in seed index original candidates writes watch; do
  python3 bench.py $phase $ORIGINAL zig-out/bin $LIB /tmp/fleet-data 20000
done

zig-out/bin/fleet board --engine sql --state /tmp/fleet-data/runs-20000-indexed.sqlite --sqlite-library $LIB
zig-out/bin/fleet watch --state /tmp/fleet-data/runs-20000.sqlite --sqlite-library $LIB
```

`install-indexes` changes the schema of the database it is given. Use a copy. Give each benchmark run a fresh data directory.

## Limits

- The histories are synthetic. `fixture` writes them through the original `RunStore`, but status shares, document sizes and failure texts are assumptions.
- Every listing row is re-read by the original `ReadService`. Counts and boards are not. A row without a readable status or flow makes the SQL engine refuse filtered listings and counts, sometimes where the original would still return an earlier page. The SQL guard does not detect other decoding faults, such as an unknown field.
- Failure groups replace numbers and identifiers with `#` after the repository's redactor runs. Distinct causes that differ only in a number are merged.
- `watch` uses the projection only. PostgreSQL, the gateway's `List` request, macOS and cold page cache are unmeasured.
