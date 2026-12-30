# Smithers Zig

This is an experiment in porting the headless Smithers packages to Zig. The port is incomplete. [PORTING.md](PORTING.md) pins the upstream sources and tracks parity by package.

## Build

Use Zig 0.17.1. The library uses the Zig standard library. The Linux and macOS CLI uses the host C runtime to load SQLite for local control commands.

```sh
zig build check
zig build test
zig build
```

`zig build test-inventory` compares inline test declarations under `src/` with the tests the compiler registers in the unit suite. Linux and macOS CI run the inventory with the unit tests. An empty source inventory fails even when the binary contains tests. Check the source directory if you see `EmptyUnitInventory`.

```sh
printf '%s\n' '{"b":2,"a":1}' | zig-out/bin/smithers-zig canonical
printf '%s\n' '{"b":2,"a":1}' | zig-out/bin/smithers-zig key
```

Run `zig build bench -Doptimize=ReleaseFast` to measure parsing and canonical
serialization of 32 and 1,024 nested workflow records. Each case checks all
output bytes against an independently ordered fixture. It reports nine
samples and the median in nanoseconds after one warm-up. The largest arena
capacity in bytes includes parsing and serialization, excluding fixtures.
Compare runs on the same host and Zig version.

The database library accepts an injected SQL driver. To test the SQLite adapter against a system library, run `zig build test-sqlite -Dsqlite-library=/absolute/path/to/libsqlite3.so`. The default test suite runs without SQLite.

Run `zig build test-ffi` for the native C ABI and atomic framing checks. The FFI port retains the [upstream AGPL license](ffi/LICENSE).

Run `zig build test-jj -Djj-executable=/absolute/path/to/jj` to verify snapshots, quoted diffs, pinned workspace creation, and revert with Jujutsu 0.39 or later in a temporary checkout.

The native `jj_wasm.simple.native_engine.Root` service accepts a preopened POSIX workspace, injected metadata and an allocator. It supports embedded SimpleBackend initialization, snapshot, status, diff, resolved restore, operation restore, workspace add and workspace forget through the reactor request contract. Workspace add requires an explicit grant to a preopened destination. Opening a linked checkout requires a resolver that supplies a pinned repository directory. Checkout, registry and operation-head updates recover from interrupted publication.

Run `smithers-zig doctor --root <project> --json` for local discovery, migration, legacy-run, and host diagnostics. Pass `--sqlite-library <absolute path>` or set `SMITHERS_SQLITE_LIBRARY` when the project has an existing database. Queries open SQLite read-only. The selected SQLite library may initialize WAL sidecars during a read or refuse a WAL database when its sidecars are absent. Doctor reports each legacy database once, reports orphaned sidecars in legacy projects, and includes SQLite result codes for failed queries. [SQLite WAL behavior](https://www.sqlite.org/wal.html#read_only_databases)

Run `smithers-zig ls --root <project>` to list discovered flows and homepage apps. Add `--json` for the listing document. The command reads bounded regular `.smithers/factory.json` and `.smithers/home.json` files for presentation without evaluating project declarations. An oversized projection leaves the discovered flows visible. JSON output preserves lone UTF-16 units as escapes. Human output stays valid UTF-8 and escapes terminal controls.

Run `smithers-zig --remote https://<control-host> ls --json` to list flows from a remote Control gateway. `SMITHERS_REMOTE` also selects the gateway, and `SMITHERS_TOKEN` supplies its bearer credential. Requests use Effect NDJSON, enforce a deadline, and keep the credential on the configured endpoint. The client reads each page and rejects repeated cursors. Remote listing avoids local database startup.

The opt-in PostgreSQL tests use a fresh private Unix-socket cluster with the fixture role `fixture_admin`. Supply `-Dpostgres-library`, `-Dpostgres-fixture-socket`, and `-Dpostgres-fixture-port` to `zig build test-postgres`. Include `-Dsqlite-library` to exercise the shared trigger contract across both engines.

`zig build test-fuzz` replays journal history, reservation and database savepoint traces against independent models. It also checks Code Mode frame parsing, tool-call limits and terminal settlement with an in-memory handler, compares journal divergence with generated pairs of typed fixtures, and checks canonical JSON round trips and admitted byte counts. On Linux, `zig build test-fuzz --fuzz=20000` enables bounded coverage-guided fuzzing. `zig build verify-lean` audits Lean 4.35.0 proofs for journal cursors, compaction ranges, sequence reservations and partition lock accounting, then compares the executable models with the Zig implementations over 29,512 cases. It also checks 16,111 canonical JSON vectors against the pinned Smithers specification, including serialization, the 10,000-level depth boundary, UTF-16 handling, exact byte counts, and located input refusals. Pass `-Dlean=/absolute/path/to/lean` to select a toolchain explicitly. [Pinned canonical JSON specification](https://github.com/smithersai/smithers/tree/22e35152356d4d1a9f46e8e93a26be620af7a1a6/packages/smithers/flows/canonical/spec/lean/canonical)

`zig build verify-smt` checks four arithmetic invariants with Z3. They cover Code Mode ordinals, journal reservation floors, lossy queue byte accounting and stale PostgreSQL leases. It also checks that adding a visible edge preserves exactly one caption per selected or reached target in the Mermaid model. The models under `verify/smt` are hand-written and the solver does not read the Zig source, so this step cannot detect a change in the implementation. Pass `-Dz3=/absolute/path/to/z3` to select the solver explicitly.

Run `zig build test-cli -Dsqlite-library=/absolute/path/to/libsqlite3.so` for installed CLI checks against disposable databases and loopback services. On Linux, `test-cli-sandbox` also exercises installed eval and gateway workflows with `-Dcodemode-zig-root` and `-Dcodemode-bubblewrap` configured.

On Linux or macOS, `zig build package-npm` builds the local `smthrs` experiment tarball under `zig-out/npm/`. It includes the compiled migration notice and the platform's native CLI. Run `zig build test-npm` with Node 22.19 or later to test both module formats and both command aliases using an offline install.

CI runs the PostgreSQL storage fixtures on PostgreSQL 18 with UTF-8 encoding. The pinned memory search migration uses the `pg_c_utf8` collation available in PostgreSQL 17 and later.

## Target inspection

The `index`, `query` and `graph` commands read a native declaration manifest. A manifest has a `packages` array and may set `current_package` for labels such as `:test`. Use `--json` for structured output or `--mermaid` on `graph` for a Mermaid diagram. These commands read the manifest and resolve its declared edges without running targets.

These commands list targets in label order. In JSON, each target’s `kinds` array keeps the first occurrence of each kind in declaration order. For example, `["run", "lint", "run"]` becomes `["run", "lint"]`. The planner still checks membership independently of that order.

Mermaid diagrams label the selected targets and their direct dependencies. Shared dependencies appear once, even when several edges reference them. The JSON fields `roots` and `targets` still describe only the selection. The graph omits key-only dependencies and follows outgoing edges only from selected targets.

```json
{
  "version": 1,
  "packages": [
    {
      "path": "app",
      "targets": [
        { "name": "compile", "rule": "ZigBuild", "kinds": ["build"] },
        { "name": "test", "rule": "ZigTest", "kinds": ["test"],
          "dependencies": [{ "pattern": ":compile" }] }
      ]
    }
  ]
}
```

```sh
zig-out/bin/smithers-zig index --packages packages.json '//app:*' --json
zig-out/bin/smithers-zig graph --packages packages.json '//app:test' --mermaid
```

Use `query` to inspect a manifest without executing a build. Quote the expression in a shell.

```sh
zig-out/bin/smithers-zig query --packages packages.json '//app:*'
zig-out/bin/smithers-zig query --packages packages.json 'deps(//app:test)'
zig-out/bin/smithers-zig query --packages packages.json 'rdeps(//app:compile)' --json
```

The second command prints the following two lines.

```text
//app:test depends on 1 target
  //app:compile
```

The third returns `{"query":"rdeps(//app:compile)","root":"//app:compile","dependents":["//app:test"]}`.

A plain query lists matching targets. Its JSON uses `query` for the expression and `targets` for the rows. Plain text pads columns by UTF-16 length. Use JSON for names that occupy multiple terminal columns.

Both dependency expressions require a single matching target. They follow data, gate and service edges transitively, skip key-only links and report each other label once, even in a cycle. The `edges` array in a forward JSON query contains just the root’s direct edges. Reverse queries read every declaration to find incoming edges, so an invalid dependency elsewhere can stop the query. Forward queries only expand reachable nodes.

The native CLI requires a manifest. It does not evaluate TypeScript declarations or resolve external repositories. The manifest limit is 4 MiB and 200,000 JSON scanner tokens, including fragments of escaped strings. Graph and dependency queries each allow up to 200,000 expanded edges. Use JSON if an unusually wide listing exceeds the 16 MiB column padding budget.

To expose the read-only `index` and `graph` commands to an MCP client, launch `zig-out/bin/smithers-zig --mcp --packages packages.json` as a stdio server. The client receives access to the selected manifest through tool discovery. The server does not read package paths supplied in an MCP request or run declared targets.

### Export a manifest from Smithers

Use the [optional exporter](scripts/export_target_manifest.mjs) to inspect an existing Smithers source tree. **Run it only in a trusted checkout.** Node evaluates the workspace's TypeScript declarations with your permissions. It does not schedule the declared targets. Keep the output private if labels, summaries or dependency names are sensitive.

These commands assume sibling `smithers-zig` and `smithers` checkouts. Start in `smithers-zig` with Zig 0.17.1, Node 26.15.1 and pnpm 11.25.0 available. The example was checked against [Smithers 8c4de75](https://github.com/smithersai/smithers/commit/8c4de757c8fe6f1ee6e9ee8ef119d96edaffa0b7). Other revisions may have different declaration APIs or install requirements.

```sh
zig build
native="$PWD"
cd ../smithers
pnpm --filter smithers --filter '@smthrs/build-cli...' --filter '@smthrs/repo-targets...' install --frozen-lockfile --ignore-scripts
out="$(mktemp -d)/packages.json"
node "$native/scripts/export_target_manifest.mjs" "$out"
"$native/zig-out/bin/smithers-zig" query --packages "$out" 'deps(//packages/smithers/flows/flow:lib)'
```

The first line at that revision is `//packages/smithers/flows/flow:lib depends on 25 targets`. The exporter requires a new output path. If the file already exists, choose a fresh path. Remove the file and its temporary directory when finished.

The export records named targets, effective kinds and visible edges after the TypeScript loader resolves private helpers. It rejects external repository targets. Use absolute labels. Regenerate the snapshot after changing declarations. The result omits execution settings and is unsuitable for scheduling builds. Once exported, the file can be queried with the native binary without Node. Run `node --test test/export_target_manifest.test.mjs` from the Zig checkout for the exporter's local tests.

### Inspect the owners of a package

When a teammate asks who can review a target, export ownership from the same trusted workspace. The flag is optional. Run these commands in the same shell as the export above, from the Smithers source checkout.

```sh
owned="$(mktemp -d)/ownership.json"
node "$native/scripts/export_target_manifest.mjs" --include-owners "$owned"
"$native/zig-out/bin/smithers-zig" query --packages "$owned" 'owners(//packages/smithers/flows/flow:lib)' --json
```

The result names the package, its owners with reasons, the agent policy for its `PACKAGE.ts` and the upstream packages reached from **all** its targets. Pick an expression that resolves to one target. A plain package name selects its `default` target. Omit `--json` for the text listing.

The flag writes a version 2 manifest. The original command still writes version 1. A version 1 snapshot works for graphs, listings and dependency queries. An owner query against it exits with an error because the necessary data is missing. Regenerate with the flag. Keep the version 1 snapshot to use with older binaries.

To try the native query without a checkout of the TypeScript workspace, save this file as `review.json` in the Zig checkout.

```json
{
  "version": 2,
  "packages": [
    { "path": "app", "targets": [{ "name": "default" }] }
  ],
  "ownership": {
    "workspaceOwners": ["team:support"],
    "packages": [
      { "path": "", "owners": ["sam"], "noparent": false, "agentPolicy": "human-approve", "upstream": [] },
      { "path": "app", "owners": [], "noparent": false, "agentPolicy": "deny", "upstream": [] }
    ]
  }
}
```

Run `zig-out/bin/smithers-zig query --packages review.json 'owners(//app)'` and expect this output.

```text
//app agents: deny
  sam                       approve  inherited from //
```

Change the app's `noparent` to `true` and run it again. The workspace fallback now supplies `team:support` with reason `workspace`. Restore `false` and confirm Sam returns.

Include every package in `ownership.packages`, including ancestors without targets. A missing ancestor could silently change inheritance. The exporter includes them automatically. Zig combines declarations from the nearest package up to the root, keeping the reasons for repeated names in that order. The first `noparent` stops inheritance. Workspace owners apply only when no package supplied a name. Agent policy and transitive upstream paths come from the source loader because file rules and unnamed dependencies can affect them.

The displayed policy applies to `PACKAGE.ts`. Source files in the same package may have different overrides. Treat the output as a historical report. It cannot authorize a change or resolve an arbitrary file's policy. Keep ownership snapshots private. Delete the scratch files and empty temporary directories after comparing results.

## Control gateway

Use `init-state` to create a native workspace database in an existing directory. It installs the journal, Control ledger and native engine schema, then publishes a mode-`0600` database at the requested path. An existing destination is preserved. Pass the absolute path to a trusted SQLite library.

```sh
zig-out/bin/smithers-zig init-state --state /path/to/workspace.sqlite \
  --sqlite-library /path/to/libsqlite3.so
zig-out/bin/smithers-zig serve --state /path/to/workspace.sqlite \
  --sqlite-library /path/to/libsqlite3.so --port 3000
curl http://127.0.0.1:3000/health
```

`POST /rpc` accepts NDJSON `List` requests for runs and individual or global `Watch` requests. Followed watches stream events and idle heartbeats. Individual-run heartbeats carry the last delivered cursor so clients can resume on reconnect. The gateway opens SQLite read-only by default and closes a connection after one request or five minutes.

When `SMITHERS_TOKEN` is set, RPC requests require its bearer credential. A non-loopback bind requires an explicit `--listen` and `SMITHERS_TOKEN`.

Set `OTEL_EXPORTER_OTLP_ENDPOINT` to export gateway request spans over OTLP/HTTP. Pass `--otlp-ip` with the collector's numeric address. The endpoint supplies the port and HTTPS hostname. For an HTTPS collector, pass `--otlp-ca` with the absolute path to its trusted PEM CA bundle. The CLI accepts the standard `OTEL_EXPORTER_OTLP_HEADERS` encoding for optional collector headers. On SIGINT or SIGTERM, the traced gateway joins active requests and gives the exporter up to three seconds to drain.

```sh
OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318 \
  zig-out/bin/smithers-zig serve --state /path/to/workspace.sqlite \
  --sqlite-library /path/to/libsqlite3.so --otlp-ip 127.0.0.1
```

Use `observability.otlp.wire.logRecord(arena, log, now_ms)` to prepare a single log for an exporter. It uses the supplied Unix time in milliseconds for both the event and observation time. For example, 42 ms becomes `"42000000"` in both nanosecond fields. Keep the input strings and arena alive until serialization finishes.

A log without a span still carries its severity, message and attributes. If either the trace ID or the span ID is all zero, the exporter omits both identifiers. Leading zeroes in valid IDs are preserved. A span ID with only its final byte set to `0xcd` appears as `"00000000000000cd"` alongside a valid trace ID.

Read counter values as cumulative totals since the start of the measurement period. Two readings of 4 and 7 in that period mean three new events. The `flows_seat_active` gauge reports the current seat count and can decrease. The registry saturates counters at the unsigned 64-bit maximum. OTLP sends values through the signed 64-bit maximum as decimal `asInt` strings. Larger values use `asDouble` and may lose integer precision.

The Zig exporter tracks discard events in `flows_observability_otlp_dropped`. A failed batch increments this counter once. Use `flows_observability_otlp_records_dropped` for the number of records lost, including queued records discarded after a failure and offers dropped during the signal's one-minute disable window. The export receipt counts records as sent on HTTP 2xx, including batches the collector partially rejected.

The native transport reads up to 16 KiB of an HTTP 200 `application/json` response within the original request deadline. It records OTLP `partialSuccess` counts in `flows_observability_otlp_rejected_spans`, `flows_observability_otlp_rejected_log_records`, and `flows_observability_otlp_rejected_data_points`. A single metric record can contain many data points. Check these counters separately from local drops. The exporter discards collector messages and treats a warning with zero rejections as success.

Malformed, truncated, oversized, stalled or signal-mismatched JSON responses increment `flows_observability_otlp_unreadable_responses`. The exporter skips untyped responses. Neither partial rejection nor unreadable JSON triggers a retry or disables the signal. For example, if a collector reports one rejected span in a batch of five, the receipt shows five records sent, one rejected span and zero local drops.

With `SMITHERS_TOKEN` set, `--write-control` opens an existing native database in WAL mode and enables the `Cancel` RPC. An existing database with tables must have a Smithers migration ledger. Startup retries transient SQLite lock failures during inspection and WAL conversion. Cancel records the authenticated cancellation request and its idempotency receipt atomically. The driving host observes the durable request and settles the execution. An existing migrated Control ledger also enables Steer. Steering notifications commit with their journal events and receipts, and are delivered by the driving host at turn boundaries. Signal uses the migrated inbox. The gateway admits commands under the authenticated principal, and the injected driver binds and settles them.

`--flow-root /absolute/path/to/flows` enables `List` with `_tag` set to `flows`. The native scanner reads metadata from Markdown flows with JSON or bounded YAML frontmatter and includes discovery warnings in the response. YAML preserves unquoted scalar text and supports block mappings, sequences, inline collections, bounded backward aliases, and folded or literal strings. With a writable migrated Control ledger, the authenticated `Plan` RPC also compiles a native review graph from the measured Markdown source and stores the review and its approval token. A new review requires the source bytes to match the discovery snapshot. Add `--allow-plan-decisions` to explicitly delegate Plan approvals and denials to the configured gateway bearer. This option requires `--write-control` and a migrated plan ledger.

On Linux, add `--run-markdown` to `serve --write-control --flow-root /absolute/path/to/flows` to admit approved Markdown runs and start a local recovery worker. The worker supports `Run` with `Plan` or `Retry`, plus cooperative `Pause` and `Resume`. This mode serves loopback and requires `SMITHERS_TOKEN`, an existing migrated ledger, and the Zig Code Mode paths below. Startup checks that the sandbox can run the configured Zig compiler.

Set `SMITHERS_MARKDOWN_SEAT` to the seat named in the flow and `SMITHERS_MARKDOWN_MODEL` to its provider model ID. Set `SMITHERS_MARKDOWN_MODEL_URL` to the exact OpenAI-compatible Chat Completions endpoint. The optional `SMITHERS_MARKDOWN_MODEL_TOKEN` supplies its bearer credential. The flow must declare the matching `model:call` capability. For HTTPS the capability resource is `host/model-id`, using `host:port/model-id` for a nondefault port. For loopback HTTP the resource includes `http://`. Each authoring call asks for up to 4,096 output tokens. This host supplies an empty tool catalog to the sandbox.

With a migrated signal inbox, an authenticated `Signal` named `cell-event` can wake a guest parked with `Client.park(.event, ...)`. The signal can arrive before the guest parks. The worker binds it to the exact wait and commits delivery with the wake. The next model request receives the JSON payload as resume data, up to 16 KiB.

Add `--allow-node-decisions` to delegate one-time confirmations for `Client.park(.approval, ...)` to the gateway bearer. The run journal publishes a `control.approval.requested` event with the complete decision payload. Submit that payload to `Approve` or `Deny`. The exact waiting cell receives `true` or `false` as its next model request’s resume data.

When the database has a migrated trigger store, `List` also accepts `triggers` and `fires`. Pass `--zoneinfo /absolute/path/to/zoneinfo` to evaluate IANA schedules from a pinned directory.

`List` with `_tag` set to `executions` returns observations within an authorized run tree. For a separate migrated engine database, pass `--execution-store /path/to/engine.sqlite`. The gateway opens it read-only and pins the source revision for the whole observation and ancestry check.

Operators can list stored review cards with `_tag` set to `plans`. Pass `--plan-store /path/to/control.sqlite` to attach a separate migrated Control database read-only.

`runs list`, `ps`, and `runs count` query an existing native SQLite database locally and print JSON. A list can resume with `--cursor` and the previous page's `nextCursor`. The same filters apply to a count, which reads every page in one SQLite snapshot.

```sh
zig-out/bin/smithers-zig runs list --state /path/to/workspace.sqlite \
  --sqlite-library /path/to/libsqlite3.so --status running --sort newest --limit 25
zig-out/bin/smithers-zig runs count --state /path/to/workspace.sqlite \
  --sqlite-library /path/to/libsqlite3.so --since 2026-12-01
```

`runs logs` prints the recorded events of one run as JSON Lines, using the same event shape as `Watch`. `--limit` accepts 1 to 10,000 events. When a limited read leaves events behind, stderr names the `--after` cursor that continues it. The cursor includes `--after-offset` when the page ends inside an entry that expands to several events. An ID with neither a run record nor events exits with status 1. `--follow` waits for new events and exits once the run has completed, failed or been cancelled. A journal without a run record, such as one that holds only alerts, has nothing to wait for and ends after its recorded events. Interrupting it leaves the run unchanged. Child executions keep their own logs under their own run IDs.

```sh
zig-out/bin/smithers-zig runs logs <run-id> --state /path/to/workspace.sqlite \
  --sqlite-library /path/to/libsqlite3.so --follow
```

## Inspect stored artifacts

Call `smithers.artifacts.filesystem.FileStore.inventory` with the artifact
runtime, allocator, workspace directory and a relative objects directory.
The default layout uses `smithers.artifacts.filesystem.default_directory`
(`.flows/objects`). A workspace with no store returns an empty slice and
stays unchanged. Invalid directory names and host errors propagate.

The caller frees the returned slice and keeps the workspace handle. Each
entry includes the address, size in bytes and native modification timestamp.
Order follows the filesystem. Sort by address before comparing inventories.
A listed address comes from the filename. Use the store's verified read
before trusting the bytes. Concurrent publication can change the listing.

## Local build cache

`serve-cache` starts the native result cache on loopback. Use an existing private directory, a trusted SQLite library with JSON support, and a cache namespace. The cache creates its own SQLite database and object directories under that root.

```sh
zig-out/bin/smithers-zig serve-cache --cache-root /path/to/private-cache \
  --sqlite-library /path/to/libsqlite3.so --namespace project-cache
```

Set `CACHE_READ_TOKEN` and `CACHE_WRITE_TOKEN` to distinct lowercase SHA-256 digests of the client bearer credentials. `CACHE_READ_NAMESPACE_PREFIX` optionally narrows read access to action keys below a prefix ending in `/`. The default endpoint is `127.0.0.1:7332`, with a public loopback health check at `/healthz`. Pass `--port 0` to select an available port and print it at startup.

`serve-cache` has no cobuild lease coordinator. It answers `404` on `/cobuild/`, and refuses a publication carrying `Smithers-Cobuild-Id` and `Smithers-Cobuild-Owner` with `412` before reading its body.

To run the published Smithers clients against the installed command, install them outside this repository and pass their `node_modules` directory. The test uses loopback only. Fences need `@smthrs/build-cli` 1.0.0-rc.24 or later.

```sh
npm install --ignore-scripts --prefix /path/to/clients @smthrs/build-cli@1.0.0-rc.29 @smthrs/artifacts@1.0.0-rc.29
zig build test-cache-client -Dsqlite-library=/absolute/path/to/libsqlite3.so \
  -Dsmithers-packages=/path/to/clients/node_modules
```

## Zig Code Mode

The CLI's `codemode` command takes a Zig source file. The library takes an injected `Runner`, `Handler`, allocator, and `std.Io`. Host tool calls use bounded JSON frames. A script terminates with a result, a successor program, or a reason to park. The host derives the successor digest from its source text.

The Linux adapter takes normalized absolute paths to a dedicated Zig installation, Bubblewrap with descriptor-mount support, and an existing owner-private mode-0700 scratch directory. It runs compilation and execution in separate namespaces under resource limits. The execution environment gets its compiled binary, the input and output pipes, and a syscall allowlist. Bubblewrap, GNU `timeout`, and util-linux `prlimit` are runtime requirements for this adapter.

```sh
export SMITHERS_ZIG_ROOT=/absolute/path/to/zig-distribution
export SMITHERS_BUBBLEWRAP=/absolute/path/to/bwrap
export SMITHERS_CODEMODE_SCRATCH=/absolute/path/to/private/scratch
zig-out/bin/smithers-zig codemode examples/echo.zig
```

The sample CLI registers `echo`. A caller embedding the library supplies the tool registry and enforces its authorization when dispatching each call.

On Linux, run the sandbox integration suite with the same Zig and Bubblewrap paths.

```sh
zig build test-codemode -Dcodemode-zig-root="$SMITHERS_ZIG_ROOT" \
  -Dcodemode-bubblewrap="$SMITHERS_BUBBLEWRAP"
```

## Project evaluations

On Linux, place a Zig evaluation module under your project's `evals/` directory and use the same sandbox settings as Code Mode. The module calls `evaluation.input` to receive a `describe`, `case`, or `score` request and responds with `client.done`. [The echo module](examples/echo.eval.zig) shows declarative cases, a built-in scorer and a scorer implemented in Zig.

```sh
mkdir -p /path/to/project/evals
cp examples/echo.eval.zig /path/to/project/evals/
zig-out/bin/smithers-zig eval run echo --root /path/to/project \
  --sqlite-library /path/to/libsqlite3.so --run-id demo
zig-out/bin/smithers-zig eval baseline demo --root /path/to/project
zig-out/bin/smithers-zig eval compare demo --root /path/to/project
zig-out/bin/smithers-zig eval scores demo --root /path/to/project
```

The CLI persists admitted inputs and observations in `.flows/engine.db` and publishes completed runs under `.flows/evals/runs/`. Repeating an interrupted run ID resumes its recorded inputs. A saved artifact occupies that run ID. Comparisons exit with status 1 for regressions or nondeterminism and 5 for inconclusive results.

Use `eval compare demo --output reports/demo.json` to save a report. Repeating the comparison with byte-identical output preserves the verdict and leaves the file untouched. If the contents differ, the CLI exits with status 5 and reports `eval_output_exists`. Choose a new output path to keep both reports.

## Checking diagnostic behavior

On a fresh project, `doctor` leaves `.flows` absent. The [integration test](test/doctor_cli.py) runs the compiled CLI with fresh, initialized and damaged databases, checks their contents after inspection and confirms no flow ran. SQLite may create sidecar files as described above.

After `zig build`, run the test with the path to your SQLite library. On macOS use `python3 test/doctor_cli.py zig-out/bin/smithers-zig /usr/lib/libsqlite3.dylib`.

Update this guide when a linked test changes. [Smithers dependency checks](https://github.com/smithersai/action/blob/201f5da6e2334d60b13ad220f33c391a5403cbab/docs/impact.md)
