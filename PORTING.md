# Smithers port inventory

Smithers is pinned to [22e35152356d4d1a9f46e8e93a26be620af7a1a6](https://github.com/smithersai/smithers/tree/22e35152356d4d1a9f46e8e93a26be620af7a1a6).
The workspace pins [Effect 4.1.1](https://www.npmjs.com/package/effect/v/4.1.1). Read the package source for the services that a port uses. The flow-engine fork also has an [upstream Effect workflow baseline](https://github.com/Effect-TS/effect/tree/23e176a4f05ed3e81cc13a5d70111099692ea9a5/packages/effect/src/unstable/workflow).
Code Mode design is referenced at [OpenCode commit `2e32fd96`](https://github.com/anomalyco/opencode/tree/2e32fd96c02803ccbd13ab05908eff3fc628ccbe/packages/codemode).

The pinned npm workspace has 87 members. Of those, 74 are fully in scope, 7 include headless surfaces, and 6 are UI-specific. The two native workspace crates and their two standalone fuzz crates bring the in-scope inventory to 85 tracked units.

Membership comes from the root workspace globs and tracked package manifests. Partial means the repository has a tested subset. Mark a row Verified after checking the whole scoped public contract against the pinned source, including wire formats, named errors, injected services and applicable conformance tests. Formal specifications and fixtures provide parity evidence for their owning packages. Runtime and deployment code owned by a package is tracked with that package.

## Code Mode integration points

| Pinned source | Contract to check |
| --- | --- |
| `packages/smithers/agent/chain/src/ScriptRunner.ts`, `JsonBoundary.ts`, `Outcome.ts`, `QuickJsRunner.ts` | Host-neutral runner, serialized tool calls, typed script failures, and replay-safe outcomes. |
| `packages/smithers/agent/harness/src/QuickJSSandbox.ts`, `QuickJSLifecycle.ts`, `QuickJSVariant.ts`, `QuickJSWorkerd.ts` | Cell execution and lifecycle. Preserve authorized calls, interruption, bounded execution and durable replay across host placements. |
| `packages/smithers/agent/src/Agent.ts`, `AgentSession.ts`, `SmithersPlugin.ts` | Wire the native runner through the agent turn and session dependency boundaries. |
| `apps/sh/worker/CodeModeMcp.ts` | Keep the MCP catalog and its principal-bound caller, including approvals and sandbox capability checks. |
| `apps/mvp/worker`, `apps/vibelang/worker`, `packages/smithers/mcp` | Check host bindings and headless consumers of script execution. |

## Shared packages

| Package | Source | Scope | Status | Contract |
| --- | --- | --- | --- | --- |
| `smithers-ci` | `packages/ci` | Full | Partial | Native Zig ZON build graphs, cache manifests, deterministic affected-path closures and conservative grouping over injected source inspection and build evidence. Zig subprocess hosting, the raw server protocol, other languages, CLI and broader CI workflows remain. |
| `@smthrs/effect-code-storage` | `packages/effect-code-storage` | Full | Partial | Hosted REST methods, bounded reads, owned file streams, typed upstream failures and retry hints, and namespace-scoped ES256 credentials compatible with existing PEM keys. The concrete HTTP/TLS host and Git smart-HTTP head, ref and proxy services remain. |
| `@smthrs/effect-electric` | `packages/effect-electric` | Full | Partial | Canonical shape proxy admission, host-selected authority, guarded responses, bounded batch validation, jitter and retry hints, plus atomic row and cursor updates over injected storage. Live transports, native row storage, progressive subsets, watcher coordination and transaction waits remain. |
| `@smthrs/effect-tanstack-db` | `packages/effect-tanstack-db` | Full | Partial | Typed collection restore, optimistic batch mutations, injected persistence receipts and rollback, change subscriptions and ordered single-source queries. SQLite migrations, outbox, journal sync, lazy and joined queries remain. |
| `@smthrs/errors` | `packages/errors` | Full | Partial | Native error codes, documentation references, shallow details snapshots, stable JSON and structural decoding. VibeLang matcher and JavaScript subclass behavior are language-specific. |
| `@smthrs/fuzz` | `packages/fuzz` | Full | Partial | Deterministic case generation, upstream replay tokens with random and schedule tapes, and a virtual scheduler with priority, events, timers, bounded execution and finalization. Feedback-guided corpus management, automatic shrinking, failure confirmation and ambient fiber replacement remain. |
| `@smthrs/repo-targets` | `packages/repo-targets` | Full | Partial | Deterministic workspace membership and source reach, conventional TypeScript package declarations and three review rubrics over injected workspace and toolchain boundaries. Concrete discovery adapters, import analysis, execution and CI tooling remain. |
| `@smthrs/rpc` | `packages/rpc` | Full | Partial | Local identity, health, file, app, and LSP models, refusal codes, worker eligibility, Effect-compatible NDJSON envelopes, unary calls and resumable projection following. Remaining product schemas, concrete transports, multiplexed request handling, and typed durable projections remain. |
| `smthrs` | `packages/smthrs-deprecation` | Full | Partial | Byte-compatible notice, typed native import refusal, and `smthrs` and `smithers` installed aliases for the Zig CLI. npm import and npx distribution remain. |
| `@smthrs/testing` | `packages/testing` | Full | Partial | Exact seeded random streams, a cancellable virtual clock for engine and retry services, bounded turn gates, and scripted model/fallback fixtures. Full test-layer isolation, fixture recording and replay, simulated host resources and package conformance remain. |

## Flow runtime

| Package | Source | Scope | Status | Contract |
| --- | --- | --- | --- | --- |
| `@smthrs/artifacts` | `packages/smithers/flows/artifacts` | Full | Partial | Content-addressed store, memory and filesystem adapters, immutable cache, tier composition, backup fencing and remote transport port. Hosted adapters, full lease interoperability and exporter metrics remain. |
| `@smthrs/canonical` | `packages/smithers/flows/canonical` | Full | Partial | RFC 8785 serialization and bounded native JSON admission. Remaining contracts include record helpers, issue paths, and legacy surrogate compatibility. |
| `@smthrs/capability` | `packages/smithers/flows/capability` | Full | Partial | Parsing, matching, effect tiers, explicit ceilings, rule precedence and permission errors. Verify platform and grant-store interoperability. |
| `@smthrs/core` | `packages/smithers/flows/core` | Full | Partial | Markdown signatures and skills lowered through the native planner, including placements, permissions, resource declarations and deadlines. YAML parsing remains injected. General annotations, effect overlap and concrete host enforcement remain. |
| `@smthrs/crypto` | `packages/smithers/flows/crypto` | Full | Partial | Injected SHA-256 and UUID v5. Callback capture identity, WebCrypto binding, streaming and reusable digest prefixes remain. |
| `@smthrs/database` | `packages/smithers/flows/database` | Full | Partial | Injected SQL client, durable writer, SQLite binding, savepoints, commit/rollback hooks and migration ledger. PostgreSQL drivers, package migration definitions, trigger controls and database metrics remain. |
| `@smthrs/engine` | `packages/smithers/flows/engine` | Full | Partial | Static plan execution, checkpointed retries, bounded round handoffs, lineage deadlines, capability attenuation and a host that fences state publication through native run ownership. Dynamic graph scheduling, background liveness, transactional companion writes and proxy protocols remain. |
| `@smthrs/engine-store` | `packages/smithers/flows/engine-store` | Full | Partial | Local atomic files and SQLite state with revision fencing. Existing SQL schema, transactional lifecycle evidence, disaster recovery and store migrations remain. |
| `@smthrs/flow` | `packages/smithers/flows/flow` | Full | Partial | Native flow admission and execution identity sources, retry evaluation, step identities, deferred tokens and first-writer completion. Typed authoring, dynamic waits, queue processing and host parity remain. |
| `@smthrs/jj` | `packages/smithers/flows/jj` | Full | Partial | Injected Jujutsu CLI with operation-pinned snapshots and quoted diffs, guarded restore and revert, and pinned workspace creation. Content-addressed object memory service and atomic ref updates. Hosted object backends, native Wasm host and production platform trust adapters remain. |
| `@smthrs/journal` | `packages/smithers/flows/journal` | Full | Partial | Memory and SQLite adapters, commit-time native owner fencing, source identities, content deduplication across compaction, cursor pages and cross-connection following. SQLite notifications use the same journal rows. PostgreSQL, the lossy writer, automatic compaction policy and full diagnostic redaction remain. |
| `@smthrs/kernel` | `packages/smithers/flows/kernel` | Full | Partial | Guarded filesystem, subprocess, HTTP and Jujutsu, attended permission requests, attenuated views, and persistence-before-activation for replies and envelopes. Journal replay, platform transports and remaining service decorators remain. |
| `@smthrs/keys` | `packages/smithers/flows/keys` | Full | Partial | Stored-key text validation and derivation for native JSON. Verify composed schema interoperability and diagnostic parity. |
| `@smthrs/merge-queue` | `packages/smithers/flows/merge-queue` | Full | Partial | Guarded transitions, priority, bisection, CI command projection, durable queue CAS and repository target reconciliation. Background QueueFlow orchestration and concrete repository, inbox, CI and fixer adapters remain. |
| `@smthrs/observability` | `packages/smithers/flows/observability` | Full | Partial | Injected resources, durable logging, privacy and redaction, bounded metrics, and OTLP batching with selective retries. Exact Effect formatting, background SDK lifecycle, spans, process instrumentation, browser and relay entry points, and live transport verification remain. |
| `@smthrs/flows` | `packages/smithers/flows` | Full | Partial | Composed SQLite services, registered native flows, injected recovery, and owner-fenced admission, advancement, wake and cancellation with pinned plans. Additional authoring namespaces, scheduling, workspace and cross-run cache enforcement remain. |
| `@smthrs/patterns` | `packages/smithers/flows/patterns` | Full | Partial | Operational bounded fan-out, quarantine, escalation, intervention, review, saga, scan/fix/verify, and stall detection. Durable plan lowering, slots, decorators, remaining patterns and legacy cause encoding remain. |
| `@smthrs/plan` | `packages/smithers/flows/plan` | Full | Partial | Static DAG authoring, dependency and conflict validation, canonical wire keys and generation verification. Dynamic graph lowering and dispatch-time identities remain. |
| `@smthrs/plan-store` | `packages/smithers/flows/plan-store` | Full | Partial | Verified plan generations over atomic CAS, with pinned build identity and one-way decisions. The existing SQL schema and Control token, grant and receipt behavior remain. |
| `@smthrs/platform-browser` | `packages/smithers/flows/platform-browser` | Full | Partial | Bounded WAL publication and disposal, owner-scoped pending snapshot recovery and atomic acknowledgement, tab fanout, and WebLock and storage persistence over injected ports. Browser bindings, OPFS SQLite and leader transaction replay, runtime composition, filesystem, subprocess, language and terminal adapters remain. |
| `@smthrs/platform-bun` | `packages/smithers/flows/platform-bun` | Full | Partial | Native optimistic file replacement uses an authorized pinned directory, preimage check, staged publication, mode preservation, directory sync and replay. File batches, watching, subprocess, terminal and other Bun host services remain. |
| `@smthrs/platform-cloudflare` | `packages/smithers/flows/platform-cloudflare` | Full | Partial | ExecutionObject intent admission, idempotent wake and cancel, durable alarm, retry and report orchestration over injected storage, routing, clock and drive services. Live Durable Objects, SQL routing and worker transport, terminal and container services remain. |
| `@smthrs/platform-node` | `packages/smithers/flows/platform-node` | Full | Partial | Linux and macOS filesystem capabilities through pinned descriptors, bounded reads, and authorized exclusive creation. Atomic publication, batches, watches and remaining host services remain. |
| `@smthrs/run-store` | `packages/smithers/flows/run-store` | Full | Partial | Run snapshots, guarded ownership, atomic attempt inserts and upserts, heartbeat checkpoints, terminal transitions and paginated reads. Legacy schema migration, retention, telemetry, lineage operations, atomic companion journal events and live PostgreSQL verification remain. |
| `@smthrs/sandbox` | `packages/smithers/flows/sandbox` | Full | Partial | Sandbox policy admission, provider capability checks, legacy and current identities, and guest path and Jujutsu request validation. Provisioning, supervising sessions, process and file transports, and enforcement remain. |
| `@smthrs/secrets` | `packages/smithers/flows/secrets` | Full | Partial | Scoped placeholders, binding validation, echo scrubbing and audited egress through injected services. Live transports and sandbox host bindings remain. |
| `@smthrs/step-cache` | `packages/smithers/flows/step-cache` | Full | Partial | Local snapshot store, immutable provenance, composed cache tiers and the shared HTTP protocol. Indexed SQL storage and cross-store transactions remain. |
| `@smthrs/sync` | `packages/smithers/flows/sync` | Full | Partial | Typed authorized snapshots, exact public byte budgets, transactional restore receipts, and deterministic journal paging with generation fences. Live subscriptions, collaborative branch and shard protocols, signing and persistent public projections remain. |
| `@smthrs/time-travel` | `packages/smithers/flows/time-travel` | Full | Partial | Read-only inspect and replay, SQL fork intent fencing, rewind audits, compensation receipts, native and upstream run quarantine, and transactional journal archive/truncation. Fork and rewind orchestration, workspace restoration and live PostgreSQL remain. |

## Agents and integrations

| Package | Source | Scope | Status | Contract |
| --- | --- | --- | --- | --- |
| `@smthrs/chain` | `packages/smithers/agent/chain` | Full | Partial | Linux Zig ScriptRunner, outcomes, tool catalog, injected authorization and per-link call replay. Authoring, full lineage trampoline, journal migration and other host integrations remain. |
| `@smthrs/evals` | `packages/smithers/agent/evals` | Full | Partial | Suite and JSONL admission, ordered trial assembly, baseline comparison and regression gates with injected case execution. Runner dispatch, reporting, optimizer orchestration and devalue compatibility remain. |
| `@smthrs/fs` | `packages/smithers/agent/fs` | Full | Partial | Unicode-normalized route metadata and trie, bounded shell-free command parsing, lazy loader and schema-directed invocation seams. Filesystem discovery and the full schema projection, directive and Incur adapters remain. |
| `@smthrs/eval-swebench` | `packages/smithers/agent/harness/benchmarks/swebench` | Full | Pending | Package behavior, public contracts and accompanying conformance. |
| `@smthrs/harness` | `packages/smithers/agent/harness` | Full | Partial | Zig cell admission, durable model authoring, exact-source recovery, tool-prefix replay, frame budgets, and revision-fenced park and wake, including exact-source replay after an approval refusal. Context compaction, persistent realm semantics, full journaling, supervision and agent tool adapters remain. |
| `@smthrs/harness-detect` | `packages/smithers/agent/harness-detect` | Full | Partial | Pinned detector and model table, portable absolute binary search, concurrent version probes, bounded account hints, and isolated probe environments over an injected host. Native host composition and exhaustive upstream fixtures remain. |
| `@smthrs/integrations` | `packages/smithers/agent/integrations` | Full | Partial | Signed webhook admission and deduplication, event identities, PKCE, GitHub push validation, and Telegram polling over injected transport, credentials and clock. Durable cursor commits, other providers, GitHub REST and OAuth refresh remain. |
| `@smthrs/memory` | `packages/smithers/agent/memory` | Full | Partial | Namespace and bank identity, capability checks, and transactional SQLite notes, status, supersession and tag-filtered reads. Legacy migrations, PostgreSQL, recall, facts and threads remain. |
| `@smthrs/model` | `packages/smithers/agent/model` | Full | Partial | Deterministic request preparation, signed header separation, bounded framing, OpenAI Chat Completions and Anthropic Messages with signed thinking, tool boundaries, billed usage and spend-cap reset metadata over injected authorization and transport. Anthropic native deferred tools, other provider protocols, pool rebuilding, tracing and pricing remain. |
| `@smthrs/model-host` | `packages/smithers/agent/model-host` | Full | Partial | Credential-safe provider streams and durable outcomes, plus an injected native streaming HTTP adapter with redirect refusal and header and body deadlines. Live TLS provider verification, reservation recovery, route resolution, host tools and credential callbacks remain. |
| `@smthrs/agent` | `packages/smithers/agent` | Full | Partial | Headless prompt-flow launch pins descriptor, payload, seat and tool identities, and drives the native harness through an owner-fenced run row and revision-bound approval wake. Module delegation, automatic seat routing, child flows, steering, budget parking and control mutations remain. |
| `@smthrs/plugin` | `packages/smithers/agent/plugin` | Full | Partial | Bounded detached config and presets, deterministic plugin resolution, sealed cache identity, typed hook dispatch and scoped services. Manifest discovery, contribution loading and JSON Schema remain. |
| `@smthrs/registry` | `packages/smithers/agent/registry` | Full | Partial | Atomic first-found snapshots, declaration and execution digests, guarded local discovery and body loading, and Markdown and skill projection with injected frontmatter parsing. Native JSON frontmatter and prompt rendering are available. YAML adapter, static module closure, lockfile measurement, pack handling and execution loading remain. |
| `@smthrs/eval-agent` | `packages/smithers/agent/regression` | Full | Pending | Package behavior, public contracts and accompanying conformance. |
| `@smthrs/scorers` | `packages/smithers/agent/scorers` | Full | Partial | Stable scorer identities, text, latency and diff scoring, replay-stable sampling, and fixed-suite score gates. Schema and sandbox callbacks are injected. Checks, model rubric and durable score stores and runners remain. |
| `@smthrs/std` | `packages/smithers/agent/std` | Full | Partial | Checkpoint capture and scoped materialization over an injected repository, safe checkpoint path relocation, plan update admission and tree fingerprint parsing. Concrete Git and container adapters, fingerprint measurement and remaining standard tools remain. |
| `@smthrs/triggers` | `packages/smithers/agent/triggers` | Full | Partial | Cron and injected time zones, SQLite registration, fenced claims, lease recovery and history, plus a one-shot scheduler with bounded dispatch, heartbeats, compensation and idempotent retries. Continuous scheduling, production Control execution, parked approvals, PostgreSQL, system time zones and webhook transport remain. |

## Build, control and distribution

| Package | Source | Scope | Status | Contract |
| --- | --- | --- | --- | --- |
| `@smthrs/app-core` | `packages/smithers/app-core` | Full | Partial | Issuer-local principals and nested ceilings, protected launch confirmations, catalog and paginated reads, and principal-checked projections. Durable execution and provenance, live queries, and client adapters remain. |
| `@smthrs/app-state` | `packages/smithers/app-state` | Full | Partial | Plan tree, chat and pins reducers, plus shard and replica epoch fencing, command receipts, commit order, snapshot recovery and optimistic rebasing. Lean receipts verify native decisions and intermediate and final replica states. End-to-end product integration remains. |
| `@smthrs/build-cli` | `packages/smithers/build/build-cli` | Full | Partial | Cross-platform target labels and graph planning, text/JSON/Mermaid inspection, upstream-compatible action keys, bounded dependency scheduling and scoped cleanup, and cache admission and publication over injected rules and stores. Filesystem/action-cache adapters, evidence-backed artifact restoration, package discovery, private graph edges, concrete rules and remaining commands remain. |
| `@smthrs/build-infra` | `packages/smithers/build/infra` | Full | Partial | Result-only cache worker policy, split credentials, namespace admission, quota and route leases, bounded canonical action rows and CAS validation, and bounded retention over injected backends. The HTTP stream and readiness handler, D1/R2 adapters, sandbox worker, deployment and state sync remain. |
| `@smthrs/build` | `packages/smithers/build` | Full | Partial | Manager diagnostics, v1–v3 store manifests and link digests, Bun lockfile staging, workspace measurement, and native install-flow declarations over injected manager and configuration sources. Production fetch/link isolation, credential forwarding, YAML and TOML readers, and metadata evidence remain. |
| `@smthrs/targets` | `packages/smithers/build/targets` | Full | Partial | Native package and target declarations with dependency planning and validation. Private target ownership, package loading and rule lifecycle remain. |
| `@smthrs/control` | `packages/smithers/control` | Full | Partial | Authenticated run reads, principal-bound SQLite cursors, redacted approval summaries, and single-run Watch with resumable cursors. Native HTTP delivers finite and live watches with checkpoint-preserving heartbeats. Global Watch, mixed live batches, persisted launch attribution, control mutations, and other list domains remain. |
| `@smthrs/gateway` | `packages/smithers/gateway` | Full | Partial | Guarded bind and route admission, health and refusals, body and NDJSON bounds, native HTTP/1 with bounded connection scopes and streaming, and expiring single-use WebSocket tickets. WebSocket and sync mounts, full credential scopes, runtime handlers and projection persistence remain. |
| `@smthrs/mcp` | `packages/smithers/mcp` | Full | Partial | Outbound client negotiation, bounded tool catalog pagination, correlated calls and structured results over an injected transport. Native server interoperability is tested. Concrete transports, diagnostics, flow registration and advanced schema compatibility remain. |
| `@smthrs/migrate` | `packages/smithers/migrate` | Full | Partial | Legacy specification and manifest classification, contained verification argv, ordered migration units, mapping decisions and whole-tree receipts over an injected reader. TypeScript and JSX source discovery, run-state analysis, reports and apply remain. |
| `@smthrs/notifications` | `packages/smithers/notifications` | Full | Partial | Durable queue admission, coalescing, edit cutoff, boundary promotion, steering codecs and transactional SQLite journal rows. Cached fold, PostgreSQL, inbox, alerts and channel adapters remain. |
| `@smthrs/cli` | `packages/smithers` | Full | Partial | Native CLI exposes bounded Zig Code Mode, target inspection, scoped MCP stdio and `serve` over an explicit read-only native SQLite database. The rest of the MCP catalog, workspace discovery, control mutations, history, credentials, and remaining commands remain. |

## Applications, repository workflows and evaluation suites

| Package | Source | Scope | Status | Contract |
| --- | --- | --- | --- | --- |
| `@smthrs/coding` | `.smithers/flows/coding` | Full | Pending | Package behavior, public contracts and accompanying conformance. |
| `@smithers/release-workflows` | `.smithers/flows` | Full | Pending | Repository development, release, deployment and operational flows. |
| `@smthrs/review` | `.smithers/flows/review` | Full | Pending | Package behavior, public contracts and accompanying conformance. |
| `@smthrs/eval-review-seeded-bugs` | `.smithers/flows/review/seeded-bugs` | Full | Pending | Review scoring contracts and fixture evidence. |
| `@smthrs/bug-worker` | `apps/bug-worker` | Full | Pending | Package behavior, public contracts and accompanying conformance. |
| `@smthrs/debugger` | `apps/debugger` | Headless surfaces | Partial | Read-only run listing and inspection with scoped parent stacks, bounded redacted previews, native journal cursors and step and attempt reconstruction. Concrete metadata, CLI and MCP routing, and the script host remain. |
| `@smthrs/maintainer-site` | `apps/maintainer-site` | Headless surfaces | Partial | Read-only queue and stats, review digests, legacy answer and undo replay, coverage inheritance, snooze deadlines, and checked attachment ranges over injected capture and descriptor services. Wiki content indexing, HTTP and SSE wiring, and production host adapters remain. |
| `@smthrs/mvp` | `apps/mvp` | Headless surfaces | Partial | Hosted v2 shard protocol and Pins worker core with actor-bound receipts, sequenced accepted operations, epoch fencing, compaction, tombstones and resumable legacy backfill over injected SQLite. Authenticated Cloudflare binding, other shards and workers, provider adapters, and deployment remain. |
| `@smthrs/sh` | `apps/sh` | Headless surfaces | Pending | Hub, CLI, local server and store, sandbox and changeset protocols, terminal transport, CITC and MCP. The terminal web presentation is UI. |
| `@smithers/site` | `apps/site` | Headless surfaces | Partial | The retired documentation redirect service ports all 48 pinned hosts and 1,164 page routes, bounded DNS proof caching, cancellation, and scoped forwarding over injected transport. Worker deployment, live transports, and API/reference generation and sync remain. |
| `smithers-tui` | `apps/tui` | Headless surfaces | Partial | Headless ask and JSONL events, a worker over injected process and model services, boundary steering, durable session receipts and torn-tail recovery. Concrete host composition, legacy loose session listing and forking, and interactive workspace routing remain. |
| `@smthrs/vibelang-site` | `apps/vibelang` | Headless surfaces | Pending | Factory worker, CLI and MCP, account and sandbox orchestration, persistence and verification. The site presentation is UI. |
| `@smthrs/eval-authoring` | `evals/authoring` | Full | Partial | Offline JSONL dataset validation, redacted sensitive-content checks, deterministic workspace export policy over injected source scanning and file resolution, and exact synthetic grading. Concrete TypeScript AST and filesystem adapters, pilot data execution, CLI, CI and external benchmark integration remain. |

## UI-specific packages

| Package | Source | Scope | Status | Contract |
| --- | --- | --- | --- | --- |
| `@smthrs/ui` | `packages/smithers/ui` | UI-specific | Excluded | Shared visual components and their presentation adapters. |
| `@smthrs/repo-view` | `packages/smithers/ui/repo-view` | UI-specific | Excluded | Repository browser, highlighted file and diff, and the Markdown editor. |
| `@smthrs/terminal-frame` | `packages/smithers/ui/terminal-frame` | UI-specific | Excluded | xterm rendering and its opaque-origin presentation frame. The terminal transport lives in apps/sh. |
| `@smthrs/ui-css` | `packages/smithers/ui/ui-css` | UI-specific | Excluded | Visual component CSS and token helpers. |
| `@smthrs/ui-styleguide` | `packages/smithers/ui/ui-styleguide` | UI-specific | Excluded | Browser layout and CSS tokens. |
| `@smthrs/views` | `packages/smithers/ui/views` | UI-specific | Excluded | Generated TSX presentation sandbox and frame bridge. Agent code execution has separate runner surfaces. |

## Native crates and fuzz targets

| Crate | Source | Status | Contract |
| --- | --- | --- | --- |
| `flows-jj` | `packages/smithers/flows/jj-wasm` | Pending | Cargo workspace member. WASI reactor ABI and repository behavior. |
| `smithers-ffi` | `packages/smithers-ffi` | Pending | Cargo workspace member. C ABI, repository operations, and native fixture and export binaries. The source crate declares AGPL-3.0-or-later. |
| `flows-jj-fuzz` | `packages/smithers/flows/jj-wasm/fuzz` | Pending | Standalone Cargo fuzz crate excluded from the workspace. Targets exercise the WASI repository implementation. |
| `smithers-ffi-fuzz` | `packages/smithers-ffi/fuzz` | Pending | Standalone Cargo fuzz crate excluded from the workspace. Targets exercise native ABI and repository boundaries. |

The root Cargo manifest pins the upstream `jj-lib` fork at [`1d7ce38a`](https://github.com/smithersai/jj/tree/1d7ce38af52f676c5190172773f9b9081816d985). Track Smithers-owned repository and ABI behavior in the rows above. Preserve the applicable upstream license and attribution when translating source. In particular, the native C ABI crate declares different terms from the root MIT license.

The standalone `docs/flow-builder/mockups/source/package.json` describes a browser design mockup. Its React, flow-diagram, and animation dependencies support presentation and its manifest lies outside the workspace globs.
