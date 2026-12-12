//! Scheduler admission and independently verified settlement on isolated SQL.
const std = @import("std");
const db = @import("../database.zig");
const journal = @import("../journal.zig");
const runs = @import("../run_store_upstream.zig");
const capability = @import("../capability.zig");
const artifacts = @import("../artifacts.zig");
const placement = @import("../core/placement.zig");
const plans = @import("../plan.zig");
const dispatch = @import("../engine_plan_dispatch.zig");
const linux = @import("../codemode/linux.zig");
const runner = @import("../codemode/runner.zig");
const keys = @import("../keys.zig");
const archive = @import("../time_travel/archive_migrations.zig");
const checkout = @import("../jj_wasm/simple/checkout_apply.zig");
const store = @import("action_attempt.zig");
const boundary = @import("action_boundary.zig");
const publisher = @import("step_cache_publish.zig");
const cache = @import("step_cache_replay.zig");
const measured = @import("plan_boundary_executor.zig");
const scalar = @import("plan_result_executor.zig");
const scheduler = @import("plan_scheduler.zig");
const records = @import("plan_scheduler_journal.zig");
const native = @import("step_boundary_native.zig");
const copy_back = @import("step_boundary_copy_back.zig");
const mediation = @import("step_boundary_mediation.zig");
const receipt = @import("step_boundary_tree_receipt.zig");
const code = @import("step_boundary_codemode.zig");
const model = @import("plan_codemode_admission.zig");
const executor = @import("plan_codemode_executor.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const JSON = std.json.Value;
const hash = @import("../crypto.zig").Digest.standard;
const testing = std.testing;
const flow = "Placed Code Mode fixture";
const profile = "linux-zig-workspace";
const clock = 6161;
const seed_bytes = "synthetic seed";
const previous = "existing host output";
const written = "new output";
const actor: runs.OwnerId = .{ .host_id = "placed-test", .pid = 12, .nonce = "owner" };
const successor: runs.OwnerId = .{ .host_id = "placed-test", .pid = 13, .nonce = "successor" };
const fixture_reference = "{\"value\":17}";
const inert: linux.Sandbox = .{ .zig_root = "", .bubblewrap = "", .scratch = "", .digester = hash, .observer = .{ .context = null, .event_fn = noObserve } };

const source =
    \\const std = @import("std");
    \\const smithers = @import("smithers");
    \\pub fn main(init: std.process.Init) !void {
    \\    var bytes: [4096]u8 = undefined;
    \\    var input = std.Io.File.stdin().readerStreaming(init.io, &bytes);
    \\    var output = std.Io.File.stdout().writerStreaming(init.io, &.{});
    \\    const client: smithers.Client = .{ .input = &input.interface, .output = &output.interface };
    \\    const arena = init.arena.allocator();
    \\    const value = try client.call(arena, "workspace.read", .{ .path = "seed.txt" });
    \\    if (value != .string or !std.mem.eql(u8, value.string, "c3ludGhldGljIHNlZWQ=")) return error.FixtureRead;
    \\    if (try client.call(arena, "workspace.write", .{ .path = "sub/out.txt", .bytesBase64 = "bmV3IG91dHB1dA==" }) != .null)
    \\        return error.FixtureWrite;
    \\    try client.done(.{ .value = 17 });
    \\}
;
const failure_source =
    \\const std = @import("std");
    \\const smithers = @import("smithers");
    \\pub fn main(init: std.process.Init) !void {
    \\    var input = std.Io.File.stdin().readerStreaming(init.io, &.{});
    \\    var output = std.Io.File.stdout().writerStreaming(init.io, &.{});
    \\    const client: smithers.Client = .{ .input = &input.interface, .output = &output.interface };
    \\    try client.done(.{ .value = 17 });
    \\    return error.FailedFixture;
    \\}
;

const Case = enum { legacy, compensable, recovery_missing, missing_grant, denied_grant, unavailable_placement, wrong_profile, extra_seed, forged_result, successful, successful_unbound, guest_failure, interrupted_install, bind_ack_lost, legacy_ticket, changed_owner };

pub fn verify(writer: *db.DurableWriter, private: Dir, sandbox: ?*const linux.Sandbox) !void {
    try writer.write(.{ .context = null, .run = archive.initialize });
    const io = writer.io;
    const label = if (writer.client.dialect == .sqlite) "placed-code-sqlite" else "placed-code-postgres";
    const root = try fresh(io, private, label);
    defer private.deleteTree(io, label) catch |err| std.log.err("placed Code Mode fixture cleanup: {s}", .{@errorName(err)});
    defer root.close(io);
    const portable = [_]Case{ .legacy, .compensable, .recovery_missing, .missing_grant, .denied_grant, .unavailable_placement, .wrong_profile, .extra_seed, .forged_result };
    for (portable) |scenario| try testCase(writer, root, &inert, scenario);
    if (sandbox) |actual| {
        try actual.preflight(writer.allocator, io);
        for ([_]Case{ .successful, .successful_unbound, .guest_failure, .interrupted_install, .bind_ack_lost, .legacy_ticket, .changed_owner }) |scenario| {
            testCase(writer, root, actual, scenario) catch |err| {
                std.log.err("native placed Code Mode fixture {t} failed with {t}", .{ scenario, err });
                return err;
            };
        }
    }
}

fn testCase(writer: *db.DurableWriter, private: Dir, sandbox: *const linux.Sandbox, scenario: Case) !void {
    const allocator = writer.allocator;
    const io = writer.io;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const name = @tagName(scenario);
    const run = try std.fmt.allocPrint(arena, "placed-codemode-{s}", .{name});
    const root = try fresh(io, private, name);
    defer root.close(io);
    const dest = try fresh(io, root, "destination");
    defer dest.close(io);
    const seed = try fresh(io, root, "seed");
    defer seed.close(io);
    const stage = try fresh(io, root, "staging");
    defer stage.close(io);
    const escrow = try fresh(io, root, "escrow");
    defer escrow.close(io);
    try dest.createDir(io, "sub", .fromMode(0o700));
    try seed.createDir(io, "sub", .fromMode(0o700));
    try write(dest, io, "seed.txt", seed_bytes, 0o644);
    try write(dest, io, "sub/out.txt", previous, 0o644);
    try write(seed, io, "seed.txt", seed_bytes, 0o600);
    if (scenario == .extra_seed) try write(seed, io, "foreign.txt", "unrelated synthetic bytes", 0o600);
    const rt = artifacts.runtime(io, hash);
    const file_options: artifacts.filesystem.Options = .{ .max_blob_bytes = .limited(1024 * 1024) };
    var results = try artifacts.filesystem.FileStore.open(rt, root, "results", file_options);
    defer results.deinit(rt);
    var baselines = try artifacts.filesystem.FileStore.open(rt, root, "baselines", file_options);
    defer baselines.deinit(rt);
    var checkpoint = try artifacts.filesystem.FileStore.open(rt, root, "checkpoint", file_options);
    defer checkpoint.deinit(rt);
    var vault = try artifacts.filesystem.FileStore.open(rt, root, "receipts", mediation.Ledger.options());
    defer vault.deinit(rt);
    var ledger: mediation.Ledger = .{ .store = &vault, .digest = hash };
    const script = try runner.Script.make(hash, if (scenario == .guest_failure) failure_source else source);
    const environment: dispatch.Policy.Environment = .{ .declared = true, .layers = &.{ "native fixture", name } };
    const environment_key = try dispatch.environmentKey(arena, hash, .{ .scope = .declared, .layers = environment.layers });
    var fixture: Fixture = .{
        .writer = writer,
        .sandbox = sandbox,
        .seed = seed,
        .dest = dest,
        .staging = stage,
        .escrow = escrow,
        .checkpoint = &checkpoint,
        .ledger = &ledger,
        .script = script,
        .scenario = scenario,
        .environment_key = environment_key,
        .steps = .init(allocator, io),
        .cache_addresses = .init(allocator, io),
        .pin = try hash.digest(seed_bytes),
        .recover_bound = scenario == .recovery_missing or scenario == .compensable,
    };
    defer fixture.steps.deinit() catch |err| std.log.err("placed fixture admission cleanup: {s}", .{@errorName(err)});
    defer fixture.cache_addresses.deinit() catch |err| std.log.err("placed fixture cache cleanup: {s}", .{@errorName(err)});
    const capture: native.Native = .{
        .workspace = .{ .root = dest },
        .confinement = .{ .context = &fixture, .check = Fixture.destinationAccess },
        .store = results.store(),
        .baselines = baselines.store(),
        .digest = hash,
    };
    fixture.capture = &capture;
    const body = try std.json.Stringify.valueAlloc(arena, .{
        ._tag = model.body_tag,
        .scriptDigest = &script.digest,
        .operations = [_][]const u8{ "read", "write" },
    }, .{});
    const authored_placement: placement.Placement = .{ .sandbox = .{ .profile = profile } };
    const legacy = scenario == .legacy or scenario == .compensable;
    const capabilities = &[_][]const u8{ "fs:read:seed.txt", "fs:write:sub/out.txt" };
    var compiled = try plans.compile(allocator, hash, .{
        .flow = flow,
        .plan_id = run,
        .nodes = &.{.{
            .id = "compose",
            .material = .{
                .kind = if (scenario == .compensable) .compensable else .sealed,
                .body = if (legacy) .{ .string = "unplaced legacy action" } else try std.json.parseFromSliceLeaky(JSON, arena, body, .{}),
                .placement = if (legacy) null else try authored_placement.toValue(arena),
                .capabilities = if (legacy) &.{} else capabilities,
            },
            .effects = if (legacy) .{} else .{ .reads = &.{.{ .path = "seed.txt" }}, .writes = &.{.{ .path = "sub/out.txt" }} },
        }},
    });
    defer compiled.deinit();
    var grant = try capability.CapabilitySet.fromPatterns(allocator, &.{
        try capability.parsePattern(capabilities[0]), try capability.parsePattern(capabilities[1]),
    });
    defer grant.deinit();
    var denied = try capability.CapabilitySet.fromPatterns(allocator, &.{});
    defer denied.deinit();
    const ceiling = switch (scenario) {
        .missing_grant => null,
        .denied_grant => &denied,
        else => &grant,
    };
    try fixture.claim(run);
    const result = fixture.run(compiled, run, environment, ceiling, false);
    switch (scenario) {
        .missing_grant, .denied_grant, .unavailable_placement, .wrong_profile, .extra_seed => |bad| {
            testing.expectError(if (bad == .denied_grant) error.CapabilityOutsideGrant else error.BoundaryUnavailable, result) catch |err| {
                std.log.err("placed Code Mode refusal scenario {t}, measurements {d}, placement resolutions {d}, seed opens {d}", .{
                    bad, fixture.measurements, fixture.resolutions, fixture.seeds,
                });
                return err;
            };
            try testing.expectEqual(@as(usize, 0), fixture.ordinary_calls);
            if (bad == .missing_grant or bad == .denied_grant or bad == .unavailable_placement) {
                try testing.expectEqual(@as(usize, 0), fixture.measurements);
            }
            if (bad == .extra_seed) {
                try testing.expectEqual(@as(usize, 1), fixture.seeds);
                try testing.expectEqual(@as(usize, 0), fixture.operations);
            } else try testing.expectEqual(@as(usize, 0), fixture.seeds);
            try expectEmpty(io, vault.root);
            try expectFile(arena, io, dest, "sub/out.txt", previous);
            return;
        },
        .forged_result => {
            try testing.expectError(error.InvalidSettlement, result);
            try fixture.count(run, "flows_step_cache", 0);
            try expectFile(arena, io, dest, "sub/out.txt", written);
            return;
        },
        .recovery_missing => {
            try testing.expectError(error.AttemptAdmissionRejected, result);
            try testing.expectError(error.ReplayRequired, fixture.run(compiled, run, environment, ceiling, true));
            try fixture.countAttempts(run, 0);
            try testing.expectEqual(@as(usize, 0), fixture.authorizations);
            try testing.expectEqual(@as(usize, 0), fixture.seeds);
            try testing.expectEqual(@as(usize, 0), fixture.ordinary_calls);
            try expectEmpty(io, vault.root);
            try expectFile(arena, io, dest, "sub/out.txt", previous);
            return;
        },
        .interrupted_install => {
            try testing.expectError(error.AttemptAdmissionRejected, result);
            try testing.expectEqual(@as(usize, 1), fixture.seeds);
            try expectFile(arena, io, dest, "sub/out.txt", written);
            try fixture.countBound(run, 1);
            try testing.expectError(error.AttemptAdmissionRejected, fixture.run(compiled, run, environment, ceiling, false));
            try testing.expectEqual(@as(usize, 1), fixture.seeds);
            try testing.expectEqual(@as(usize, 0), fixture.ordinary_calls);
            try fixture.count(run, "flows_step_cache", 0);
            try fixture.verifyRecovery(compiled, run, environment, ceiling);
            return;
        },
        .bind_ack_lost => {
            try testing.expectError(error.AttemptAdmissionRejected, result);
            try testing.expect(fixture.lost_acknowledgement);
            try fixture.countBound(run, 1);
            try expectFile(arena, io, dest, "sub/out.txt", previous);
            try testing.expectError(error.FileNotFound, stage.statFile(io, "intent", .{}));
            try testing.expectError(error.AttemptAdmissionRejected, fixture.run(compiled, run, environment, ceiling, false));
            try testing.expectEqual(@as(usize, 1), fixture.seeds);
            try testing.expectEqual(@as(usize, 0), fixture.ordinary_calls);
            try fixture.count(run, "flows_step_cache", 0);
            fixture.recover_bound = true;
            const original_pin = fixture.pin;
            fixture.pin = try hash.digest("synthetic replacement pin");
            try testing.expectError(error.ScheduleRecordFailed, fixture.run(compiled, run, environment, ceiling, false));
            fixture.skip_record = true;
            try testing.expectError(error.AttemptAdmissionRejected, fixture.run(compiled, run, environment, ceiling, false));
            fixture.skip_record = false;
            fixture.pin = original_pin;
            try fixture.countAttempts(run, 1);
            try expectFile(arena, io, dest, "sub/out.txt", previous);
            try testing.expectEqual(@as(usize, 1), fixture.authorizations);
            try fixture.setAttemptState(run, "suspended");
            try testing.expectError(error.AttemptSuspended, fixture.run(compiled, run, environment, ceiling, false));
            try testing.expectEqual(@as(usize, 1), fixture.authorizations);
            try fixture.setAttemptState(run, "running");
            fixture.deny_authorization = true;
            try testing.expectError(error.BoundaryUnavailable, fixture.run(compiled, run, environment, ceiling, false));
            fixture.deny_authorization = false;
            try expectFile(arena, io, dest, "sub/out.txt", previous);
            try fixture.verifyRecovery(compiled, run, environment, ceiling);
            return;
        },
        .legacy_ticket => {
            try testing.expectError(error.AttemptAdmissionRejected, result);
            try fixture.countAttempts(run, 1);
            try fixture.countBound(run, 0);
            fixture.recover_bound = true;
            try testing.expectError(error.AttemptAdmissionRejected, fixture.run(compiled, run, environment, ceiling, false));
            try testing.expectEqual(@as(usize, 1), fixture.authorizations);
            try testing.expectEqual(@as(usize, 1), fixture.seeds);
            try expectFile(arena, io, dest, "sub/out.txt", written);
            return;
        },
        .changed_owner => {
            try testing.expectError(error.AttemptAdmissionRejected, result);
            try fixture.countBound(run, 1);
            fixture.recover_bound = true;
            const run_store = fixture.runStore();
            const released = try run_store.apply(run, .{ .release = .{ .to = .suspended, .owner = actor } });
            try testing.expectEqual(.transitioned, released.release);
            try testing.expectError(error.Canceled, fixture.run(compiled, run, environment, ceiling, false));
            try testing.expectEqual(@as(usize, 1), fixture.authorizations);
            try fixture.activate(run, successor);
            fixture.owner = successor;
            try testing.expectError(error.Canceled, fixture.run(compiled, run, environment, ceiling, false));
            try testing.expectEqual(@as(usize, 2), fixture.authorizations);
            try testing.expectEqual(@as(usize, 1), fixture.seeds);
            try expectFile(arena, io, dest, "sub/out.txt", previous);
            try fixture.countBound(run, 1);
            return;
        },
        else => {},
    }
    var first = try result;
    defer first.deinit();
    if (legacy) {
        try testing.expectEqual(@as(usize, 1), fixture.ordinary_calls);
        try testing.expectEqual(@as(usize, 0), fixture.resolutions);
        try expectEmpty(io, vault.root);
        return;
    }
    if (scenario == .guest_failure) {
        try testing.expectEqual(.failed, first.settlements[0].outcome);
        try testing.expectEqual(@as(usize, 1), fixture.seeds);
        try expectEmpty(io, vault.root);
        try expectFile(arena, io, dest, "sub/out.txt", previous);
        var again = try fixture.run(compiled, run, environment, ceiling, false);
        defer again.deinit();
        try testing.expectEqual(.failed, again.settlements[0].outcome);
        try testing.expectEqual(@as(usize, 1), fixture.seeds);
        return;
    }
    try testing.expectEqual(.built, first.settlements[0].outcome);
    try testing.expectEqual(@as(i64, 17), first.values[0].?.object.get("value").?.integer);
    try testing.expectEqual(@as(usize, 1), fixture.seeds);
    try testing.expectEqual(@as(usize, 0), fixture.ordinary_calls);
    try fixture.count(run, "flows_step_cache", 1);
    try fixture.countBound(run, 0);
    try expectFile(arena, io, dest, "sub/out.txt", written);
    var replay = try fixture.run(compiled, run, environment, ceiling, true);
    defer replay.deinit();
    try testing.expectEqual(.clean, replay.settlements[0].outcome);
    try testing.expectEqual(@as(i64, 17), replay.values[0].?.object.get("value").?.integer);
    try testing.expectEqual(@as(usize, 1), fixture.seeds);
}

const Fixture = struct {
    writer: *db.DurableWriter,
    sandbox: *const linux.Sandbox,
    seed: Dir,
    dest: Dir,
    staging: Dir,
    escrow: Dir,
    checkpoint: *artifacts.filesystem.FileStore,
    ledger: *mediation.Ledger,
    script: runner.Script,
    scenario: Case,
    environment_key: keys.StoredKey,
    capture: *const native.Native = undefined,
    steps: scalar.AdmissionGate,
    cache_addresses: scalar.AdmissionGate,
    pin: [64]u8,
    seeds: usize = 0,
    ordinary_calls: usize = 0,
    resolutions: usize = 0,
    measurements: usize = 0,
    operations: usize = 0,
    interrupt_sync: bool = false,
    lost_acknowledgement: bool = false,
    authorizations: usize = 0,
    owner: runs.OwnerId = actor,
    recover_bound: bool = false,
    deny_authorization: bool = false,
    skip_record: bool = false,

    fn run(fix: *Fixture, compiled: plans.Plan, id: []const u8, env: dispatch.Policy.Environment, grant: ?*const capability.CapabilitySet, replay_only: bool) !scheduler.Report {
        const publish = fix.publisherStore();
        const attempts: store.Store = .{
            .history = .{ .source = "placed-fixture", .store = publish.journal_store, .services = publish.journal_services },
            .clock = publish.clock,
            .consensus = .sql,
        };
        const ordinary: scheduler.Executor = .{ .context = fix, .run = fallback };
        const lane: measured.Executor = .{
            .store = attempts,
            .publisher = publish,
            .scalars = ordinary,
            .attempt_gate = &fix.steps,
            .host = .{
                .context = fix,
                .boundary_host = fixtureHost,
                .run = unexpectedOrdinary,
                .run_receipted = if (fix.scenario == .forged_result) forged else null,
            },
            .cache = fix.cachePolicy(),
            .replay_only = replay_only,
        };
        const measurement: dispatch.Policy = .{ .measure = .{ .context = fix, .measure = observe }, .environment = env };
        const placed: executor.Executor = .{
            .measured = lane,
            .fallback = ordinary,
            .measurement = measurement,
            .host = .{ .context = fix, .resolve = resolve, .admit_measurement = admitMeasurement },
        };
        const history: records.Journal = .{ .journal_store = publish.journal_store, .services = publish.journal_services };
        const ordinary_services: scheduler.Services = .{
            .digest = hash,
            .executor = lane.service(),
            .recorder = if (fix.skip_record) .{ .context = null, .record = skipRecord } else history.recorder(),
            .boundary = measurement,
        };
        const driver = fix.writer.client;
        var ack: LostAcknowledgement = .{ .driver = driver };
        if ((fix.scenario == .bind_ack_lost or fix.scenario == .changed_owner) and !fix.lost_acknowledgement) fix.writer.client = ack.client();
        defer {
            fix.writer.client = driver;
            fix.lost_acknowledgement = fix.lost_acknowledgement or ack.lost;
        }
        return scheduler.run(fix.writer.allocator, fix.writer.io, compiled, .{
            .run_id = id,
            .source_id = "placed-fixture",
            .owner = fix.owner,
            .steps = 1,
            .authority = grant,
        }, if (fix.scenario == .forged_result) ordinary_services else placed.services(ordinary_services));
    }

    fn verifyRecovery(fix: *Fixture, compiled: plans.Plan, id: []const u8, env: dispatch.Policy.Environment, grant: ?*const capability.CapabilitySet) !void {
        fix.recover_bound = true;
        const authorizations = fix.authorizations;
        try testing.expectError(error.ReplayRequired, fix.run(compiled, id, env, grant, true));
        try testing.expectEqual(authorizations, fix.authorizations);
        var recovered = try fix.run(compiled, id, env, grant, false);
        defer recovered.deinit();
        try testing.expectEqual(.clean, recovered.settlements[0].outcome);
        try testing.expectEqual(@as(i64, 17), recovered.values[0].?.object.get("value").?.integer);
        try testing.expectEqual(authorizations + 1, fix.authorizations);
        try testing.expectEqual(@as(usize, 1), fix.seeds);
        try testing.expectEqual(@as(usize, 0), fix.ordinary_calls);
        try fix.countBound(id, 0);
        try fix.countAttempts(id, 1);
        try fix.count(id, "flows_step_cache", 1);
        try expectFile(fix.writer.allocator, fix.writer.io, fix.dest, "sub/out.txt", written);

        var replay = try fix.run(compiled, id, env, grant, true);
        defer replay.deinit();
        try testing.expectEqual(.clean, replay.settlements[0].outcome);
        try testing.expectEqual(authorizations + 1, fix.authorizations);
        try testing.expectEqual(@as(usize, 1), fix.seeds);
        const ordered = [_][]const u8{
            "flows.engine.node-scheduled",
            "flows.engine.diff-bundle-captured",
            "flows.engine.copy-back-settled",
            "flows.engine.node-settled",
        };
        var page = try fix.publisherStore().journal_store.entries(fix.writer.allocator, .{
            .run_id = id,
            .limit = ordered.len + 1,
            .event_types = &ordered,
        }, null);
        defer page.deinit();
        try testing.expectEqual(@as(usize, ordered.len), page.entries.len);
        for (page.entries, ordered) |entry, name| try testing.expectEqualStrings(name, entry.event_type);
    }

    fn publisherStore(fix: *const Fixture) publisher.Publisher {
        return .{
            .journal_store = .{ .writer = fix.writer, .consensus = .sql },
            .journal_services = .{ .clock = .{ .context = null, .now = eventTime }, .redactor = .structural, .digest = hash },
            .clock = .{ .context = null, .now_ms = runTime },
            .consensus = .sql,
        };
    }

    fn runStore(fix: *const Fixture) runs.Store {
        return .{
            .writer = fix.writer,
            .clock = fix.publisherStore().clock,
            .consensus = .sql,
            .transitions = .none,
        };
    }

    fn claim(fix: *const Fixture, id: []const u8) !void {
        const run_store = fix.runStore();
        try testing.expectEqual(.created, try run_store.apply(id, .{ .create = "{\"version\":1,\"flowName\":\"" ++ flow ++ "\",\"payload\":null}" }));
        try fix.activate(id, actor);
    }

    fn activate(fix: *const Fixture, id: []const u8, owner: runs.OwnerId) !void {
        const run_store = fix.runStore();
        var initial = try run_store.get(fix.writer.allocator, id);
        defer initial.deinit();
        const claimed = try run_store.apply(id, .{ .claim_and_own = .{ .claim = .{ .expected = initial.row.snapshot, .claimant = owner, .now_ms = clock } } });
        try testing.expectEqual(.activated, claimed.claim_and_own);
    }

    fn cachePolicy(fix: *Fixture) measured.Cache {
        return .{ .gate = &fix.cache_addresses, .context = fix, .select = selectCache };
    }

    fn selectCache(context: ?*anyopaque, _: Allocator, _: scheduler.Invocation) scheduler.Error!?measured.CacheSelection {
        const fix = data(context) orelse return error.DispatchFailed;
        return .{
            .host = .{ .context = @constCast(fix.capture), .measure = native.Native.cacheMeasure, .materialize = noReuse },
            .artifacts = fix.capture.artifactEvidence(),
        };
    }

    fn noReuse(_: ?*anyopaque, _: Allocator, _: Io, _: cache.Candidate) (Allocator.Error || Io.Cancelable)!cache.Materialization {
        return .host;
    }

    fn resolve(context: ?*anyopaque, _: Allocator, _: Io, _: scheduler.Invocation, selected: model.Selection) scheduler.Error!?executor.Runtime {
        const fix = data(context) orelse return error.DispatchFailed;
        fix.resolutions += 1;
        return .{
            .profile = if (fix.scenario == .wrong_profile) "unrelated" else selected.profile,
            .environment = fix.environment_key,
            .sandbox = fix.sandbox,
            .script = fix.script,
            .authorizer = .{ .context = fix, .check = approve },
            .seed = .{ .context = fix, .open = openSeed },
            .destination = fix.capture,
            .ledger = fix.ledger,
            .staging = fix.staging,
            .checkpoint = fix.checkpoint,
            .escrow = if (fix.recover_bound) .{ .root = fix.escrow, .ledger = fix.ledger } else switch (fix.scenario) {
                .successful, .guest_failure, .interrupted_install, .bind_ack_lost, .changed_owner => .{ .root = fix.escrow, .ledger = fix.ledger },
                else => null,
            },
            .recover_bound = fix.recover_bound,
            .cache_policy = fix.cachePolicy(),
            .rename = .{ .context = fix, .rename = rename },
            .sync = .{ .context = fix, .sync = sync },
        };
    }

    fn openSeed(context: ?*anyopaque, _: Allocator, _: Io, _: measured.Work, prepared: boundary.Prepared) scheduler.Error!executor.Seed {
        const fix = data(context) orelse return error.DispatchFailed;
        if (!prepared.read_set_verified) return error.InvalidBoundary;
        fix.seeds += 1;
        return .{
            .workspace = .{ .root = fix.seed },
            .exclusivity = .{ .context = fix, .check = sandboxAccess },
            .context = fix,
            .release = release,
        };
    }

    fn release(_: ?*anyopaque, _: Io) void {}

    fn approve(context: ?*anyopaque, io: Io, approval: code.Authorization) (Io.Cancelable || error{ ToolDenied, ApprovalRequired, AuthorizeUnavailable })!void {
        const fix = data(context) orelse return error.AuthorizeUnavailable;
        try io.checkCancel();
        fix.authorizations += 1;
        if (fix.deny_authorization) return error.ApprovalRequired;
        if (!fix.owner.eql(approval.binding.request.fence.scope.owner) or !std.mem.eql(u8, &approval.script_digest, &fix.script.digest) or
            !approval.capabilities.contains(.read) or !approval.capabilities.contains(.write) or approval.capabilities.count() != 2)
            return error.ToolDenied;
    }

    fn observe(context: ?*anyopaque, arena: Allocator, _: Io, input: dispatch.BoundaryRequest) dispatch.SchedulerError![]const plans.dispatch_identity.Hermetic.Read {
        const fix = data(context) orelse return error.BoundaryUnavailable;
        fix.measurements += 1;
        if (input.step.effects.reads.len == 0) return &.{};
        return arena.dupe(plans.dispatch_identity.Hermetic.Read, &.{.{ .path = "seed.txt", .digest = &fix.pin }});
    }

    fn admitMeasurement(context: ?*anyopaque, _: Allocator, io: Io, input: dispatch.BoundaryRequest, selected: model.Selection) dispatch.SchedulerError!void {
        const fix = data(context) orelse return error.BoundaryUnavailable;
        try io.checkCancel();
        if (fix.scenario == .unavailable_placement or !std.mem.eql(u8, selected.profile, profile) or
            !std.mem.eql(u8, &selected.script_digest, &fix.script.digest) or
            !std.mem.eql(u8, &input.environment_digest.hash, &fix.environment_key.hash)) return error.BoundaryUnavailable;
    }

    fn fixtureHost(context: ?*anyopaque, _: Allocator, _: measured.Work) scheduler.Error!boundary.Host {
        return (data(context) orelse return error.DispatchFailed).capture.service();
    }

    fn fallback(context: ?*anyopaque, _: Allocator, _: Io, _: scheduler.Invocation) scheduler.Error!scheduler.Outcome {
        const fix = data(context) orelse return error.DispatchFailed;
        fix.ordinary_calls += 1;
        return .{ .built = .{ .bool = true } };
    }

    fn unexpectedOrdinary(context: ?*anyopaque, _: Allocator, _: Io, _: measured.Work, _: boundary.Prepared) scheduler.Error!store.Settlement {
        const fix = data(context) orelse return error.DispatchFailed;
        fix.ordinary_calls += 1;
        return error.DispatchFailed;
    }

    fn forged(context: ?*anyopaque, arena: Allocator, io: Io, work: measured.Work, bound: boundary.Store, prepared: boundary.Prepared) scheduler.Error!measured.ReceiptedRun {
        const fix = data(context) orelse return error.DispatchFailed;
        return fix.forgedTerminal(arena, io, work, bound, prepared) catch |err| {
            std.log.err("placed reread fixture failed: {s}", .{@errorName(err)});
            return error.DispatchFailed;
        };
    }

    fn forgedTerminal(fix: *Fixture, arena: Allocator, io: Io, work: measured.Work, bound: boundary.Store, prepared: boundary.Prepared) !measured.ReceiptedRun {
        var settled: receipt.Store = .{
            .boundary_store = bound,
            .capture = fix.capture,
            .verifiers = .{ .context = fix.ledger, .mediation = mediation.Ledger.verify, .preflight = noPreflight, .copy_back = noCopyBack },
        };
        const root = try fix.capture.workspace.identity(io);
        const broker = try mediation.Broker.open(arena, io, .{
            .workspace = .{ .root = fix.seed },
            .exclusivity = .{ .context = fix, .check = sandboxAccess },
            .settlement = settled,
            .ledger = fix.ledger,
        }, .{ .request = work.boundary_request, .prepared = prepared, .destination = root });
        defer broker.deinit();
        try broker.write("sub/out.txt", written);
        const frozen = try broker.seal(fixture_reference);
        const claims = try settled.describe(arena, io, frozen.input);
        const physical: copy_back.Controller = .{ .settlement = settled, .staging = fix.staging, .checkpoint = fix.checkpoint };
        const copied = try physical.apply(arena, frozen.input, &frozen.reference);
        settled.verifiers = physical.verifiers();
        var done = try settled.settle(arena, .{ .input = frozen.input, .references = .{
            .mediation = &frozen.reference,
            .preflight = &copied.id,
            .copy_back = &copied.id,
        } });
        defer done.deinit();
        try testing.expect(done.value == .finished);
        return .{ .completed = .{
            .destination = root,
            .dispatch = claims.mediation.dispatch,
            .manifest = claims.manifest,
            .result = @splat('0'),
        } };
    }

    fn destinationAccess(context: ?*anyopaque, io: Io, dir: Dir, _: native.Access) (Io.Cancelable || error{UnsupportedBoundary})!void {
        const fix = data(context) orelse return error.UnsupportedBoundary;
        try io.checkCancel();
        if (fix.dest.handle != dir.handle) return error.UnsupportedBoundary;
    }

    fn sandboxAccess(context: ?*anyopaque, io: Io, dir: Dir, _: [64]u8, phase: mediation.Phase) (Io.Cancelable || error{MediationAuthorityLost})!void {
        const fix = data(context) orelse return error.MediationAuthorityLost;
        try io.checkCancel();
        if (fix.seed.handle != dir.handle) return error.MediationAuthorityLost;
        if (phase == .operation) fix.operations += 1;
    }

    fn rename(context: ?*anyopaque, io: Io, from: Dir, name: []const u8, to: Dir, target: []const u8, kind: checkout.RenameKind) checkout.RenameError!void {
        const fix = data(context) orelse return error.RenameFailed;
        const real: checkout.Rename = .{};
        try real.rename(real.context, io, from, name, to, target, kind);
        if ((fix.scenario == .interrupted_install or fix.scenario == .legacy_ticket) and kind == .exchange and std.mem.eql(u8, target, "out.txt"))
            fix.interrupt_sync = true;
    }

    fn sync(context: ?*anyopaque, io: Io, dir: Dir) checkout.Error!void {
        const fix = data(context) orelse return error.DirectorySyncUnsupported;
        if (fix.interrupt_sync) {
            fix.interrupt_sync = false;
            return error.DirectorySyncUnsupported;
        }
        const real: checkout.SyncDirectory = .{};
        return real.sync(real.context, io, dir);
    }

    fn count(fix: *const Fixture, execution: []const u8, comptime table: []const u8, expected: i64) !void {
        const sql = "SELECT count(*) FROM " ++ table ++ " WHERE recorded_run_id=";
        const query = switch (fix.writer.client.dialect) {
            .sqlite => sql ++ "?1",
            .postgres => sql ++ "$1",
        };
        var actual: ?i64 = null;
        try fix.writer.query(query, &.{.{ .text = execution }}, .{ .context = &actual, .row = countRow });
        try testing.expectEqual(@as(?i64, expected), actual);
    }

    fn countBound(fix: *const Fixture, execution: []const u8, expected: i64) !void {
        const sql = "SELECT count(*) FROM flows_attempts WHERE run_id=";
        const query = switch (fix.writer.client.dialect) {
            .sqlite => sql ++ "?1 AND instr(meta_json, 'nativeCopyBackEscrow')>0",
            .postgres => sql ++ "$1 AND strpos(meta_json, 'nativeCopyBackEscrow')>0",
        };
        var actual: ?i64 = null;
        try fix.writer.query(query, &.{.{ .text = execution }}, .{ .context = &actual, .row = countRow });
        try testing.expectEqual(@as(?i64, expected), actual);
    }

    fn countAttempts(fix: *const Fixture, execution: []const u8, expected: i64) !void {
        const query = db.bindSql("SELECT count(*) FROM flows_attempts WHERE run_id=?1", fix.writer.client.dialect);
        var actual: ?i64 = null;
        try fix.writer.query(query, &.{.{ .text = execution }}, .{ .context = &actual, .row = countRow });
        try testing.expectEqual(@as(?i64, expected), actual);
    }

    fn setAttemptState(fix: *Fixture, execution: []const u8, state: []const u8) !void {
        var row: AttemptState = .{ .run = execution, .state = state };
        try fix.writer.write(.{ .context = &row, .run = AttemptState.update });
    }

    fn data(context: ?*anyopaque) ?*Fixture {
        return @ptrCast(@alignCast(context orelse return null));
    }
};

const AttemptState = struct {
    run: []const u8,
    state: []const u8,

    fn update(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const row: *const AttemptState = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const query = db.bindSql("UPDATE flows_attempts SET state=?2 WHERE run_id=?1", tx.writer.client.dialect);
        if (try tx.execute(query, &.{ .{ .text = row.run }, .{ .text = row.state } }, null) != 1) return error.InvalidStatement;
    }
};

const LostAcknowledgement = struct {
    driver: db.SqlClient,
    bound: bool = false,
    rolled_back: bool = false,
    lost: bool = false,

    fn client(fixture: *LostAcknowledgement) db.SqlClient {
        return .{ .context = fixture, .vtable = &.{ .execute = execute, .control = control }, .dialect = fixture.driver.dialect };
    }

    fn execute(context: *anyopaque, allocator: Allocator, io: Io, query: []const u8, params: []const db.Value, sink: ?db.RowSink) db.DatabaseError!u64 {
        const fixture: *LostAcknowledgement = @ptrCast(@alignCast(context));
        const count = try fixture.driver.execute(allocator, io, query, params, sink);
        if (count == 1 and std.mem.startsWith(u8, query, "UPDATE flows_attempts SET meta_json=") and params.len == 4 and
            params[3] == .text and std.mem.indexOf(u8, params[3].text, "\"nativeCopyBackEscrow\"") != null) fixture.bound = true;
        return count;
    }

    fn control(context: *anyopaque, io: Io, command: db.Command) db.DatabaseError!void {
        const fixture: *LostAcknowledgement = @ptrCast(@alignCast(context));
        // The driver's transaction is already closed when its copied reply
        // is dropped. The writer may request rollback of that closed scope.
        if (command == .rollback and fixture.lost and !fixture.rolled_back) {
            fixture.rolled_back = true;
            return;
        }
        try fixture.driver.control(io, command);
        if (command == .commit and fixture.bound and !fixture.lost) {
            fixture.lost = true;
            return error.DatabaseIo;
        }
    }
};

fn countRow(context: ?*anyopaque, row: []const db.Field) db.DatabaseError!void {
    const count: *?i64 = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (count.* != null or row.len != 1 or row[0].value != .integer) return error.Schema;
    count.* = row[0].value.integer;
}

fn runTime(_: ?*anyopaque, _: Io) runs.RunStoreError!i64 {
    return clock;
}

fn eventTime(_: ?*anyopaque, _: Io) journal.JournalError!u64 {
    return clock;
}

fn noObserve(_: ?*anyopaque, _: [64]u8, _: linux.Phase) void {}

fn skipRecord(_: ?*anyopaque, _: Allocator, _: Io, _: scheduler.RunIdentity, _: scheduler.Event) scheduler.Error!void {}

fn noPreflight(_: ?*anyopaque, _: Allocator, _: Io, _: []const u8) receipt.VerifyError!receipt.commitments.Preflight {
    return error.ReceiptUnavailable;
}

fn noCopyBack(_: ?*anyopaque, _: Allocator, _: Io, _: []const u8) receipt.VerifyError!receipt.commitments.CopyBack {
    return error.ReceiptUnavailable;
}

fn fresh(io: Io, parent: Dir, name: []const u8) !Dir {
    try parent.createDir(io, name, .fromMode(0o700));
    return parent.openDir(io, name, .{ .follow_symlinks = false });
}

fn write(dir: Dir, io: Io, path: []const u8, bytes: []const u8, mode: std.posix.mode_t) !void {
    const opened = try dir.createFile(io, path, .{ .permissions = .fromMode(mode) });
    defer opened.close(io);
    try opened.setPermissions(io, .fromMode(mode));
    try opened.writePositionalAll(io, bytes, 0);
}

fn expectFile(arena: Allocator, io: Io, dir: Dir, path: []const u8, expected: []const u8) !void {
    const bytes = try dir.readFileAlloc(io, path, arena, .limited(1024));
    defer arena.free(bytes);
    try testing.expectEqualStrings(expected, bytes);
}

fn expectEmpty(io: Io, dir: Dir) !void {
    const cursor = try dir.openDir(io, ".", .{ .iterate = true, .follow_symlinks = false });
    defer cursor.close(io);
    var iterator = cursor.iterate();
    try testing.expect((try iterator.next(io)) == null);
}
