//! Physical SQL fixtures for source observations and owner-fenced recovery.
const std = @import("std");
const db = @import("../database.zig");
const runs = @import("../run_store_upstream.zig");
const native = @import("plan_inputs.zig");

const testing = std.testing;
const Tx = db.Transaction;
const actor: runs.OwnerId = .{ .host_id = "input-fixture", .pid = 47, .nonce = "plan-owner" };
const initial: native.Address = .{
    .run_id = "plan-input-observations",
    .plan_id = "plan",
    .base_digest = "approved-base",
    .environment_digest = "runtime-environment",
    .generation = 0,
};
const reads: []const native.Read = &.{
    .{ .entry = .{ .path = "src/base.zig" }, .sourcePaths = &.{"src/base.zig"} },
    .{
        .entry = .{ .glob = .{ .include = &.{"src/**/*.zig"}, .exclude = &.{"src/private/**"} } },
        .sourcePaths = &.{"src/lib/util.zig"},
    },
};
const nodes: []const native.Node = &.{.{ .id = "summarize", .key = "declaration-key", .reads = reads }};

pub fn verify(writer: *db.DurableWriter) !void {
    const allocator = writer.allocator;
    const store: native.Store = .{ .writer = writer, .digest = .standard };
    const run_store: runs.Store = .{
        .writer = writer,
        .clock = .{ .context = null, .now_ms = now },
        .consensus = .sql,
        .transitions = .{ .context = null, .record = lease },
    };
    try create(run_store, initial.run_id);
    try testing.expect((try store.get(allocator, null, initial, actor)) == null);
    const unknown: runs.OwnerId = .{ .host_id = actor.host_id, .pid = actor.pid, .nonce = "wrong-owner" };
    try testing.expectError(error.FenceLost, store.get(allocator, null, initial, unknown));
    var next = initial;
    next.generation = 1;
    try testing.expectError(error.CorruptState, store.get(allocator, null, next, actor));

    var digest_text = [_]u8{ 'a', 'b', 'c' };
    const original: native.Snapshot = .{
        .version = 1,
        .generation = 0,
        .nodes = nodes,
        .pins = &.{.{ .path = "src/base.zig", .digest = &digest_text }},
    };
    var first = try store.record(allocator, initial, actor, original);
    defer first.deinit();
    digest_text[0] = 'z';
    try testing.expectEqualStrings("abc", first.snapshot.pins[0].digest);
    var replay = try store.record(allocator, initial, actor, original);
    defer replay.deinit();
    try testing.expectEqualStrings("abc", replay.snapshot.pins[0].digest);
    try testing.expectEqualDeep(nodes, replay.snapshot.nodes);
    try testing.expect((try store.get(allocator, null, next, actor)) == null);
    next.environment_digest = "wrong-env";
    try testing.expectError(error.IncompatibleState, store.get(allocator, null, next, actor));
    next.environment_digest = initial.environment_digest;
    next.generation = 2;
    try testing.expectError(error.CorruptState, store.get(allocator, null, next, actor));
    next.generation = 1;

    const bad: native.Snapshot = .{
        .version = 1,
        .generation = 1,
        .nodes = &.{.{
            .id = "summarize",
            .key = "declaration-key",
            .reads = &.{.{
                .entry = .{ .glob = .{ .include = &.{"src/**"}, .exclude = &.{"src/private/**"} } },
                .sourcePaths = &.{"src/private/secret.zig"},
            }},
        }},
        .pins = &.{},
    };
    try testing.expectError(error.InvalidInput, store.record(allocator, next, actor, bad));
    try testing.expect((try store.get(allocator, null, next, actor)) == null);

    const Rollback = struct {
        store: native.Store,
        address: native.Address,
        rejected: bool = false,
        wrote: bool = false,

        fn run(context: ?*anyopaque, tx: *Tx) db.DatabaseError!void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            const gpa = tx.writer.allocator;
            var staged = fixture.store.recordInTransaction(gpa, tx, fixture.address, actor, .{
                .version = 1,
                .generation = 1,
                .nodes = nodes,
                .pins = &.{.{ .path = "src/base.zig", .digest = "uncommitted" }},
            }) catch |err| {
                std.log.warn("could not stage plan input fixture: {t}", .{err});
                return error.InvalidStatement;
            };
            defer staged.deinit();
            fixture.wrote = std.mem.eql(u8, staged.snapshot.pins[0].digest, "uncommitted");
            if (fixture.store.get(gpa, tx, fixture.address, actor)) |_| {
                return error.InvalidStatement;
            } else |err| {
                fixture.rejected = err == error.TransactionOpen;
            }
            return error.Constraint;
        }
    };
    var rollback: Rollback = .{ .store = store, .address = next };
    try testing.expectError(error.Constraint, writer.write(.{ .context = &rollback, .run = Rollback.run }));
    try testing.expect(rollback.wrote and rollback.rejected);
    try testing.expect((try store.get(allocator, null, next, actor)) == null);
    var recorded = try store.record(allocator, next, actor, .{ .version = 1, .generation = 1, .nodes = nodes, .pins = &.{} });
    defer recorded.deinit();
    try testing.expectEqual(@as(u64, 1), recorded.snapshot.generation);
    var older = (try store.get(allocator, null, initial, actor)) orelse return error.TestExpectedEqual;
    defer older.deinit();
    try testing.expectEqualStrings("abc", older.snapshot.pins[0].digest);

    // Add valid metadata with invalid content through a trusted fixture seam.
    const corrupt_head = "UPDATE flows_plan_input_heads SET generation=2 WHERE run_id='plan-input-observations'";
    const corrupt_body = "INSERT INTO flows_plan_input_generations VALUES " ++
        "('plan-input-observations','plan',2,'{}','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')";
    _ = try writer.client.execute(allocator, writer.io, corrupt_head, &.{}, null);
    _ = try writer.client.execute(allocator, writer.io, corrupt_body, &.{}, null);
    next.generation = 2;
    try testing.expectError(error.CorruptState, store.get(allocator, null, next, actor));

    _ = try writer.client.execute(allocator, writer.io, "UPDATE flows_runs SET cancel_requested_at_ms=71 WHERE run_id='plan-input-observations'", &.{}, null);
    try testing.expectError(error.FenceLost, store.get(allocator, null, initial, actor));

    var legacy = initial;
    legacy.run_id = "plan-input-legacy";
    try create(run_store, legacy.run_id);
    _ = try writer.client.execute(allocator, writer.io, "INSERT INTO flows_plan_input_legacy_runs VALUES ('plan-input-legacy')", &.{}, null);
    try testing.expectError(error.IncompatibleState, store.get(allocator, null, legacy, actor));
    try verifyWorld(store, run_store);
}

fn create(store: runs.Store, id: []const u8) !void {
    try testing.expectEqual(.created, try store.apply(id, .{ .create = "{\"version\":1,\"flowName\":\"InputFixture\",\"payload\":null}" }));
    var row = try store.get(store.writer.allocator, id);
    defer row.deinit();
    const claimed = try store.apply(id, .{ .claim_and_own = .{ .claim = .{ .expected = row.row.snapshot, .claimant = actor, .now_ms = 70 } } });
    try testing.expect(claimed.claim_and_own == .activated);
}

fn now(_: ?*anyopaque, _: std.Io) runs.RunStoreError!i64 {
    return 70;
}

fn lease(_: ?*anyopaque, _: *Tx, _: []const u8, _: @import("../run_store_upstream/model.zig").Fact, _: runs.OwnerId, _: ?i64) db.DatabaseError!void {}

fn verifyWorld(store: native.Store, run_store: runs.Store) !void {
    const world_api = @import("plan_observations.zig");
    const engine_dispatch = @import("../engine_plan_dispatch.zig");
    const plan = @import("../plan.zig");
    const io = store.writer.io;
    const allocator = store.writer.allocator;
    const Harness = struct {
        expansions: usize = 0,
        observed_source_batches: usize = 0,
        observed_producer_batches: usize = 0,
        checked_files: usize = 0,
        restarted: bool = false,

        fn expand(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, scope: world_api.Scope, what: world_api.Host.Expansion) engine_dispatch.SchedulerError![]const []const u8 {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.expansions += 1;
            if (self.restarted or what != .glob or !std.mem.eql(u8, scope.node.?.id, "consume")) return error.InvalidBoundary;
            return &.{ "src/source.zig", "src/generated.zig" };
        }

        fn isFile(context: ?*anyopaque, _: std.Io, _: world_api.Scope, path: []const u8) engine_dispatch.SchedulerError!bool {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            if (!std.mem.eql(u8, path, "src/generated.zig")) return error.InvalidBoundary;
            self.checked_files += 1;
            return true;
        }

        fn fingerprint(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, scope: world_api.Scope, paths: []const []const u8) engine_dispatch.SchedulerError![]const native.Pin {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            if (scope.node == null) {
                if (self.restarted or paths.len != 2 or !std.mem.eql(u8, paths[0], "source.txt") or
                    !std.mem.eql(u8, paths[1], "src/source.zig")) return error.InvalidBoundary;
                self.observed_source_batches += 1;
                return &.{
                    .{ .path = "source.txt", .digest = "pinned-file" },
                    .{ .path = "src/source.zig", .digest = "pinned-glob-member" },
                };
            }
            if (!self.restarted or paths.len != 1 or !std.mem.eql(u8, paths[0], "src/generated.zig")) return error.InvalidBoundary;
            self.observed_producer_batches += 1;
            return &.{.{ .path = "src/generated.zig", .digest = "current-producer" }};
        }
    };
    const address = "plan-input-world";
    try create(run_store, address);
    var compiled = try plan.compile(allocator, .standard, .{
        .plan_id = "world",
        .flow = "InputFixture",
        .nodes = &.{
            .{ .id = "produce", .material = .{ .body = .null }, .effects = .{ .writes = &.{.{ .path = "src/generated.zig" }} } },
            .{ .id = "bridge", .material = .{ .body = .null, .inputs = &.{.{ .pending = "produce" }} } },
            .{
                .id = "consume",
                .material = .{ .body = .null, .inputs = &.{.{ .pending = "bridge" }} },
                .effects = .{ .reads = &.{ .{ .path = "source.txt" }, .{ .glob = .{ .include = &.{"src/**/*.zig"} } } } },
            },
            .{
                .id = "future",
                .material = .{ .body = .null, .inputs = &.{.{ .pending = "consume" }} },
                .effects = .{ .writes = &.{.{ .path = "src/future.zig" }} },
            },
        },
    });
    defer compiled.deinit();
    var harness: Harness = .{};
    const host: world_api.Host = .{ .context = &harness, .expand = Harness.expand, .is_file = Harness.isFile, .fingerprint = Harness.fingerprint };
    const environment = try engine_dispatch.environmentKey(allocator, .standard, .{ .scope = .declared });
    var admission: world_api.Admission = .{ .run_id = address, .owner = actor, .candidate = compiled, .environment = environment };
    {
        var world = try world_api.World.open(allocator, io, .standard, store, admission, host);
        defer world.deinit();
        try testing.expectEqual(@as(usize, 1), harness.expansions);
        try testing.expectEqual(@as(usize, 1), harness.observed_source_batches);
    }
    harness.restarted = true;
    var reopened = try world_api.World.open(allocator, io, .standard, store, admission, host);
    defer reopened.deinit();
    var temporary: std.heap.ArenaAllocator = .init(allocator);
    defer temporary.deinit();
    const measurement = reopened.measurements();
    const request: engine_dispatch.BoundaryRequest = .{
        .execution_id = address,
        .compiled = &compiled,
        .step = &compiled.nodes[2],
        .environment_digest = environment,
        .authority = null,
    };
    const reads_after_restart = try measurement.measure(measurement.context, temporary.allocator(), io, request);
    try testing.expectEqualDeep(@as([]const plan.dispatch_identity.Hermetic.Read, &.{
        .{ .path = "source.txt", .digest = "pinned-file" },
        .{ .path = "src/generated.zig", .digest = "current-producer" },
        .{ .path = "src/source.zig", .digest = "pinned-glob-member" },
    }), reads_after_restart);
    try testing.expectEqual(@as(usize, 1), harness.expansions);
    try testing.expectEqual(@as(usize, 1), harness.observed_source_batches);
    try testing.expectEqual(@as(usize, 1), harness.checked_files);
    try testing.expectEqual(@as(usize, 1), harness.observed_producer_batches);
    admission.environment = .{ .hash = @splat('a') };
    try testing.expectError(error.IncompatibleState, world_api.World.open(allocator, io, .standard, store, admission, host));
}
