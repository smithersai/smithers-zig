const std = @import("std");
const plan = @import("../plan.zig");
const storage = @import("../engine_store.zig");
const store_module = @import("../plan_store.zig");
const snapshot = @import("snapshot.zig");
const fixtures = @import("fixtures.zig");
const Scripted = @import("scripted_client.zig").ScriptedClient;
const db = @import("../database.zig");
const crypto = @import("../crypto.zig");
const files_model = @import("../plan/file_set.zig");

test "record is first-writer-wins and generation appends verify frozen prefixes" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const files: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    const store: store_module.PlanStore = .{ .storage = files.service(), .digest = .standard };
    const svc = store.service();
    const root: plan.NodeDraft = .{ .id = "root", .material = .{ .body = .{ .integer = 1 } } };
    const after: plan.NodeDraft = .{ .id = "after", .material = .{ .body = .null, .inputs = &.{.{ .pending = "root" }} } };
    const other: plan.NodeDraft = .{ .id = "root", .material = .{ .body = .null } };
    var base = try plan.compile(allocator, .standard, .{ .plan_id = "flow:plan", .flow = "flow", .nodes = &.{root} });
    defer base.deinit();
    var alternate = try plan.compile(allocator, .standard, .{ .plan_id = "flow:plan", .flow = "flow", .nodes = &.{other} });
    defer alternate.deinit();
    var grown = try plan.append(base, allocator, .standard, &.{after});
    defer grown.deinit();
    var divergent = try plan.append(alternate, allocator, .standard, &.{after});
    defer divergent.deinit();
    try std.testing.expect((try svc.get(allocator, io, "flow:plan")) == null);
    try std.testing.expectError(error.Constraint, svc.append(allocator, io, grown));
    try std.testing.expectError(error.Constraint, svc.record(allocator, io, base, 1 << 53));
    try std.testing.expectEqual(store_module.RecordResult.recorded, try svc.record(allocator, io, base, 0));
    try std.testing.expectError(error.Constraint, svc.append(allocator, io, divergent));
    try svc.append(allocator, io, grown);
    try std.testing.expectError(error.Constraint, svc.append(allocator, io, grown));
    try std.testing.expectEqual(store_module.RecordResult.existing_same, try svc.record(allocator, io, base, 100));
    const conflict = try svc.record(allocator, io, alternate, 101);
    try std.testing.expectEqual(grown.digest, conflict.conflict.digest);
    try std.testing.expectError(error.InvalidPlan, svc.record(allocator, io, grown, 0));

    const reopened: store_module.PlanStore = .{ .storage = files.service(), .digest = .standard };
    var first = (try reopened.getGeneration(allocator, io, "flow:plan", 0)).?;
    defer first.deinit();
    var current = (try reopened.get(allocator, io, "flow:plan")).?;
    defer current.deinit();
    try std.testing.expectEqual(base.digest, first.digest);
    try std.testing.expectEqual(grown.digest, current.digest);
    try std.testing.expectEqual(base.digest, current.base_digest);
    try std.testing.expectEqual(@as(usize, 1), first.nodes.len);
    try std.testing.expectEqual(@as(usize, 2), current.nodes.len);
    try std.testing.expectEqual(first.nodes[0].key, current.nodes[0].key);
}

test "historical frame tampering fails both reads and duplicate admission" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const files: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    const svc = files.service();
    const store: store_module.PlanStore = .{ .storage = svc, .digest = .standard };
    const draft: plan.NodeDraft = .{ .id = "root", .material = .{ .body = .null } };
    var base = try plan.compile(allocator, .standard, .{ .plan_id = "freeze", .flow = "flow", .nodes = &.{draft} });
    defer base.deinit();
    var grown = try plan.append(base, allocator, .standard, &.{.{ .id = "after", .material = .{ .body = .null } }});
    defer grown.deinit();
    _ = try store.record(allocator, io, base, 0);
    try store.append(allocator, io, grown);
    const key = try snapshot.storageId(allocator, .standard, base.plan_id);
    defer allocator.free(key);
    var raw = (try svc.load(allocator, io, key)).?;
    defer raw.deinit(allocator);
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    var wire = try snapshot.readWire(arena, raw.bytes);
    const frames = try arena.dupe(snapshot.Frame, wire.frames);
    frames[0].seal[0] = if (frames[0].seal[0] == '0') '1' else '0';
    wire.frames = frames;
    const corrupted = try std.json.Stringify.valueAlloc(arena, wire, .{});
    _ = try svc.commit(arena, io, key, raw.revision, corrupted);
    try std.testing.expectError(error.DecodeFailed, store.get(allocator, io, base.plan_id));
    try std.testing.expectError(error.DecodeFailed, store.getGeneration(allocator, io, base.plan_id, 0));
    try std.testing.expectError(error.DecodeFailed, store.record(allocator, io, base, 0));
    try std.testing.expectError(error.DecodeFailed, store.append(allocator, io, grown));
}

test "concurrent sibling generations commit exactly one complete graph" {
    const Race = struct {
        fn append(
            result: *store_module.PlanStoreError!void,
            store: *const store_module.PlanStore,
            allocator: std.mem.Allocator,
            io: std.Io,
            candidate: plan.Plan,
        ) void {
            result.* = store.append(allocator, io, candidate);
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const file: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    const store: store_module.PlanStore = .{ .storage = file.service(), .digest = .standard };
    var base = try plan.compile(allocator, .standard, .{ .plan_id = "race", .flow = "flow", .nodes = &.{} });
    defer base.deinit();
    var left = try plan.append(base, allocator, .standard, &.{.{ .id = "left", .material = .{ .body = .null } }});
    defer left.deinit();
    var right = try plan.append(base, allocator, .standard, &.{.{ .id = "right", .material = .{ .body = .null } }});
    defer right.deinit();
    _ = try store.record(allocator, io, base, 0);
    var left_result: store_module.PlanStoreError!void = undefined;
    var right_result: store_module.PlanStoreError!void = undefined;
    var group: std.Io.Group = .init;
    defer group.cancel(io);
    try group.concurrent(io, Race.append, .{ &left_result, &store, allocator, io, left });
    try group.concurrent(io, Race.append, .{ &right_result, &store, allocator, io, right });
    try group.await(io);
    var stored = (try store.get(allocator, io, base.plan_id)).?;
    defer stored.deinit();
    if (left_result) {
        try std.testing.expectError(error.Constraint, right_result);
        try std.testing.expectEqual(left.digest, stored.digest);
    } else |err| {
        try std.testing.expectEqual(error.Constraint, err);
        try right_result;
        try std.testing.expectEqual(right.digest, stored.digest);
    }
}

test "approval is one way and binds the original digest and exact build" {
    const Policy = struct {
        fn authorize(_: ?*const anyopaque, _: std.Io, request: store_module.DecisionRequest) store_module.ApprovalError!void {
            if (!std.mem.eql(u8, request.principal.id, "will") or
                !std.mem.eql(u8, request.principal.kind, "operator")) return error.Unauthorized;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const files: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    const store: store_module.PlanStore = .{ .storage = files.service(), .digest = .standard };
    const build = try store_module.BuildIdentity.parse(&@as([40]u8, @splat('1')), &@as([64]u8, @splat('a')));
    var base = try plan.compile(allocator, .standard, .{ .plan_id = "launch", .flow = "flow", .nodes = &.{} });
    defer base.deinit();
    var grown = try plan.append(base, allocator, .standard, &.{.{ .id = "after", .material = .{ .body = .null } }});
    defer grown.deinit();
    var refused = try plan.compile(allocator, .standard, .{ .plan_id = "deny", .flow = "flow", .nodes = &.{} });
    defer refused.deinit();
    _ = try store.recordWithBuild(allocator, io, base, 1, build);
    _ = try store.recordWithBuild(allocator, io, refused, 1, build);
    const authority: store_module.ApprovalAuthority = .{ .context = null, .authorize_fn = Policy.authorize };
    var request: store_module.DecisionRequest = .{
        .plan_id = base.plan_id,
        .base_digest = base.digest,
        .build = build,
        .principal = .{ .id = "will", .kind = "agent" },
        .decision = .approved,
        .decided_at_ms = 2,
    };
    try std.testing.expectError(error.ApprovalRequired, store.requireApproved(allocator, io, base.plan_id, base.digest, build));
    try std.testing.expectError(error.Unauthorized, store.decide(allocator, io, authority, request));
    request.principal.kind = "operator";
    request.build = null;
    try std.testing.expectError(error.BuildIdentityMismatch, store.decide(allocator, io, authority, request));
    request.build = build;
    request.base_digest = grown.digest;
    try std.testing.expectError(error.PlanDigestMismatch, store.decide(allocator, io, authority, request));
    request.base_digest = base.digest;
    try store.decide(allocator, io, authority, request);
    try store.append(allocator, io, grown);
    request.decision = .denied;
    try std.testing.expectError(error.AlreadyResolved, store.decide(allocator, io, authority, request));
    var allowed = try store.requireApproved(allocator, io, base.plan_id, base.digest, build);
    defer allowed.deinit();
    try std.testing.expectEqual(grown.digest, allowed.digest);
    try std.testing.expectEqual(store_module.Decision.approved, (try store.metadata(allocator, io, base.plan_id)).?.decision);
    request.plan_id = refused.plan_id;
    request.base_digest = refused.digest;
    try store.decide(allocator, io, authority, request);
    request.decision = .approved;
    try std.testing.expectError(error.AlreadyResolved, store.decide(allocator, io, authority, request));
    try std.testing.expectError(error.PlanDenied, store.requireApproved(allocator, io, refused.plan_id, refused.digest, build));
}

/// Expected text was recorded from PlanStore.record, PlanStore.append and
/// PlanStoreError at 22e35152356d4d1a9f46e8e93a26be620af7a1a6.
fn expectRefusal(slot: *const store_module.Diagnostics, comptime expected: store_module.PlanStoreError, result: anytype, comptime message: []const u8) !void {
    try std.testing.expectError(expected, result);
    const failure = slot.failure orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(expected, failure.err());
    try std.testing.expectFmt(message, "{f}", .{failure.message});
    try std.testing.expectFmt("@smthrs/plan-store/PlanStoreError: " ++ message, "{f}", .{failure});
}

test "each admission rule refuses with its pinned message, in the pinned order" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const files: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var slot: store_module.Diagnostics = .{};
    const snapshots: store_module.PlanStore = .{ .storage = files.service(), .digest = .standard, .diagnostics = &slot };
    var client: Scripted = .{ .changes = 0 };
    var writer = client.writer(1);
    const rows: store_module.sql.Store = .{ .writer = &writer, .digest = .standard, .diagnostics = &slot };

    var base = try plan.compile(allocator, .standard, .{ .plan_id = "plan-1", .flow = "flow", .nodes = &.{
        .{ .id = "root", .material = .{ .body = .null } },
    } });
    defer base.deinit();
    var grown = try plan.append(base, allocator, .standard, &.{.{ .id = "late", .material = .{ .body = .null } }});
    defer grown.deinit();
    var empty = try plan.compile(allocator, .standard, .{ .plan_id = "plan-2", .flow = "flow", .nodes = &.{} });
    defer empty.deinit();

    const Mutation = struct {
        fn node(from: plan.Plan, out: *[1]plan.PlanNode, comptime field: []const u8, value: anytype) plan.Plan {
            out[0] = from.nodes[0];
            @field(out[0], field) = value;
            var changed = from;
            changed.nodes = out;
            return changed;
        }

        fn effects(from: plan.Plan, out: *[1]plan.PlanNode, declared: plan.NodeEffects) plan.Plan {
            return node(from, out, "effects", declared);
        }
    };
    const contract = "plan violates the persistence contract";
    var nodes: [1]plan.PlanNode = undefined;
    var nameless = base;
    nameless.plan_id = "";
    // The contract is checked before the generation rule that this also breaks.
    nameless.generation = 1;
    const malformed = [_]plan.Plan{
        nameless,
        Mutation.node(base, &nodes, "id", @as([]const u8, "")),
    };
    for (malformed) |value| {
        try expectRefusal(&slot, error.InvalidPlan, snapshots.record(allocator, io, value, 0), contract);
        try expectRefusal(&slot, error.InvalidPlan, rows.append(allocator, value), contract);
    }
    const Entry = files_model.Declaration;
    const declarations = [_]plan.NodeEffects{
        .{ .reads = &[_]Entry{.{ .path = "/absolute" }} },
        .{ .reads = &[_]Entry{.{ .tree_artifact = "out" }} },
        .{ .writes = &[_]Entry{.{ .glob = .{ .include = &.{} } }} },
        .{ .writes = &[_]Entry{.{ .filegroup = .{ .name = "", .entries = &.{} } }} },
        .{ .removes = &.{"../outside"} },
    };
    for (declarations) |declared| {
        const value = Mutation.effects(base, &nodes, declared);
        try expectRefusal(&slot, error.InvalidPlan, rows.record(allocator, value, 0), contract);
        try expectRefusal(&slot, error.InvalidPlan, snapshots.append(allocator, io, value), contract);
    }
    try expectRefusal(&slot, error.InvalidPlan, rows.record(allocator, Mutation.node(base, &nodes, "priority", @as(i64, 1 << 53)), 0), contract);

    const generation = "plan plan-1 has generation 1; record requires generation 0";
    try expectRefusal(&slot, error.InvalidPlan, rows.record(allocator, grown, 0), generation);
    try expectRefusal(&slot, error.InvalidPlan, snapshots.record(allocator, io, grown, 0), generation);
    const wire = try std.json.Stringify.valueAlloc(allocator, slot.failure.?, .{});
    defer allocator.free(wire);
    try std.testing.expectEqualStrings(
        "{\"_tag\":\"@smthrs/plan-store/PlanStoreError\",\"code\":\"invalid_plan\"," ++
            "\"message\":\"plan plan-1 has generation 1; record requires generation 0\"}",
        wire,
    );
    var quoted = grown;
    quoted.plan_id = "q\"\n";
    try expectRefusal(&slot, error.InvalidPlan, rows.record(allocator, quoted, 0), "plan q\"\n has generation 1; record requires generation 0");
    const escaped = try std.json.Stringify.valueAlloc(allocator, slot.failure.?, .{});
    defer allocator.free(escaped);
    try std.testing.expect(std.mem.indexOf(u8, escaped, "\"message\":\"plan q\\\"\\n has generation 1;") != null);

    var forged = base;
    forged.base_digest = try @TypeOf(forged.base_digest).parse(fixtures.single_digest);
    forged.digest = try @TypeOf(forged.digest).parse(fixtures.base_digest);
    try expectRefusal(&slot, error.InvalidPlan, rows.record(allocator, forged, 0), "plan plan-1 has base digest " ++ fixtures.single_digest ++
        ", but generation 0 digest is " ++ fixtures.base_digest);
    try expectRefusal(&slot, error.InvalidPlan, rows.record(allocator, Mutation.node(base, &nodes, "generation", @as(u32, 2)), 0), "plan plan-1 node root has generation 2; record requires node generation 0");
    const mismatch = "plan does not match its compiled integrity contract";
    const altered = Mutation.node(base, &nodes, "priority", @as(i64, 4));
    // A forged plan is refused before its unusable timestamp is looked at.
    try expectRefusal(&slot, error.InvalidPlan, rows.record(allocator, altered, 1 << 53), mismatch);
    try std.testing.expectEqual(@as(?anyerror, error.InvalidPlan), slot.failure.?.cause);
    try expectRefusal(&slot, error.InvalidPlan, snapshots.record(allocator, io, altered, 1 << 53), mismatch);
    try expectRefusal(&slot, error.InvalidPlan, rows.append(allocator, altered), mismatch);

    const nothing = "plan plan-2 generation 0 has no nodes to append";
    try expectRefusal(&slot, error.InvalidPlan, rows.append(allocator, empty), nothing);
    try expectRefusal(&slot, error.InvalidPlan, snapshots.append(allocator, io, empty), nothing);
    try std.testing.expectEqual(@as(usize, 0), client.begun);

    // Generation 0 has no head to advance, whether or not it is recorded.
    const unmoved = "plan plan-1 was never recorded, or generation 0 was skipped or moved under the append";
    try expectRefusal(&slot, error.Constraint, rows.append(allocator, base), unmoved);
    try expectRefusal(&slot, error.Constraint, snapshots.append(allocator, io, base), unmoved);
    try expectRefusal(&slot, error.Constraint, snapshots.append(allocator, io, grown), "plan plan-1 was never recorded, or generation 1 was skipped or moved under the append");
    try expectRefusal(&slot, error.Constraint, snapshots.record(allocator, io, base, 1 << 53), "plan persistence failed");
    try std.testing.expectEqual(.recorded, try snapshots.record(allocator, io, base, 0));
    try std.testing.expect(slot.failure == null);
    try expectRefusal(&slot, error.Constraint, snapshots.append(allocator, io, base), unmoved);
}

test "a grown plan whose stored prefix differs reports divergence" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const files: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var slot: store_module.Diagnostics = .{};
    const store: store_module.PlanStore = .{ .storage = files.service(), .digest = .standard, .diagnostics = &slot };
    var base = try plan.compile(allocator, .standard, .{ .plan_id = "plan-1", .flow = "flow", .nodes = &.{} });
    defer base.deinit();
    var ours = try plan.append(base, allocator, .standard, &.{.{ .id = "ours", .material = .{ .body = .null } }});
    defer ours.deinit();
    var theirs = try plan.append(base, allocator, .standard, &.{.{ .id = "theirs", .material = .{ .body = .null } }});
    defer theirs.deinit();
    var after = try plan.append(theirs, allocator, .standard, &.{.{ .id = "after", .material = .{ .body = .null } }});
    defer after.deinit();
    _ = try store.record(allocator, io, base, 0);
    try store.append(allocator, io, ours);
    try expectRefusal(&slot, error.Constraint, store.append(allocator, io, after), "plan plan-1 recorded plan's nodes diverge from the plan this append was grown from");
    try expectRefusal(&slot, error.Constraint, store.append(allocator, io, theirs), "plan plan-1 was never recorded, or generation 1 was skipped or moved under the append");
}

test "rows recorded by the pinned store read back, and altered rows read as it reads them" {
    const allocator = std.testing.allocator;
    var slot: store_module.Diagnostics = .{};
    var client: Scripted = .{
        .plan_id = fixtures.plan_id,
        .base_digest = fixtures.base_digest,
        .digest = fixtures.digest,
        .generation = fixtures.generation,
        .nodes = &.{ fixtures.rows[0].json, fixtures.rows[1].json, fixtures.rows[2].json },
    };
    var writer = client.writer(1);
    const store: store_module.sql.Store = .{ .writer = &writer, .digest = .standard, .diagnostics = &slot };
    var found = (try store.get(allocator, fixtures.plan_id)).?;
    defer found.deinit();
    try std.testing.expectEqualStrings(fixtures.digest, &found.digest.text());
    for (fixtures.rows, found.nodes) |row, node| {
        try std.testing.expectEqualStrings(row.id, node.id);
        try std.testing.expectEqualStrings(row.key, &node.key.text());
    }

    for (fixtures.variants) |variant| {
        var altered: Scripted = .{ .nodes = &.{variant.json} };
        var connection = altered.writer(1);
        const reader: store_module.sql.Store = .{ .writer = &connection, .digest = .standard, .diagnostics = &slot };
        const result = reader.get(allocator, fixtures.single_plan_id);
        if (variant.message) |message| {
            try std.testing.expectError(error.DecodeFailed, result);
            const text = try std.fmt.allocPrint(allocator, "{f}", .{slot.failure.?.message});
            defer allocator.free(text);
            try std.testing.expectEqualStrings(message, text);
        } else {
            var value = (try result).?;
            defer value.deinit();
            try std.testing.expectEqualStrings(fixtures.single_digest, &value.digest.text());
        }
    }
    const upper = "key1_" ++ @as([64]u8, @splat('A'));
    const zeros = "key1_" ++ @as([64]u8, @splat('0'));
    const plan_row = "could not decode flows_plans row";
    inline for (.{ "bad", upper, zeros }, .{ plan_row, plan_row, "stored plan failed integrity verification" }) |digest, message| {
        var altered: Scripted = .{ .digest = digest, .nodes = &.{fixtures.single.json} };
        var connection = altered.writer(1);
        const reader: store_module.sql.Store = .{ .writer = &connection, .digest = .standard, .diagnostics = &slot };
        try expectRefusal(&slot, error.DecodeFailed, reader.get(allocator, fixtures.single_plan_id), message);
    }
}

test "a stored plan read survives every allocation failure without a report" {
    const Read = struct {
        fn run(allocator: std.mem.Allocator) !void {
            var slot: store_module.Diagnostics = .{};
            var client: Scripted = .{ .nodes = &.{fixtures.single.json} };
            var writer = client.writer(1);
            const store: store_module.sql.Store = .{ .writer = &writer, .digest = .standard, .diagnostics = &slot };
            var found = (store.get(allocator, fixtures.single_plan_id) catch |err| {
                try std.testing.expectEqual(error.OutOfMemory, err);
                try std.testing.expect(slot.failure == null);
                return err;
            }).?;
            found.deinit();
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Read.run, .{});
}

test "a transient conflict replays the writer that owns the transaction" {
    const allocator = std.testing.allocator;
    var slot: store_module.Diagnostics = .{};
    var base = try plan.compile(allocator, .standard, .{ .plan_id = "plan-1", .flow = "flow", .nodes = &.{} });
    defer base.deinit();
    var grown = try plan.append(base, allocator, .standard, &.{.{ .id = "late", .material = .{ .body = .null } }});
    defer grown.deinit();

    var client: Scripted = .{ .conflicts = 1 };
    var writer = client.writer(3);
    const store: store_module.sql.Store = .{ .writer = &writer, .digest = .standard, .diagnostics = &slot };
    try store.append(allocator, grown);
    try std.testing.expect(slot.failure == null);
    try std.testing.expectEqual(@as(usize, 2), client.begun);
    // The compare-and-swap covers the prefix, so a landed append reads nothing.
    try std.testing.expectEqual(@as(usize, 1), client.updates);
    try std.testing.expectEqual(@as(usize, 1), client.inserts);
    try std.testing.expectEqual(@as(usize, 0), client.reads);

    const Merge = struct {
        store: store_module.sql.Store,
        plan: plan.Plan,
        runs: usize = 0,

        fn run(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
            const merge: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            merge.runs += 1;
            merge.store.appendInTransaction(tx.writer.allocator, tx, merge.plan) catch {
                const cause = merge.store.diagnostics.?.failure.?.cause orelse return error.Constraint;
                return if (cause == error.Busy) error.Busy else error.Constraint;
            };
        }
    };
    client = .{ .conflicts = 1 };
    var merge: Merge = .{ .store = store, .plan = grown };
    try writer.write(.{ .context = &merge, .run = Merge.run });
    try std.testing.expectEqual(@as(usize, 2), merge.runs);
    try std.testing.expectEqual(@as(usize, 1), client.updates);

    // The read behind a duplicate record replays too, and clears its report.
    var recorded = try plan.compile(allocator, .standard, .{ .plan_id = fixtures.single_plan_id, .flow = fixtures.flow, .nodes = &.{
        .{ .id = fixtures.single.id, .material = .{ .body = .{ .string = "x" } } },
    } });
    defer recorded.deinit();
    client = .{ .nodes = &.{fixtures.single.json}, .changes = 0, .passing = 1, .conflicts = 1 };
    try std.testing.expectEqual(.existing_same, try store.record(allocator, recorded, 1));
    try std.testing.expectEqual(@as(usize, 2), client.begun);
    try std.testing.expect(slot.failure == null);

    client = .{ .conflicts = 3 };
    try expectRefusal(&slot, error.PersistenceFailed, store.append(allocator, grown), "plan persistence failed");
    try std.testing.expectEqual(@as(?anyerror, error.Busy), slot.failure.?.cause);
    try std.testing.expectEqual(@as(usize, 3), client.begun);
}

test "a digest host failure refuses the plan and stays visible as the cause" {
    const Host = struct {
        fn sha256(_: ?*anyopaque, _: []const u8) crypto.DigestError![32]u8 {
            return error.DigestFailed;
        }
    };
    const allocator = std.testing.allocator;
    var slot: store_module.Diagnostics = .{};
    var client: Scripted = .{ .nodes = &.{fixtures.single.json} };
    var writer = client.writer(1);
    var host: crypto.Digest = .standard;
    host.sha256_fn = Host.sha256;
    const store: store_module.sql.Store = .{ .writer = &writer, .digest = host, .diagnostics = &slot };
    var value = try plan.compile(allocator, .standard, .{ .plan_id = "plan-1", .flow = "flow", .nodes = &.{} });
    defer value.deinit();
    try expectRefusal(&slot, error.InvalidPlan, store.record(allocator, value, 0), "plan does not match its compiled integrity contract");
    try std.testing.expectEqual(@as(?anyerror, error.DigestFailed), slot.failure.?.cause);
    try expectRefusal(&slot, error.DecodeFailed, store.get(allocator, fixtures.single_plan_id), "stored plan failed integrity verification");
    try std.testing.expectEqual(@as(?anyerror, error.DigestFailed), slot.failure.?.cause);
}
