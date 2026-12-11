const std = @import("std");
const plan = @import("../plan.zig");
const storage = @import("../engine_store.zig");
const store_module = @import("../plan_store.zig");
const snapshot = @import("snapshot.zig");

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
