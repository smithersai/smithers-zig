//! Full authority/replica operation and state-digest comparison with Lean 4.36.
const std = @import("std");
const canonical = @import("../canonical.zig");
const json = @import("../rpc/json.zig");
const sync = @import("sync.zig");

const Allocator = std.mem.Allocator;
const fnv_init: u32 = 2166136261;
// Each input is unchanged from DifferentialFuzz.test.ts at pinned Smithers
// revision 22e35152356d4d1a9f46e8e93a26be620af7a1a6. The next line preserves
// the Lean oracle's input, per-operation and final-world receipts.
const receipts = @embedFile("fixtures/sync_lean_traces.jsonl");

const World = struct {
    allocator: Allocator,
    hub: sync.Shard,
    replicas: []sync.Replica,

    fn init(allocator: Allocator, count: usize) Allocator.Error!World {
        const replicas = try allocator.alloc(sync.Replica, count);
        for (replicas) |*replica| replica.* = .init(allocator);
        return .{ .allocator = allocator, .hub = .init(allocator), .replicas = replicas };
    }

    fn deinit(world: *World) void {
        for (world.replicas) |*replica| replica.deinit();
        world.allocator.free(world.replicas);
        world.hub.deinit();
    }
};
const Ran = struct { code: []const u8, touched: json.Json };

fn runOp(world: *World, arena: Allocator, value: json.Json) !Ran {
    const op = try json.object(value);
    const Operation = enum { submit, bumpEpoch, deliver, resync, rebase };
    const kind = std.meta.stringToEnum(Operation, try json.field(op, "op")) orelse return error.InvalidPayload;
    switch (kind) {
        .submit => {
            const result = try world.hub.submit(try sync.Envelope.read(arena, value));
            const code = switch (result) {
                .Accepted => |range| try std.fmt.allocPrint(arena, "A:{d}:{d}", .{ range.firstSeq, range.count }),
                .Duplicate => |range| try std.fmt.allocPrint(arena, "D:{d}:{d}", .{ range.firstSeq, range.count }),
                .Refused => |refused| try std.fmt.allocPrint(arena, "R:{s}", .{refused.code()}),
                .EpochMismatch => |mismatch| try std.fmt.allocPrint(arena, "E:{d}", .{mismatch.current}),
            };
            return .{ .code = code, .touched = try shaped(arena, world.hub, &world.hub.state) };
        },
        .bumpEpoch => {
            try world.hub.bumpEpoch();
            return .{
                .code = try std.fmt.allocPrint(arena, "B:{d}", .{world.hub.epoch}),
                .touched = try shaped(arena, world.hub, &world.hub.state),
            };
        },
        .deliver => {
            const replica = try replicaAt(world, op);
            const log = world.hub.commits();
            const from = @min(log.len, try json.natur(op, "from"));
            const end = @min(log.len, from +| try json.natur(op, "count"));
            var code: std.Io.Writer.Allocating = .init(arena);
            defer code.deinit();
            try code.writer.writeAll("V:");
            for (log[from..end]) |commit| {
                try code.writer.writeByte(switch (try replica.applyCommit(commit)) {
                    .Applied => 'a',
                    .Duplicate => 'd',
                    .Gap => 'g',
                    .StaleEpoch => 's',
                    .EpochAhead => 'h',
                });
            }
            return .{ .code = try code.toOwnedSlice(), .touched = try shaped(arena, replica.*, &replica.confirmed) };
        },
        .resync => {
            const replica = try replicaAt(world, op);
            _ = try replica.installSnapshot(world.hub.epoch, world.hub.head_seq, &world.hub.state);
            return .{
                .code = try std.fmt.allocPrint(arena, "S:{d}:{d}", .{ replica.epoch, replica.cursor }),
                .touched = try shaped(arena, replica.*, &replica.confirmed),
            };
        },
        .rebase => {
            const replica = try replicaAt(world, op);
            const pending = try json.require(op, "pending");
            if (pending != .array) return error.InvalidPayload;
            const commands = try arena.alloc(sync.Command, pending.array.items.len);
            for (commands, pending.array.items) |*command, input| command.* = try sync.Command.read(arena, input);
            var rebased = try sync.rebasePending(world.allocator, &replica.confirmed, commands);
            defer rebased.deinit();
            var code: std.Io.Writer.Allocating = .init(arena);
            defer code.deinit();
            try code.writer.writeAll("P:");
            for (rebased.decisions, 0..) |decision, index| {
                if (index != 0) try code.writer.writeByte(',');
                switch (decision) {
                    .Accepted => |event| try code.writer.writeAll(if (event == null) "a0" else "a1"),
                    .Refused => |refused| try code.writer.print("r:{s}", .{refused.code()}),
                }
            }
            return .{ .code = try code.toOwnedSlice(), .touched = try valueOf(arena, rebased.state) };
        },
    }
}

fn replicaAt(world: *World, record: json.Object) !*sync.Replica {
    const index = try json.natur(record, "replica");
    if (index >= world.replicas.len) return error.InvalidPayload;
    return &world.replicas[index];
}
fn shaped(arena: Allocator, value: anytype, state: *const sync.State) !json.Json {
    var projection = try valueOf(arena, value);
    const places = try state.chat.places(arena);
    try projection.object.put(arena, "places", try valueOf(arena, places));
    return projection;
}
fn valueOf(arena: Allocator, value: anytype) !json.Json {
    const bytes = try std.json.Stringify.valueAlloc(arena, value, .{});
    return std.json.parseFromSliceLeaky(json.Json, arena, bytes, .{});
}
fn worldView(arena: Allocator, world: *const World) !json.Json {
    var replicas: std.json.Array = .init(arena);
    try replicas.ensureTotalCapacity(world.replicas.len);
    for (world.replicas) |*replica| replicas.appendAssumeCapacity(try shaped(arena, replica.*, &replica.confirmed));
    var final: json.Object = .{};
    try final.put(arena, "hub", try shaped(arena, world.hub, &world.hub.state));
    try final.put(arena, "replicas", .{ .array = replicas });
    return .{ .object = final };
}
fn fnv(start: u32, bytes: []const u8) u32 {
    var hash = start;
    for (bytes) |byte| hash = (hash ^ byte) *% 16777619;
    return hash;
}

test "sync reducer agrees with Lean on operation codes, intermediate digests, and final worlds" {
    const allocator = std.testing.allocator;
    var lines = std.mem.tokenizeScalar(u8, receipts, '\n');
    var traces: usize = 0;
    while (lines.next()) |line| {
        traces += 1;
        const expected_line = lines.next() orelse return error.InvalidPayload;
        const expected = try json.parse(allocator, expected_line, .{});
        defer expected.deinit();
        const receipt = try json.object(expected.value);
        const input = try json.parse(allocator, line, .{});
        defer input.deinit();
        const trace = try json.object(input.value);
        const seed = try json.natur(trace, "seed");
        errdefer std.log.err("app state Lean trace {d} diverged", .{seed});
        try std.testing.expectEqual(seed, try json.natur(receipt, "seed"));
        try std.testing.expectEqual(try json.natur(receipt, "inputFnv"), @as(u64, fnv(fnv(fnv_init, line), "\n")));
        const operations = try json.require(trace, "ops");
        try std.testing.expect(operations == .array);
        try std.testing.expectEqual(try json.natur(receipt, "ops"), operations.array.items.len);
        const codes = receipt.get("results");
        if (codes) |list| {
            try std.testing.expect(list == .array);
            try std.testing.expectEqual(operations.array.items.len, list.array.items.len);
        }
        var world = try World.init(allocator, @intCast(try json.natur(trace, "replicas")));
        defer world.deinit();
        var digest = fnv_init;
        for (operations.array.items, 0..) |op, index| {
            var step: std.heap.ArenaAllocator = .init(allocator);
            defer step.deinit();
            const arena = step.allocator();
            const actual = try runOp(&world, arena, op);
            if (codes) |list| try std.testing.expectEqualStrings(try json.string(list.array.items[index]), actual.code);
            const snapshot = try canonical.serialize(arena, actual.touched);
            digest = fnv(fnv(digest, actual.code), snapshot);
        }
        try std.testing.expectEqual(try json.natur(receipt, "digest"), @as(u64, digest));
        var output: std.heap.ArenaAllocator = .init(allocator);
        defer output.deinit();
        const arena = output.allocator();
        const final = try canonical.serialize(arena, try worldView(arena, &world));
        try std.testing.expectEqual(try json.natur(receipt, "finalFnv"), @as(u64, fnv(fnv_init, final)));
        if (receipt.get("final")) |expected_final| try std.testing.expectEqualStrings(try canonical.serialize(arena, expected_final), final);
    }
    try std.testing.expectEqual(@as(usize, 8), traces);
}

test "shard owns receipts and its restart preserves generation gates and no-op sequences" {
    const allocator = std.testing.allocator;
    var shard: sync.Shard = .init(allocator);
    defer shard.deinit();
    var original = "hello".*;
    var envelope: sync.Envelope = .{
        .epoch = 0,
        .origin = "origin\n\"escaped",
        .commandId = "message",
        .command = .{ .chat = .{ .PostMessage = .{ .id = "a", .author = "sender", .body = &original } } },
    };
    try std.testing.expectEqual(sync.Range{ .firstSeq = 1, .count = 1 }, (try shard.submit(envelope)).Accepted);
    try std.testing.expectEqual(sync.Range{ .firstSeq = 1, .count = 1 }, (try shard.submit(envelope)).Duplicate);
    original[0] = 'x';
    try std.testing.expectEqualStrings("hello", shard.state.chat.at(0).?.body);
    try std.testing.expectEqualStrings("hello", shard.commits()[0].event.chat.MessagePosted.body);
    try std.testing.expectEqualStrings("idempotency_conflict", (try shard.submit(envelope)).Refused.code());
    envelope.command.chat.PostMessage.body = "hello";
    envelope.commandId = "no-op";
    try std.testing.expectEqual(sync.Range{ .firstSeq = 2, .count = 0 }, (try shard.submit(envelope)).Accepted);
    const bytes = try sync.canonicalJson(allocator, shard);
    defer allocator.free(bytes);
    var restarted = try sync.Shard.decode(allocator, bytes, .{});
    defer restarted.deinit();
    const restored = try sync.canonicalJson(allocator, restarted);
    defer allocator.free(restored);
    try std.testing.expectEqualStrings(bytes, restored);
    try restarted.bumpEpoch();
    try std.testing.expectEqual(@as(i64, 1), (try restarted.submit(envelope)).EpochMismatch.current);
    envelope.epoch = 1;
    try std.testing.expectEqual(sync.Range{ .firstSeq = 2, .count = 0 }, (try restarted.submit(envelope)).Duplicate);
    try std.testing.expectEqual(@as(usize, 1), restarted.commits().len);
    var replica: sync.Replica = .init(allocator);
    defer replica.deinit();
    try std.testing.expectEqual(.Applied, try replica.applyCommit(restarted.commits()[0]));
    try std.testing.expectEqual(.Duplicate, try replica.applyCommit(restarted.commits()[0]));
    try std.testing.expect(try replica.installSnapshot(1, restarted.head_seq, &restarted.state));
    try std.testing.expectEqual(.StaleEpoch, try replica.applyCommit(restarted.commits()[0]));
    try std.testing.expect(!try replica.installSnapshot(1, 10, &restarted.state));
    const replica_bytes = try sync.canonicalJson(allocator, replica);
    defer allocator.free(replica_bytes);
    var persisted = try sync.Replica.decode(allocator, replica_bytes, .{});
    defer persisted.deinit();
    try std.testing.expectEqual(@as(i64, 1), persisted.cursor);
    try std.testing.expectEqualStrings("hello", persisted.confirmed.chat.at(0).?.body);
}

test "an allocation failure publishes neither a receipt nor a partial authority mutation" {
    const Fixture = struct {
        fn submit(allocator: Allocator) !void {
            var shard: sync.Shard = .init(allocator);
            defer shard.deinit();
            const result = shard.submit(.{
                .epoch = 0,
                .origin = "a",
                .commandId = "c",
                .command = .{ .plan = .{ .UpsertPlanNode = .{
                    .id = "plan",
                    .parent = null,
                    .title = "fixture",
                    .milestone = .M0,
                    .sources = &.{},
                    .assumptions = &.{"clean"},
                    .dodFast = "test",
                    .order = 0,
                    .expectedRevision = 0,
                } } },
            }) catch |err| {
                try std.testing.expectEqual(@as(i64, 0), shard.head_seq);
                try std.testing.expectEqual(@as(i64, 0), shard.state.plan.revision);
                try std.testing.expectEqual(@as(usize, 0), shard.commits().len);
                try std.testing.expectEqual(@as(u32, 0), shard.receipts.count());
                return err;
            };
            try std.testing.expectEqual(sync.Range{ .firstSeq = 1, .count = 1 }, result.Accepted);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Fixture.submit, .{});
}
