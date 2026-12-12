//! Run-scoped attribution of committed expected-set deviations.
const std = @import("std");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const keys = @import("../keys.zig");
const plan = @import("../plan.zig");
const observed = @import("../plan/observed_path.zig");
const graph = @import("runtime_graph.zig");
const reconcile = @import("reconciliation.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Digest = [64]u8;
const Indexes = std.ArrayList(usize);

pub const event_type = "flows.engine.expected-set-deviation";
pub const Error = Allocator.Error || Io.Cancelable || crypto.DigestError || error{DeviationReadFailed};

pub const Entry = struct { seq: u64, payload_json: []const u8 };
pub const Page = struct { entries: []const Entry, has_more: bool };

/// Implementations return a bounded ascending page from committed journal history.
pub const Reader = struct {
    context: ?*anyopaque,
    read: *const fn (?*anyopaque, Allocator, Io, []const u8, ?u64) Error!Page,
};

const Payload = struct {
    stepKeyDigest: []const u8,
    attempt: i54,
    paths: []const []const u8,
    diffIdentity: []const u8,
};
const Pending = struct { node: usize, payload: Payload, signature: []const u8 };

pub const State = struct {
    cursor: ?u64 = null,
    dispatched: std.AutoHashMapUnmanaged(Digest, Indexes) = .empty,
    unkeyed: std.AutoHashMapUnmanaged(Digest, std.ArrayList(Payload)) = .empty,
    pending: std.ArrayList(Pending) = .empty,
    signatures: std.AutoArrayHashMapUnmanaged(usize, []const u8) = .empty,
    writers: std.StringHashMapUnmanaged([]const u8) = .empty,

    /// The scheduler gives every dispatch a key before its worker can journal.
    pub fn register(state: *State, arena: Allocator, digest: crypto.Digest, node: usize, key: keys.StoredKey) Error!void {
        const hashed = try digest.digest(&key.text());
        const slot = try state.dispatched.getOrPut(arena, hashed);
        if (slot.found_existing) {
            if (std.mem.indexOfScalar(usize, slot.value_ptr.items, node) == null) try slot.value_ptr.append(arena, node);
            return;
        }
        slot.value_ptr.* = .empty;
        try slot.value_ptr.append(arena, node);
        if (state.unkeyed.fetchRemove(hashed)) |held| {
            for (held.value.items) |payload| try state.attribute(arena, node, payload);
        }
    }

    pub fn readPage(state: *State, reader: Reader, allocator: Allocator, arena: Allocator, io: Io, run_id: []const u8, runtime: *const graph.Graph) Error!bool {
        var storage: std.heap.ArenaAllocator = .init(allocator);
        defer storage.deinit();
        const scratch = storage.allocator();
        const page = try reader.read(reader.context, scratch, io, run_id, state.cursor);
        if (page.has_more and page.entries.len == 0) return error.DeviationReadFailed;
        for (page.entries) |entry| {
            try io.checkCancel();
            if (state.cursor) |cursor| if (entry.seq <= cursor) return error.DeviationReadFailed;
            state.cursor = entry.seq;
            const payload = std.json.parseFromSliceLeaky(Payload, scratch, entry.payload_json, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => continue,
            };
            const key = crypto.parseDigest(payload.stepKeyDigest) catch continue;
            if (@abs(payload.attempt) > (1 << 53) - 1) continue;
            const owned: Payload = .{
                .stepKeyDigest = try arena.dupe(u8, payload.stepKeyDigest),
                .attempt = payload.attempt,
                .paths = try cloneNames(arena, payload.paths),
                .diffIdentity = try arena.dupe(u8, payload.diffIdentity),
            };
            if (state.dispatched.get(key)) |candidates| {
                const selected = try firstBuilt(runtime, candidates.items);
                try state.attribute(arena, selected, owned);
            } else {
                const slot = try state.unkeyed.getOrPut(arena, key);
                if (!slot.found_existing) slot.value_ptr.* = .empty;
                try slot.value_ptr.append(arena, owned);
            }
        }
        return page.has_more;
    }

    fn attribute(state: *State, arena: Allocator, node: usize, payload: Payload) Error!void {
        const ordered = try arena.dupe([]const u8, payload.paths);
        defer arena.free(ordered);
        std.mem.sortUnstable([]const u8, ordered, {}, earlier);
        var unique: usize = 0;
        for (ordered) |path| {
            if (unique != 0 and std.mem.eql(u8, ordered[unique - 1], path)) continue;
            ordered[unique] = path;
            unique += 1;
        }
        const signature = try std.json.Stringify.valueAlloc(arena, ordered[0..unique], .{});
        try state.signatures.put(arena, node, signature);
        try state.pending.append(arena, .{ .node = node, .payload = payload, .signature = signature });
    }

    pub fn indexWriters(state: *State, arena: Allocator, nodes: []const plan.PlanNode) Allocator.Error!void {
        for (nodes) |node| {
            for (node.effects.writes) |declaration| {
                var singleton: [1]plan.file_set.Entry = undefined;
                for (declaration.expand(&singleton)) |entry| {
                    if (entry == .path) try state.indexPath(arena, entry.path, node.id);
                }
            }
            for (node.effects.removes orelse &.{}) |path| try state.indexPath(arena, path, node.id);
        }
    }

    fn indexPath(state: *State, arena: Allocator, path: []const u8, id: []const u8) Allocator.Error!void {
        if (state.writers.contains(path)) return;
        try state.writers.put(arena, try arena.dupe(u8, path), try arena.dupe(u8, id));
    }

    pub fn deviation(state: *const State, arena: Allocator, io: Io, runtime: *const graph.Graph, compiled: plan.Plan, index: usize) Error!reconcile.Deviation {
        const evidence = state.pending.items[index];
        const node = runtime.nodeAt(evidence.node) orelse return error.DeviationReadFailed;
        var peers: std.ArrayList([]const u8) = .empty;
        var declarations: std.StringHashMapUnmanaged([]const u8) = .empty;
        for (state.signatures.keys(), state.signatures.values()) |other, signature| {
            if (other == evidence.node or !std.mem.eql(u8, signature, evidence.signature)) continue;
            const peer = runtime.nodeAt(other) orelse return error.DeviationReadFailed;
            try peers.append(arena, peer.id);
        }
        for (evidence.payload.paths) |path| {
            try io.checkCancel();
            if (declarations.contains(path)) continue;
            const writer = state.writers.get(path) orelse (try overlappingWriter(arena, io, compiled, path)) orelse continue;
            try declarations.put(arena, path, writer);
        }
        return .{
            .node_id = node.id,
            .key_digest = evidence.payload.stepKeyDigest,
            .attempt = evidence.payload.attempt,
            .paths = evidence.payload.paths,
            .diff_identity = evidence.payload.diffIdentity,
            .declared_by = declarations,
            .also_deviated_by = peers.items,
        };
    }
};

fn overlappingWriter(arena: Allocator, io: Io, compiled: plan.Plan, path: []const u8) Error!?[]const u8 {
    if (!plan.file_set.workspaceRelative(path)) return null;
    for (compiled.nodes) |node| {
        try io.checkCancel();
        for (node.effects.writes) |declaration| {
            var singleton: [1]plan.file_set.Entry = undefined;
            for (declaration.expand(&singleton)) |entry| {
                const overlaps = observed.overlapsPath(arena, entry, path) catch |err| return overlapError(err);
                if (overlaps) return node.id;
            }
        }
        for (node.effects.removes orelse &.{}) |removed| {
            const overlaps = observed.overlapsPath(arena, .{ .path = removed }, path) catch |err| return overlapError(err);
            if (overlaps) return node.id;
        }
    }
    return null;
}

fn overlapError(err: observed.Error) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidText => error.DeviationReadFailed,
    };
}

fn firstBuilt(runtime: *const graph.Graph, nodes: []const usize) Error!usize {
    for (nodes) |index| {
        const node = runtime.nodeAt(index) orelse return error.DeviationReadFailed;
        const state = runtime.state(node.id) orelse return error.DeviationReadFailed;
        if (state.status == .settled and state.outcome == .built) return index;
    }
    return if (nodes.len == 0) error.DeviationReadFailed else nodes[0];
}

fn cloneNames(arena: Allocator, names: []const []const u8) Allocator.Error![]const []const u8 {
    const result = try arena.alloc([]const u8, names.len);
    for (names, result) |name, *copy| copy.* = try arena.dupe(u8, name);
    return result;
}

fn earlier(_: void, left: []const u8, right: []const u8) bool {
    return canonical.utf16LessThan(left, right);
}

test "history holds a prior deviation until its attempt is keyed and correlates distinct page orders" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    const arena = memory.allocator();
    var compiled = try plan.compile(allocator, .standard, .{
        .plan_id = "deviations",
        .flow = "fixture",
        .nodes = &.{
            .{ .id = "known", .material = .{ .body = .null } },
            .{ .id = "later", .material = .{ .body = .null } },
        },
    });
    defer compiled.deinit();
    var runtime = graph.Graph.init(allocator);
    defer runtime.deinit();
    try runtime.append(io, compiled.nodes, &.{});
    try runtime.start("known");
    try runtime.stage("known", .clean);

    const Log = struct {
        known: Digest,
        later: Digest,
        reads: usize = 0,

        fn read(ctx: ?*anyopaque, scratch: Allocator, _: Io, _: []const u8, after: ?u64) Error!Page {
            const log: *@This() = @ptrCast(@alignCast(ctx orelse return error.DeviationReadFailed));
            const count = log.reads;
            log.reads += 1;
            if ((count == 0 and after != null) or (count == 1 and after != 3) or count > 1) return error.DeviationReadFailed;
            const body = try std.json.Stringify.valueAlloc(scratch, .{
                .stepKeyDigest = if (count == 0) &log.later else &log.known,
                .attempt = @as(i54, 1),
                .paths = if (count == 0) [_][]const u8{ "z", "a", "z" } else [_][]const u8{ "a", "z", "a" },
                .diffIdentity = "same",
            }, .{});
            return .{
                .entries = try scratch.dupe(Entry, &.{.{ .seq = if (count == 0) 3 else 8, .payload_json = body }}),
                .has_more = count == 0,
            };
        }
    };
    const known: keys.StoredKey = .{ .hash = @splat('1') };
    const later: keys.StoredKey = .{ .hash = @splat('2') };
    const digest: crypto.Digest = .standard;
    var journal: Log = .{ .known = try digest.digest(&known.text()), .later = try digest.digest(&later.text()) };
    const reader: Reader = .{ .context = &journal, .read = Log.read };
    var state: State = .{};
    try state.register(arena, digest, 0, known);
    try std.testing.expect(try state.readPage(reader, allocator, arena, io, "run", &runtime));
    try std.testing.expectEqual(@as(usize, 1), state.unkeyed.count());
    try std.testing.expectEqual(@as(usize, 0), state.pending.items.len);
    try std.testing.expect(!try state.readPage(reader, allocator, arena, io, "run", &runtime));
    try state.register(arena, digest, 1, later);
    try std.testing.expectEqual(@as(usize, 0), state.unkeyed.count());
    try std.testing.expectEqual(@as(usize, 2), state.pending.items.len);
    const first = try state.deviation(arena, io, &runtime, compiled, 0);
    const second = try state.deviation(arena, io, &runtime, compiled, 1);
    try std.testing.expectEqualStrings("known", first.node_id);
    try std.testing.expectEqualStrings("later", first.also_deviated_by[0]);
    try std.testing.expectEqualStrings("known", second.also_deviated_by[0]);
}
