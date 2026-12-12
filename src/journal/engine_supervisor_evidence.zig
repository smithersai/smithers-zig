//! Shared committed root admission and durable supervisor sentinels.
const std = @import("std");
const crypto = @import("../crypto.zig");
const journal = @import("model.zig");
const runs = @import("../run_store.zig");
const bridge = @import("engine_projection.zig");
const fields = @import("action_fact_wire.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Error = bridge.Error;
pub const started_event = "control.engine.projection-started";
pub const settled_event = "control.engine.projection-settled";
const marker_page_size = 256;
pub const max_marker_pages = 256;
pub const Hash = [64]u8;

pub const ControlRoot = struct { run_id: []const u8, plan_id: ?[]const u8 };

/// Reads the host's authorized, committed Control summary for exactly one ID.
pub const ControlCatalog = struct {
    context: ?*const anyopaque,
    find: *const fn (?*const anyopaque, Allocator, Io, []const u8) Error!?ControlRoot,
};

pub const NativeRoot = struct {
    run_id: []const u8,
    plan_id: []const u8,
    generation: bridge.Generation,
    status: runs.RunStatus,
    tail: ?journal.Seq,
    has_parent: bool,
    has_descendants: bool,
    has_lineage: bool,

    pub fn isLeaf(root: NativeRoot) bool {
        return !root.has_descendants and !root.has_lineage;
    }

    pub fn atTerminalCutoff(root: NativeRoot, cutoff: bridge.Cutoff) bool {
        return runs.terminal(root.status) and root.generation.eql(cutoff.generation) and root.tail == cutoff.through;
    }

    pub fn sameTerminal(expected: NativeRoot, actual: NativeRoot) bool {
        return expected.status == actual.status and same(expected.plan_id, actual.plan_id) and
            actual.atTerminalCutoff(.{ .generation = expected.generation, .through = expected.tail });
    }
};

/// One committed native snapshot establishes wrapper identity, generation, and
/// root membership together. Its source represents the same engine store.
pub const NativeCatalog = struct {
    context: ?*const anyopaque,
    find: *const fn (?*const anyopaque, Allocator, Io, []const u8) Error!?NativeRoot,
};

pub const Root = struct {
    run_id: []const u8,
    custody: bridge.RootAuthority,
    control: ControlCatalog,
    native: NativeCatalog,

    pub const Probe = union(enum) { control_missing, native_missing, ready: NativeRoot };

    pub fn probe(root: Root, arena: Allocator, io: Io) Error!Probe {
        const id = root.run_id;
        try io.checkCancel();
        if (!try root.custody.verify(root.custody.context, arena, io, .{ .control_run_id = id, .execution_id = id }))
            return error.FenceLost;
        const control = (try root.control.find(root.control.context, arena, io, id)) orelse return .control_missing;
        if (!same(id, control.run_id)) return error.DecodeFailed;
        const native = (try root.native.find(root.native.context, arena, io, id)) orelse return .native_missing;
        const plan = control.plan_id orelse return error.DecodeFailed;
        _ = journal.identifierLength(plan) catch return error.DecodeFailed;
        if (!same(id, native.run_id) or native.has_parent or !same(plan, native.plan_id))
            return error.DecodeFailed;
        try native.generation.validate();
        if (native.tail) |tail| if (tail > journal.max_sequence) return error.DecodeFailed;
        return .{ .ready = native };
    }
};

pub const Marker = struct {
    run_id: []const u8,
    generation: bridge.Generation,
    kind: enum { started, settled },
    graph_digest: ?Hash = null,

    fn event(marker: Marker) []const u8 {
        return switch (marker.kind) {
            .started => started_event,
            .settled => settled_event,
        };
    }

    fn producer(marker: Marker, arena: Allocator, digest: crypto.Digest) Error![]const u8 {
        const bytes = if (marker.graph_digest) |graph_digest|
            try std.json.Stringify.valueAlloc(arena, .{ marker.run_id, marker.generation.value, marker.event(), @as([]const u8, &graph_digest) }, .{})
        else
            try std.json.Stringify.valueAlloc(arena, .{ marker.run_id, marker.generation.value, marker.event() }, .{});
        defer arena.free(bytes);
        const hash = digest.digest(bytes) catch return error.SinkFailed;
        return std.fmt.allocPrint(arena, "engine-observation:{s}", .{&hash});
    }

    fn input(marker: Marker, arena: Allocator, digest: crypto.Digest) Error!journal.Input {
        const source = try marker.producer(arena, digest);
        var payload = try fields.record(arena, &.{
            .{ "version", fields.natural(1) },
            .{ "executionId", fields.text(marker.run_id) },
            .{ "generation", fields.natural(marker.generation.value) },
        });
        if (marker.graph_digest) |graph_digest| {
            if (marker.kind != .settled) return error.InvalidEvent;
            try payload.object.put(arena, "graphDigest", fields.text(try arena.dupe(u8, &graph_digest)));
        }
        return .{ .run_id = marker.run_id, .source_id = source, .source_seq = 0, .event_type = marker.event(), .payload = payload };
    }

    fn matches(marker: Marker, allocator: Allocator, expected: []const u8, entry: journal.Entry) Error!bool {
        if (entry.source_seq != 0 or !same(entry.source_id, expected)) return false;
        const Legacy = struct { version: u32, executionId: []const u8, generation: u53 };
        if (entry.payload_json.len > 4096) return false;
        if (marker.graph_digest) |graph_digest| {
            const Extended = struct { version: u32, executionId: []const u8, generation: u53, graphDigest: []const u8 };
            const decoded = (try parseMarker(Extended, allocator, entry.payload_json)) orelse return false;
            defer decoded.deinit();
            const seen = decoded.value;
            return seen.version == 1 and seen.generation == marker.generation.value and
                same(marker.run_id, seen.executionId) and same(&graph_digest, seen.graphDigest);
        }
        const decoded = (try parseMarker(Legacy, allocator, entry.payload_json)) orelse return false;
        defer decoded.deinit();
        const seen = decoded.value;
        return seen.version == 1 and seen.generation == marker.generation.value and same(marker.run_id, seen.executionId);
    }
};

pub const Scan = union(enum) { found: journal.Seq, absent, limited };
pub const Cursor = struct {
    generation: bridge.Generation,
    graph_digest: ?Hash,
    after: journal.Seq,
};

pub const Store = struct {
    history: bridge.Source,
    destination: bridge.Destination,
    digest: crypto.Digest,

    pub fn mark(store: Store, allocator: Allocator, io: Io, marker: Marker) Error!journal.Seq {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const request = try marker.input(arena.allocator(), store.digest);
        const receipt = try store.destination.append(store.destination.context, allocator, io, request);
        const coordinates = switch (receipt) {
            .accepted => |result| result,
            .duplicate => |prior| duplicate: {
                if (prior.status != .committed) return error.ProjectionFailed;
                break :duplicate journal.Accepted{ .seq = prior.seq, .source_seq = prior.source_seq };
            },
        };
        if (coordinates.source_seq != 0 or coordinates.seq > journal.max_sequence) return error.ProjectionFailed;
        return coordinates.seq;
    }

    pub fn scan(store: Store, allocator: Allocator, io: Io, marker: Marker, budget: usize, cursor: *?Cursor) Error!Scan {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const producer = try marker.producer(arena.allocator(), store.digest);
        var after: ?journal.Seq = if (cursor.*) |saved|
            if (saved.generation.eql(marker.generation) and equalHash(saved.graph_digest, marker.graph_digest)) saved.after else null
        else
            null;
        cursor.* = null;
        for (0..budget) |_| {
            try io.checkCancel();
            var page_result = try store.page(allocator, io, marker, after, marker_page_size);
            defer page_result.deinit();
            if (page_result.entries.len > marker_page_size or (page_result.has_more and page_result.entries.len == 0)) return error.DecodeFailed;
            for (page_result.entries) |entry| {
                if (!same(entry.run_id, marker.run_id) or !same(entry.event_type, marker.event()) or
                    entry.seq > journal.max_sequence or (after != null and entry.seq <= after.?)) return error.DecodeFailed;
                after = entry.seq;
                if (try marker.matches(allocator, producer, entry)) return .{ .found = entry.seq };
            }
            if (!page_result.has_more) return .absent;
        }
        cursor.* = .{ .generation = marker.generation, .graph_digest = marker.graph_digest, .after = after orelse return error.DecodeFailed };
        return .limited;
    }

    pub fn readExact(store: Store, allocator: Allocator, io: Io, marker: Marker, sequence: journal.Seq) Error!bool {
        if (sequence > journal.max_sequence) return error.DecodeFailed;
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const producer = try marker.producer(arena.allocator(), store.digest);
        var page_result = try store.page(allocator, io, marker, if (sequence == 0) null else sequence - 1, 1);
        defer page_result.deinit();
        if (page_result.entries.len > 1 or (page_result.has_more and page_result.entries.len == 0)) return error.DecodeFailed;
        if (page_result.entries.len == 0) return false;
        const entry = page_result.entries[0];
        if (!same(entry.run_id, marker.run_id) or !same(entry.event_type, marker.event()) or entry.seq > journal.max_sequence or entry.seq < sequence)
            return error.DecodeFailed;
        return entry.seq == sequence and try marker.matches(allocator, producer, entry);
    }

    fn page(store: Store, allocator: Allocator, io: Io, marker: Marker, after: ?journal.Seq, limit: usize) Error!journal.EntriesPage {
        var detail: journal.ErrorDetail = .{};
        return store.history.entries(store.history.context, allocator, io, .{
            .run_id = marker.run_id,
            .after = after,
            .event_types = &.{marker.event()},
            .limit = limit,
        }, &detail);
    }
};

fn parseMarker(comptime T: type, allocator: Allocator, bytes: []const u8) Error!?std.json.Parsed(T) {
    return std.json.parseFromSlice(T, allocator, bytes, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
}

fn equalHash(left: ?Hash, right: ?Hash) bool {
    const lhs = left orelse return right == null;
    const rhs = right orelse return false;
    return std.crypto.timing_safe.eql(Hash, lhs, rhs);
}

fn same(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
