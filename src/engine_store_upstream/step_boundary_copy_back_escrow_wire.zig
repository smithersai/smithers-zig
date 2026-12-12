//! Bounded recovery capsule framing. The result payload is stored verbatim.
const std = @import("std");
const rpc = @import("../rpc/json.zig");
const tree = @import("step_boundary_tree.zig");
const snapshot = @import("step_boundary_tree_snapshot.zig");
const receipt = @import("step_boundary_tree_receipt.zig");
const boundary = @import("action_boundary.zig");
const keys = @import("../keys.zig");
const attempt = @import("action_attempt.zig");

const Allocator = std.mem.Allocator;
const Stamp = receipt.commitments.Stamp;
const magic = "SMCBREC1";
const header = magic.len + 8;
const absent = std.math.maxInt(u32);
const max_metadata = 32 * 1024 * 1024;
const max_result = attempt.cause.max_bytes;
pub const max_bytes = header + max_metadata + max_result;
pub const Error = Allocator.Error || error{ InvalidRecoveryCapsule, RecoveryCapsuleLimit };

pub const Placement = struct {
    profile: []const u8,
    script_digest: Stamp,
    environment: keys.StoredKey,
};

pub const View = struct {
    root: snapshot.Identity,
    scope: tree.Scope,
    phase: snapshot.Phase,
    entries: []const snapshot.Entry,

    pub fn from(captured: tree.Snapshot) View {
        return .{ .root = captured.root, .scope = captured.scope, .phase = captured.phase, .entries = captured.entries };
    }

    fn borrowed(view: View, allocator: Allocator) tree.Snapshot {
        return .{ .arena = .init(allocator), .root = view.root, .scope = view.scope, .phase = view.phase, .entries = view.entries };
    }
};

pub const Metadata = struct {
    ticket: Stamp,
    source: []const u8,
    placement: Placement,
    mediation_ref: []const u8,
    request: boundary.Request,
    prepared: boundary.Prepared,
    destination: snapshot.Identity,
    before: View,
    after: View,
    trace: tree.Transcript,
    captured: boundary.Evidence,
};

pub const Owned = struct {
    cell: *Cell,

    pub fn input(value: Owned) receipt.Input {
        const cell = value.cell;
        return .{
            .request = cell.metadata.request,
            .prepared = cell.metadata.prepared,
            .before = &cell.before,
            .after = &cell.after,
            .trace = cell.metadata.trace,
            .destination = cell.metadata.destination,
            .captured = cell.metadata.captured,
            .result_json = cell.result_json,
        };
    }

    pub fn metadata(value: Owned) *const Metadata {
        return &value.cell.metadata;
    }

    pub fn deinit(value: *Owned) void {
        const cell = value.cell;
        const allocator = cell.storage.child_allocator;
        cell.before.deinit();
        cell.after.deinit();
        cell.storage.deinit();
        allocator.destroy(cell);
        value.* = undefined;
    }
};

const Cell = struct {
    storage: std.heap.ArenaAllocator,
    metadata: Metadata,
    before: tree.Snapshot,
    after: tree.Snapshot,
    result_json: ?[]const u8,
};

pub fn encode(allocator: Allocator, metadata: Metadata, result_json: ?[]const u8) Error![]u8 {
    const size_result = if (result_json) |bytes| bytes.len else 0;
    if (size_result > max_result) return error.RecoveryCapsuleLimit;
    var buffer: [4096]u8 = undefined;
    var counter: std.Io.Writer.Discarding = .init(&buffer);
    std.json.Stringify.value(metadata, .{}, &counter.writer) catch return error.InvalidRecoveryCapsule;
    const count = counter.fullCount();
    if (count == 0 or count > max_metadata) return error.RecoveryCapsuleLimit;
    const metadata_size: usize = @intCast(count);
    const bytes = try allocator.alloc(u8, header + metadata_size + size_result);
    errdefer allocator.free(bytes);
    @memcpy(bytes[0..magic.len], magic);
    std.mem.writeInt(u32, bytes[magic.len..][0..4], @intCast(metadata_size), .little);
    std.mem.writeInt(u32, bytes[magic.len + 4 ..][0..4], if (result_json == null) absent else @intCast(size_result), .little);
    var output: std.Io.Writer = .fixed(bytes[header..][0..metadata_size]);
    std.json.Stringify.value(metadata, .{}, &output) catch return error.InvalidRecoveryCapsule;
    if (output.buffered().len != metadata_size) return error.InvalidRecoveryCapsule;
    if (result_json) |result| @memcpy(bytes[header + metadata_size ..], result);
    return bytes;
}

pub fn decode(allocator: Allocator, bytes: []const u8) Error!Owned {
    if (bytes.len > max_bytes) return error.RecoveryCapsuleLimit;
    if (bytes.len < header or !std.mem.eql(u8, bytes[0..magic.len], magic)) return error.InvalidRecoveryCapsule;
    const metadata_size = std.mem.readInt(u32, bytes[magic.len..][0..4], .little);
    const raw_size = std.mem.readInt(u32, bytes[magic.len + 4 ..][0..4], .little);
    const result_size: usize = if (raw_size == absent) 0 else raw_size;
    if (metadata_size == 0 or metadata_size > max_metadata or result_size > max_result or
        metadata_size > bytes.len - header or result_size != bytes.len - header - metadata_size)
        return error.InvalidRecoveryCapsule;
    const payload = bytes[header..][0..metadata_size];
    const root = try allocator.create(Cell);
    errdefer allocator.destroy(root);
    root.storage = .init(allocator);
    errdefer root.storage.deinit();
    const arena = root.storage.allocator();
    try validateMetadataJson(arena, payload);
    root.metadata = std.json.parseFromSliceLeaky(Metadata, arena, payload, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidRecoveryCapsule,
    };
    root.result_json = if (raw_size == absent) null else try arena.dupe(u8, bytes[header + metadata_size ..]);
    root.before = root.metadata.before.borrowed(allocator);
    root.after = root.metadata.after.borrowed(allocator);
    return .{ .cell = root };
}

fn validateMetadataJson(allocator: Allocator, value: []const u8) Error!void {
    rpc.preflight(allocator, value, .{ .max_frame = max_metadata, .max_depth = 128, .max_tokens = 4_000_000 }) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.ResourceLimit => error.RecoveryCapsuleLimit,
        else => error.InvalidRecoveryCapsule,
    };
}
