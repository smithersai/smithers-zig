//! SQL predicate for writes owned by one live action attempt.
const std = @import("std");
const context = @import("../action_context.zig");
const crypto = @import("../crypto.zig");
const db = @import("../database.zig");
const model = @import("model.zig");

const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;

pub const Error = Allocator.Error || error{ InvalidAttemptFence, InvalidSchemaName, InvalidParameterIndex };

pub const Options = struct {
    schema: ?[]const u8 = null,
    first_parameter: usize = 1,
    in_progress_states: []const []const u8 = &.{"running"},
};

pub const Predicate = struct {
    arena: std.heap.ArenaAllocator,
    sql: []const u8,
    arguments: []const db.Value,

    pub fn deinit(predicate: *Predicate) void {
        predicate.arena.deinit();
        predicate.* = undefined;
    }
};

/// Append the SQL to a trusted UPDATE or DELETE and append the values at the
/// requested parameter offset. PostgreSQL holds both rows with FOR SHARE.
pub fn owned(allocator: Allocator, dialect: db.Dialect, fence: context.Fence, options: Options) Error!Predicate {
    if (!model.identifier(fence.run_id) or !model.validOwner(fence.owner) or fence.attempt == 0)
        return error.InvalidAttemptFence;
    _ = crypto.parseDigest(&fence.step_key_digest) catch return error.InvalidAttemptFence;
    if (options.schema) |schema| {
        if (schema.len == 0 or !std.unicode.utf8ValidateSlice(schema) or std.mem.findScalar(u8, schema, 0) != null or
            (dialect == .postgres and schema.len > 63)) return error.InvalidSchemaName;
    }
    const states = options.in_progress_states;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    if (states.len == 0) return .{ .arena = arena, .sql = "0=1", .arguments = &.{} };
    const first = options.first_parameter;
    const count = std.math.add(usize, 6, states.len) catch return error.InvalidParameterIndex;
    if (first == 0 or first > std.math.maxInt(usize) - (count - 1)) return error.InvalidParameterIndex;
    const scratch = arena.allocator();
    const arguments = try scratch.alloc(db.Value, count);
    arguments[0..6].* = .{
        .{ .text = try scratch.dupe(u8, fence.run_id) },
        .{ .text = try scratch.dupe(u8, fence.owner.host_id) },
        .{ .integer = @intCast(fence.owner.pid) },
        .{ .text = try scratch.dupe(u8, fence.owner.nonce) },
        .{ .text = try scratch.dupe(u8, &fence.step_key_digest) },
        .{ .integer = fence.attempt },
    };
    for (states, arguments[6..]) |state, *slot| {
        if (!std.unicode.utf8ValidateSlice(state) or std.mem.findScalar(u8, state, 0) != null)
            return error.InvalidAttemptFence;
        slot.* = .{ .text = try scratch.dupe(u8, state) };
    }
    var output: Writer.Allocating = .init(scratch);
    defer output.deinit();
    emit(&output.writer, dialect, options.schema, first, states.len) catch return error.OutOfMemory;
    const sql = try output.toOwnedSlice();
    return .{ .arena = arena, .sql = sql, .arguments = arguments };
}

fn emit(writer: *Writer, dialect: db.Dialect, schema: ?[]const u8, first: usize, states: usize) Writer.Error!void {
    const sigil: u8 = if (dialect == .sqlite) '?' else '$';
    try writer.writeAll("EXISTS (SELECT 1 FROM ");
    try table(writer, schema, "flows_runs");
    try writer.writeAll(" AS fence_run JOIN ");
    try table(writer, schema, "flows_attempts");
    try writer.writeAll(" AS fence_attempt ON fence_attempt.run_id=fence_run.run_id WHERE fence_run.status='running'");
    const fields = [_][]const u8{
        "fence_run.run_id",
        "fence_run.owner_host_id",
        "fence_run.owner_pid",
        "fence_run.owner_nonce",
        "fence_attempt.step_key_digest",
        "fence_attempt.attempt",
    };
    for (fields, 0..) |field, i| try writer.print(" AND {s}={c}{d}", .{ field, sigil, first + i });
    try writer.writeAll(" AND fence_attempt.state IN (");
    for (0..states) |i| {
        if (i != 0) try writer.writeByte(',');
        try writer.print("{c}{d}", .{ sigil, first + fields.len + i });
    }
    try writer.writeByte(')');
    if (dialect == .postgres) try writer.writeAll(" FOR SHARE");
    try writer.writeByte(')');
}

fn table(writer: *Writer, schema: ?[]const u8, name: []const u8) Writer.Error!void {
    if (schema) |part| {
        try writer.writeByte('"');
        for (part) |byte| {
            if (byte == '"') try writer.writeByte('"');
            try writer.writeByte(byte);
        }
        try writer.writeAll("\".");
    }
    try writer.writeAll(name);
}
