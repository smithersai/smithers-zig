//! Shared SQLite cursors and bounded JSON reads for Control mutations.
const std = @import("std");
const database = @import("../database.zig");
const engine_store = @import("../engine_store_sql.zig");
const runs = @import("../run_store.zig");
const json = @import("../rpc/json.zig");
const protocol = @import("protocol.zig");

const Allocator = std.mem.Allocator;
const SqlError = database.DatabaseError;
pub const max_bytes = 4 * 1024 * 1024;

pub fn nextSequence(tx: *database.Transaction, name: []const u8) SqlError!u64 {
    var sequence: Sequence = .{};
    _ = try tx.execute(
        "INSERT INTO control_sequences(name,value) VALUES(?1,1) " ++
            "ON CONFLICT(name) DO UPDATE SET value=value+1 WHERE value>=0 AND value<9007199254740991 RETURNING value",
        &.{.{ .text = name }},
        .{ .context = &sequence, .row = Sequence.read },
    );
    return sequence.value orelse error.Constraint;
}

const Sequence = struct {
    value: ?u64 = null,

    fn read(context: ?*anyopaque, fields: []const database.Field) SqlError!void {
        const state: *Sequence = @ptrCast(@alignCast(context orelse return error.Schema));
        if (state.value != null or fields.len != 1 or fields[0].value != .integer) return error.Schema;
        const value = fields[0].value.integer;
        if (value < 1 or value > protocol.max_safe_integer) return error.Schema;
        state.value = @intCast(value);
    }
};

pub fn readTextRow(comptime columns: usize, tx: *database.Transaction, arena: Allocator, statement: []const u8, bind: []const u8) SqlError!?[columns][]const u8 {
    const Reader = struct {
        arena: Allocator,
        value: ?[columns][]const u8 = null,

        fn read(context: ?*anyopaque, fields: []const database.Field) SqlError!void {
            const state: *@This() = @ptrCast(@alignCast(context orelse return error.Schema));
            if (state.value != null or fields.len != columns) return error.Schema;
            var result: [columns][]const u8 = undefined;
            for (fields, &result) |field, *target| {
                if (field.value != .text or field.value.text.len > max_bytes) return error.Schema;
                target.* = try state.arena.dupe(u8, field.value.text);
            }
            state.value = result;
        }
    };
    var state: Reader = .{ .arena = arena };
    _ = try tx.execute(statement, &.{.{ .text = bind }}, .{ .context = &state, .row = Reader.read });
    return state.value;
}

pub fn decode(arena: Allocator, source: []const u8) SqlError!json.Json {
    json.preflight(arena, source, .{ .max_frame = max_bytes, .max_depth = 64, .max_tokens = 250_000 }) catch |err| return sqlError(err);
    return std.json.parseFromSliceLeaky(json.Json, arena, source, .{}) catch |err| return sqlError(err);
}

pub fn sqlError(err: anyerror) SqlError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => error.Schema,
    };
}

pub fn scopedRun(tx: *database.Transaction, arena: Allocator, io: std.Io, configured: runs.RunStore, access: protocol.Access, id: []const u8) SqlError!?runs.Read {
    const backend: engine_store.TransactionStore = .{ .transaction = tx };
    var store = configured;
    store.backend = backend.service();
    store.allocator = arena;
    store.io = io;
    var current = store.get(id) catch |err| switch (err) {
        error.NotFoundRow => return null,
        else => return sqlError(err),
    };
    if (!access.sees_all_runs) {
        const actor = access.principal.actor;
        const launcher: protocol.Launcher = .{ .id = actor.id, .kind = actor.kind };
        if (!launcher.admits(if (current.row().launch) |launch| launch.actor else null)) {
            current.deinit();
            return null;
        }
    }
    return current;
}
