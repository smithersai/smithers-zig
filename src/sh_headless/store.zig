//! Read-only adapter for the pinned local application.sqlite projections.
const std = @import("std");
const database = @import("../database.zig");
const protocol = @import("protocol.zig");
const receipt = @import("receipt.zig");

const Allocator = protocol.Allocator;
const Error = protocol.StoreError;
pub const Usage = struct { forksToday: u64 = 0, computeMinutesToday: u64 = 0 };
pub const Store = struct {
    context: *const anyopaque,
    probe: *const fn (*const anyopaque, std.Io) Error!void,
    sandbox: *const fn (*const anyopaque, Allocator, std.Io, []const u8) Error!?[]const u8,
    sandboxes: *const fn (*const anyopaque, Allocator, std.Io) Error![]const []const u8,
    changesets: *const fn (*const anyopaque, Allocator, std.Io, []const u8) Error![]const []const u8,
    usage: *const fn (*const anyopaque, std.Io, []const u8, []const u8) Error!Usage,
    stop_receipt: *const fn (*const anyopaque, Allocator, std.Io, []const u8) Error!?[]const u8,
};

/// Borrows the host connection. Only fixed SELECT statements are admitted.
/// A host can supply a SQLite driver opened strictly read-only.
pub const Sql = struct {
    writer: *database.DurableWriter,

    pub fn service(sql: *const Sql) Store {
        return .{ .context = sql, .probe = probe, .sandbox = sandbox, .sandboxes = sandboxes, .changesets = changesets, .usage = usage, .stop_receipt = stopReceipt };
    }

    fn sqlContext(context: *const anyopaque, io: std.Io) Error!*database.DurableWriter {
        try io.checkCancel();
        const sql: *const Sql = @ptrCast(@alignCast(context));
        if (sql.writer.client.dialect != .sqlite) return error.Unavailable;
        return sql.writer;
    }

    fn probe(context: *const anyopaque, io: std.Io) Error!void {
        const writer = try sqlContext(context, io);
        writer.query("SELECT 1 FROM sandboxes LIMIT 1", &.{}, .{ .context = null, .row = checkProbe }) catch |err| return map(err);
    }

    fn checkProbe(_: ?*anyopaque, fields: []const database.Field) database.DatabaseError!void {
        if (fields.len != 1 or fields[0].value != .integer or fields[0].value.integer != 1) return error.Schema;
    }

    fn sandbox(context: *const anyopaque, arena: Allocator, io: std.Io, id: []const u8) Error!?[]const u8 {
        if (!protocol.validId(id)) return error.Corrupt;
        const writer = try sqlContext(context, io);
        const found = try rows(writer, arena, "SELECT json FROM sandboxes WHERE id = ?1", &.{.{ .text = id }}, 1, protocol.maximum_row_bytes);
        return if (found.len == 0) null else found[0];
    }

    fn sandboxes(context: *const anyopaque, arena: Allocator, io: std.Io) Error![]const []const u8 {
        const writer = try sqlContext(context, io);
        return rows(writer, arena, "SELECT json FROM sandboxes ORDER BY updated_at DESC, id ASC LIMIT ?1", &.{.{ .integer = protocol.maximum_rows + 1 }}, protocol.maximum_rows, protocol.maximum_row_bytes);
    }

    fn changesets(context: *const anyopaque, arena: Allocator, io: std.Io, slug: []const u8) Error![]const []const u8 {
        const writer = try sqlContext(context, io);
        return rows(writer, arena, "SELECT json FROM changesets WHERE repo_key = ?1 ORDER BY stack_index ASC, created_at ASC, id ASC LIMIT ?2", &.{
            .{ .text = slug }, .{ .integer = protocol.maximum_rows + 1 },
        }, protocol.maximum_rows, protocol.maximum_row_bytes);
    }

    fn stopReceipt(context: *const anyopaque, arena: Allocator, io: std.Io, operation: []const u8) Error!?[]const u8 {
        const writer = try sqlContext(context, io);
        const key = try receipt.key(arena, operation);
        defer arena.free(key);
        const found = try rows(writer, arena, "SELECT value FROM changeset_flow_journal WHERE key = ?1", &.{.{ .text = key }}, 1, protocol.maximum_receipt_bytes);
        return if (found.len == 0) null else found[0];
    }

    fn usage(context: *const anyopaque, io: std.Io, user: []const u8, day: []const u8) Error!Usage {
        const writer = try sqlContext(context, io);
        const Counters = struct {
            found: bool = false,
            result: Usage = .{},
            fn collect(raw: ?*anyopaque, fields: []const database.Field) database.DatabaseError!void {
                const counter: *@This() = @ptrCast(@alignCast(raw.?));
                if (counter.found or fields.len != 2 or fields[0].value != .integer or fields[1].value != .integer) return error.Schema;
                const forks = std.math.cast(u64, fields[0].value.integer) orelse return error.Schema;
                const minutes = std.math.cast(u64, fields[1].value.integer) orelse return error.Schema;
                if (forks > 9_007_199_254_740_991 or minutes > 9_007_199_254_740_991) return error.Schema;
                counter.found = true;
                counter.result = .{ .forksToday = forks, .computeMinutesToday = minutes };
            }
        };
        var state: Counters = .{};
        writer.query("SELECT forks_today, compute_minutes_today FROM user_usage WHERE user_id = ?1 AND day_key = ?2", &.{ .{ .text = user }, .{ .text = day } }, .{
            .context = &state,
            .row = Counters.collect,
        }) catch |err| return map(err);
        return state.result;
    }
};

fn rows(writer: *database.DurableWriter, arena: Allocator, statement: []const u8, args: []const database.Value, limit: usize, per_row: usize) Error![]const []const u8 {
    var collected: Rows = .{ .allocator = arena, .limit = limit, .per_row = per_row };
    writer.query(statement, args, .{ .context = &collected, .row = Rows.collect }) catch |err| {
        if (collected.exceeded) return error.ResourceLimit;
        return map(err);
    };
    return collected.values.items;
}

const Rows = struct {
    allocator: Allocator,
    limit: usize,
    per_row: usize,
    values: std.ArrayList([]const u8) = .empty,
    bytes: usize = 0,
    exceeded: bool = false,

    fn collect(context: ?*anyopaque, fields: []const database.Field) database.DatabaseError!void {
        const self: *Rows = @ptrCast(@alignCast(context.?));
        if (fields.len != 1 or fields[0].value != .text) return error.Schema;
        const data = fields[0].value.text;
        if (self.values.items.len == self.limit or data.len > self.per_row or data.len > protocol.maximum_read_bytes - self.bytes) {
            self.exceeded = true;
            return error.Schema;
        }
        try self.values.append(self.allocator, try self.allocator.dupe(u8, data));
        self.bytes += data.len;
    }
};

fn map(err: database.DatabaseError) Error {
    return switch (err) {
        error.OutOfMemory, error.Canceled => |host| host,
        error.Schema => error.Corrupt,
        else => error.Unavailable,
    };
}
