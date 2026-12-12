//! PostgreSQL parameter and row conversion for the native SQL Value union.
const std = @import("std");
const database = @import("../database.zig");
const native = @import("api.zig");
const Allocator = std.mem.Allocator;
const Error = database.DatabaseError;

pub const maximum_sql_bytes = 1024 * 1024;
const maximum_parameters = 4096;
const maximum_value_bytes = 16 * 1024 * 1024;
const maximum_parameter_bytes = 32 * 1024 * 1024;
const maximum_columns = 4096;
const bytea = 17;
const max_safe_integer = 9_007_199_254_740_991;

pub const Bindings = struct {
    sql: [:0]const u8,
    types: []const u32,
    values: []const ?[*]const u8,
    lengths: []const c_int,
    formats: []const c_int,

    pub fn make(arena: Allocator, sql: []const u8, args: []const database.Value) Error!Bindings {
        if (sql.len == 0 or sql.len > maximum_sql_bytes or args.len > maximum_parameters or !validText(sql)) return error.InvalidStatement;
        const types = try arena.alloc(u32, args.len);
        const values = try arena.alloc(?[*]const u8, args.len);
        const lengths = try arena.alloc(c_int, args.len);
        const formats = try arena.alloc(c_int, args.len);
        var total: usize = 0;
        for (args, types, values, lengths, formats) |arg, *oid, *value, *length, *format| {
            oid.* = 0;
            length.* = 0;
            format.* = 0;
            value.* = switch (arg) {
                .null => null,
                .integer => |item| (try std.fmt.allocPrintSentinel(arena, "{d}", .{item}, 0)).ptr,
                .real => |item| (try std.fmt.allocPrintSentinel(arena, "{d}", .{item}, 0)).ptr,
                .text => |item| block: {
                    try account(&total, item.len);
                    if (!validText(item)) return error.InvalidStatement;
                    break :block (try arena.dupeSentinel(u8, item, 0)).ptr;
                },
                .blob => |item| block: {
                    try account(&total, item.len);
                    oid.* = bytea;
                    format.* = 1;
                    length.* = @intCast(item.len);
                    break :block if (item.len == 0) @as([]const u8, "").ptr else item.ptr;
                },
            };
        }
        return .{
            .sql = try arena.dupeSentinel(u8, sql, 0),
            .types = types,
            .values = values,
            .lengths = lengths,
            .formats = formats,
        };
    }
};

fn account(total: *usize, bytes: usize) Error!void {
    if (bytes > maximum_value_bytes or bytes > maximum_parameter_bytes - total.*) return error.InvalidStatement;
    total.* += bytes;
}

pub fn validText(text: []const u8) bool {
    return std.mem.indexOfScalar(u8, text, 0) == null and std.unicode.utf8ValidateSlice(text);
}

pub fn oneRow(api: *const native.Api, result: *const native.Result, allocator: Allocator, sink: database.RowSink) Error!void {
    const fields = api.PQnfields(result);
    if (fields < 0 or fields > maximum_columns or api.PQntuples(result) != 1) return error.UnknownDatabaseFailure;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const row = try arena.alloc(database.Field, @intCast(fields));
    for (row, 0..) |*field, i| {
        const index: c_int = @intCast(i);
        const name = api.PQfname(result, index) orelse return error.UnknownDatabaseFailure;
        const value = if (api.PQgetisnull(result, 0, index) != 0) database.Value.null else value: {
            const length = api.PQgetlength(result, 0, index);
            if (length < 0 or length > maximum_value_bytes) return error.UnknownDatabaseFailure;
            const bytes = api.PQgetvalue(result, 0, index) orelse return error.UnknownDatabaseFailure;
            break :value try decode(arena, api.PQftype(result, index), bytes[0..@intCast(length)]);
        };
        field.* = .{ .name = std.mem.span(name), .value = value };
    }
    try sink.row(sink.context, row);
}

fn decode(arena: Allocator, oid: u32, bytes: []const u8) Error!database.Value {
    switch (oid) {
        16 => {
            if (std.mem.eql(u8, bytes, "t")) return .{ .integer = 1 };
            if (std.mem.eql(u8, bytes, "f")) return .{ .integer = 0 };
            return error.UnknownDatabaseFailure;
        },
        bytea => {
            if (bytes.len < 2 or bytes.len % 2 != 0 or !std.mem.startsWith(u8, bytes, "\\x")) return error.UnknownDatabaseFailure;
            const decoded = try arena.alloc(u8, (bytes.len - 2) / 2);
            _ = std.fmt.hexToBytes(decoded, bytes[2..]) catch return error.UnknownDatabaseFailure;
            return .{ .blob = decoded };
        },
        20, 21, 23 => {
            const parsed = std.fmt.parseInt(i64, bytes, 10) catch return error.UnknownDatabaseFailure;
            if (@abs(parsed) > max_safe_integer) return error.UnknownDatabaseFailure;
            return .{ .integer = parsed };
        },
        700, 701, 1700 => {
            const parsed = std.fmt.parseFloat(f64, bytes) catch return error.UnknownDatabaseFailure;
            if (oid == 1700) {
                if (!std.math.isFinite(parsed) or @abs(parsed) > max_safe_integer) return error.UnknownDatabaseFailure;
                if (@trunc(parsed) == parsed) return .{ .integer = @intFromFloat(parsed) };
            }
            return .{ .real = parsed };
        },
        else => return .{ .text = bytes },
    }
}
