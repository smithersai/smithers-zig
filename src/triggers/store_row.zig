//! Ownership and validation of rows read inside the SQLite transaction.
const std = @import("std");
const common = @import("common.zig");

pub fn Rows(comptime db: type) type {
    return struct {
        pub fn read(
            comptime n: usize,
            tx: *db.Transaction,
            arena: std.mem.Allocator,
            sql: []const u8,
            args: []const db.Value,
        ) db.DatabaseError!?[n]db.Value {
            var row: One(n) = .{ .arena = arena };
            _ = try tx.execute(sql, args, row.sink());
            return row.values;
        }

        pub fn query(
            comptime n: usize,
            writer: *db.DurableWriter,
            arena: std.mem.Allocator,
            sql: []const u8,
            args: []const db.Value,
        ) db.DatabaseError!?[n]db.Value {
            var row: One(n) = .{ .arena = arena };
            try writer.query(sql, args, row.sink());
            return row.values;
        }

        pub fn int(field: db.Value) db.DatabaseError!i64 {
            return if (field == .integer) field.integer else error.Schema;
        }

        pub fn revision(field: db.Value) db.DatabaseError!u64 {
            const number = try int(field);
            if (number < 1 or number > common.max_safe_integer) return error.Schema;
            return @intCast(number);
        }

        pub fn boolean(field: db.Value) db.DatabaseError!bool {
            return switch (try int(field)) {
                0 => false,
                1 => true,
                else => error.Schema,
            };
        }

        pub fn time(field: db.Value) db.DatabaseError!?i64 {
            if (field == .null) return null;
            const value = try int(field);
            return if (common.validDate(value)) value else error.Schema;
        }

        pub fn string(field: db.Value) db.DatabaseError![]const u8 {
            if (field != .text or !std.unicode.utf8ValidateSlice(field.text)) return error.Schema;
            return field.text;
        }

        pub fn optionalText(field: db.Value) db.DatabaseError!?[]const u8 {
            if (field == .null) return null;
            return try string(field);
        }

        pub fn text(value: ?[]const u8) db.Value {
            return if (value) |str| .{ .text = str } else .null;
        }

        pub fn instant(value: ?i64) db.Value {
            return if (value) |number| .{ .integer = number } else .null;
        }

        pub fn detach(comptime n: usize, arena: std.mem.Allocator, fields: []const db.Field) db.DatabaseError![n]db.Value {
            if (fields.len != n) return error.Schema;
            var detached: [n]db.Value = undefined;
            for (fields, &detached) |field, *item| item.* = switch (field.value) {
                .text => |bytes| .{ .text = try arena.dupe(u8, bytes) },
                .blob => |bytes| .{ .blob = try arena.dupe(u8, bytes) },
                else => field.value,
            };
            return detached;
        }

        fn One(comptime n: usize) type {
            return struct {
                arena: std.mem.Allocator,
                values: ?[n]db.Value = null,
                const Self = @This();

                fn sink(self: *Self) db.RowSink {
                    return .{ .context = self, .row = visit };
                }

                fn visit(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
                    const self: *Self = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
                    if (self.values != null) return error.Schema;
                    self.values = try detach(n, self.arena, fields);
                }
            };
        }
    };
}
