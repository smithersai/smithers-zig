//! Offset pages used by Control's non-run listings.
const std = @import("std");
const protocol = @import("protocol.zig");
const json = @import("../rpc/json.zig");
const skill = @import("../core/skill.zig");

pub const Request = struct {
    cursor: ?[]const u8 = null,
    limit: usize = protocol.default_limit,

    pub fn decode(fields: json.Object) error{InvalidPayload}!Request {
        var request: Request = .{ .cursor = try json.optional(fields, "cursor") };
        if (fields.get("limit")) |raw| {
            const size = try json.integer(raw);
            if (size < 1 or size > protocol.max_limit) return error.InvalidPayload;
            request.limit = @intCast(size);
        }
        return request;
    }

    pub fn start(request: Request) error{InvalidCursor}!u64 {
        const raw = request.cursor orelse return 0;
        const value = skill.trimWhitespace(raw);
        if (value.len == 0) return 0;
        if (std.mem.indexOfScalar(u8, value, '_') != null) return error.InvalidCursor;
        if (value.len > 2 and value[0] == '0') {
            const radix: u8 = switch (value[1]) {
                'b', 'B' => 2,
                'o', 'O' => 8,
                'x', 'X' => 16,
                else => 0,
            };
            if (radix != 0) {
                if (value[2] == '+' or value[2] == '-') return error.InvalidCursor;
                const number = std.fmt.parseInt(u64, value[2..], radix) catch return error.InvalidCursor;
                return if (number <= protocol.max_safe_integer) number else error.InvalidCursor;
            }
        }
        if (std.mem.indexOfAny(u8, value, "xXpP") != null) return error.InvalidCursor;
        const number = std.fmt.parseFloat(f64, value) catch return error.InvalidCursor;
        if (!std.math.isFinite(number) or number < 0 or number > protocol.max_safe_integer or @trunc(number) != number)
            return error.InvalidCursor;
        return @intFromFloat(number);
    }

    pub fn next(arena: std.mem.Allocator, after: usize, total: usize) std.mem.Allocator.Error!?[]const u8 {
        if (after >= total) return null;
        return try std.fmt.allocPrint(arena, "{d}", .{after});
    }
};

test "Control offset pages accept numeric input and refuse invalid bounds" {
    for ([_][]const u8{ "17", " 17 ", "\u{feff}17\u{00a0}", "17.0", "17e0", "0x11", "0b10001", "0o21" }) |cursor| {
        try std.testing.expectEqual(@as(u64, 17), try (Request{ .cursor = cursor }).start());
    }
    for ([_][]const u8{ "-1", "1e-1", "9_00", "nan", "1e300", "9007199254740992", "+0x11", "0x+11" }) |cursor| {
        try std.testing.expectError(error.InvalidCursor, (Request{ .cursor = cursor }).start());
    }
}
