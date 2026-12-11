//! Explicit wall-clock offsets. Zone data is supplied by the host or a fixture.
const std = @import("std");
const common = @import("common.zig");

pub const Offset = i32;
pub const Transition = struct { at_second: i64, offset: Offset };

pub const Table = struct {
    initial: Offset,
    transitions: []const Transition,

    pub fn validate(table: Table) common.Error!Table {
        if (!validOffset(table.initial)) return error.InvalidCron;
        for (table.transitions, 0..) |entry, index| {
            if (!validOffset(entry.offset) or
                (index > 0 and entry.at_second <= table.transitions[index - 1].at_second)) return error.InvalidCron;
        }
        return table;
    }

    pub fn offsetAt(table: Table, second: i64) Offset {
        var lo: usize = 0;
        var hi: usize = table.transitions.len;
        while (lo < hi) {
            const middle = lo + (hi - lo) / 2;
            if (table.transitions[middle].at_second <= second) {
                lo = middle + 1;
            } else {
                hi = middle;
            }
        }
        return if (lo == 0) table.initial else table.transitions[lo - 1].offset;
    }
};

pub const Zone = union(enum) {
    fixed: Offset,
    table: Table,
    service: Offsets,

    pub const utc: Zone = .{ .fixed = 0 };
    pub const Offsets = struct {
        context: ?*anyopaque = null,
        offset: *const fn (?*anyopaque, i64) common.Error!Offset,
    };

    pub fn at(zone: Zone, seconds: i64) common.Error!Offset {
        const value: Offset = switch (zone) {
            .fixed => |fixed| return fixed,
            .table => |table| table.offsetAt(seconds),
            .service => |service| try service.offset(service.context, seconds),
        };
        if (!validOffset(value)) return error.InvalidCron;
        return value;
    }
};

pub const Resolver = struct {
    context: ?*anyopaque = null,
    lookup: ?*const fn (?*anyopaque, std.Io, []const u8) common.Error!?Zone = null,

    pub const fixed_only: Resolver = .{};

    pub fn find(resolver: Resolver, io: std.Io, name: ?[]const u8) common.Error!Zone {
        const text = name orelse return .utc;
        if (std.ascii.eqlIgnoreCase(text, "UTC") or std.ascii.eqlIgnoreCase(text, "GMT") or
            std.ascii.eqlIgnoreCase(text, "Etc/UTC") or std.ascii.eqlIgnoreCase(text, "Etc/GMT")) return .utc;
        const offset = if (std.mem.startsWith(u8, text, "GMT")) text[3..] else text;
        if (offset.len > 0 and (offset[0] == '+' or offset[0] == '-')) {
            return .{ .fixed = try parseOffset(offset) };
        }
        const lookup = resolver.lookup orelse return error.InvalidCron;
        const zone = (try lookup(resolver.context, io, text)) orelse return error.InvalidCron;
        return switch (zone) {
            .table => |table| .{ .table = try table.validate() },
            else => zone,
        };
    }
};

fn validOffset(offset: Offset) bool {
    return @abs(offset) <= common.seconds_per_day;
}

fn parseOffset(text: []const u8) common.Error!Offset {
    if ((text.len != 5 and text.len != 6) or (text.len == 6 and text[3] != ':')) return error.InvalidCron;
    const digits = [4]u8{ text[1], text[2], text[text.len - 2], text[text.len - 1] };
    for (digits) |digit| if (!std.ascii.isDigit(digit)) return error.InvalidCron;
    const hours = @as(i32, digits[0] - '0') * 10 + (digits[1] - '0');
    const minutes = @as(i32, digits[2] - '0') * 10 + (digits[3] - '0');
    const value = hours * 3600 + minutes * 60;
    return if (text[0] == '-') -value else value;
}
