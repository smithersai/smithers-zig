//! Echo token matching without computing per-secret encoding permutations.
const std = @import("std");

pub const Match = union(enum) { none, partial, whole: usize };
pub const Kind = enum { literal, percent, json };

fn literal(input: []const u8, pattern: []const u8) Match {
    const available = @min(input.len, pattern.len);
    if (!std.mem.eql(u8, input[0..available], pattern[0..available])) return .none;
    return if (available == pattern.len) .{ .whole = available } else .partial;
}

pub fn firstByte(kind: Kind, value: []const u8, byte: u8) bool {
    return switch (kind) {
        .literal => value[0] == byte,
        .percent => byte == '%' or (value[0] == ' ' and byte == '+') or value[0] == byte,
        .json => byte == '\\' or (value[0] > 0x1f and value[0] != '"' and value[0] == byte),
    };
}

pub fn matches(kind: Kind, input: []const u8, pattern: []const u8) Match {
    return switch (kind) {
        .literal => literal(input, pattern),
        .percent => percent(input, pattern),
        .json => json(input, pattern),
    };
}

fn hexMatch(input: []const u8, prefix: []const u8, digits: []const u8) Match {
    switch (literal(input, prefix)) {
        .whole => {},
        else => |result| return result,
    }
    const suffix = input[prefix.len..];
    const read = @min(suffix.len, digits.len);
    if (!std.ascii.eqlIgnoreCase(suffix[0..read], digits[0..read])) return .none;
    return if (read == digits.len) .{ .whole = prefix.len + digits.len } else .partial;
}

fn percent(input: []const u8, pattern: []const u8) Match {
    var at: usize = 0;
    for (pattern) |byte| {
        const read = input[at..];
        if (read.len == 0) return .partial;
        if (read[0] == '%') {
            const hex = std.fmt.bytesToHex([_]u8{byte}, .lower);
            switch (hexMatch(read, "%", &hex)) {
                .whole => |len| at += len,
                else => |result| return result,
            }
            continue;
        }
        if (byte == '%' or (byte != read[0] and (byte != ' ' or read[0] != '+'))) return .none;
        at += 1;
    }
    return .{ .whole = at };
}

fn json(input: []const u8, pattern: []const u8) Match {
    var at: usize = 0;
    // Patterns were admitted as UTF-8 when the scrubber was constructed.
    var codepoints = (std.unicode.Utf8View.initUnchecked(pattern)).iterator();
    while (codepoints.nextCodepointSlice()) |utf8| {
        const read = input[at..];
        if (read.len == 0) return .partial;
        const point = std.unicode.utf8Decode(utf8) catch return .none;
        const found = if (read[0] == '\\') jsonEscape(read, point) else jsonLiteral(read, utf8, point);
        switch (found) {
            .whole => |len| at += len,
            else => |result| return result,
        }
    }
    return .{ .whole = at };
}

fn jsonLiteral(read: []const u8, utf8: []const u8, point: u21) Match {
    if (point < 0x20 or point == '"' or point == '\\') return .none;
    return literal(read, utf8);
}

fn jsonEscape(read: []const u8, point: u21) Match {
    if (read.len < 2) return .partial;
    if (read[1] != 'u') {
        const short = switch (point) {
            '"', '\\', '/' => @as(u8, @intCast(point)),
            '\n' => 'n',
            '\t' => 't',
            '\r' => 'r',
            0x08 => 'b',
            0x0c => 'f',
            else => return .none,
        };
        return if (read[1] == short) .{ .whole = 2 } else .none;
    }
    if (point <= 0xffff) return unitEscape(read, @intCast(point));
    const offset = point - 0x10000;
    const high: u16 = @intCast(0xd800 + (offset >> 10));
    const low: u16 = @intCast(0xdc00 + (offset & 0x3ff));
    const first = switch (unitEscape(read, high)) {
        .whole => |len| len,
        else => |result| return result,
    };
    return switch (unitEscape(read[first..], low)) {
        .whole => |len| .{ .whole = first + len },
        else => |result| result,
    };
}

fn unitEscape(read: []const u8, unit: u16) Match {
    const digits = std.fmt.bytesToHex([_]u8{ @intCast(unit >> 8), @truncate(unit) }, .lower);
    return hexMatch(read, "\\u", &digits);
}
