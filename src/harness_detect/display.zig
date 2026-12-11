//! Sanitizes untrusted version and account labels using ECMAScript whitespace.
const std = @import("std");
const Allocator = std.mem.Allocator;

pub fn sanitize(allocator: Allocator, value: []const u8) Allocator.Error![]const u8 {
    if (!std.unicode.utf8ValidateSlice(value)) return "";
    var result: std.ArrayList(u8) = .empty;
    errdefer result.deinit(allocator);
    var pos: usize = 0;
    while (pos < value.len) {
        if (value[pos] == 0x1b) {
            if (escapeEnd(value, pos)) |end| {
                pos = end;
                continue;
            }
        }
        const length = std.unicode.utf8ByteSequenceLength(value[pos]) catch unreachable;
        const bytes = value[pos..][0..length];
        const point = std.unicode.utf8Decode(bytes) catch unreachable;
        if (!control(point)) try result.appendSlice(allocator, bytes);
        pos += length;
    }
    const full = try result.toOwnedSlice(allocator);
    const clean = trim(full);
    if (clean.len == full.len) return full;
    defer allocator.free(full);
    return allocator.dupe(u8, clean);
}

fn escapeEnd(value: []const u8, start: usize) ?usize {
    if (value.len - start < 2) return null;
    var pos = start + 2;
    switch (value[start + 1]) {
        '[' => {
            while (pos < value.len and value[pos] >= '0' and value[pos] <= '?') : (pos += 1) {}
            while (pos < value.len and value[pos] >= ' ' and value[pos] <= '/') : (pos += 1) {}
            return if (pos < value.len and value[pos] >= '@' and value[pos] <= '~') pos + 1 else null;
        },
        ']' => {
            while (pos < value.len and value[pos] != 7 and value[pos] != 0x1b) : (pos += 1) {}
            if (pos < value.len and value[pos] == 7) return pos + 1;
            if (pos + 1 < value.len and value[pos + 1] == '\\') return pos + 2;
            return pos;
        },
        else => return null,
    }
}

fn control(point: u21) bool {
    return switch (point) {
        0...0x1f, 0x7f...0x9f, 0x61c, 0x200e, 0x200f, 0x202a...0x202e, 0x2066...0x2069 => true,
        else => false,
    };
}

fn whitespace(point: u21) bool {
    return switch (point) {
        9...13, 0x20, 0xa0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => true,
        else => false,
    };
}

pub fn trim(value: []const u8) []const u8 {
    const view = std.unicode.Utf8View.init(value) catch return value;
    var iterator = view.iterator();
    var start: ?usize = null;
    var end: usize = 0;
    while (iterator.nextCodepointSlice()) |part| {
        const point = std.unicode.utf8Decode(part) catch unreachable;
        if (whitespace(point)) continue;
        if (start == null) start = iterator.i - part.len;
        end = iterator.i;
    }
    return value[(start orelse end)..end];
}

pub fn limit(value: []const u8, max_units: usize) []const u8 {
    const view = std.unicode.Utf8View.init(value) catch return "";
    var iterator = view.iterator();
    var units: usize = 0;
    var end: usize = 0;
    while (iterator.nextCodepointSlice()) |part| {
        units += if (part.len == 4) @as(usize, 2) else 1;
        if (units > max_units) break;
        end = iterator.i;
    }
    return value[0..end];
}

pub fn version(allocator: Allocator, raw: []const u8) Allocator.Error!?[]const u8 {
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |line| {
        const clean = try sanitize(allocator, line);
        const owned = std.unicode.utf8ValidateSlice(line);
        defer if (owned) allocator.free(clean);
        if (clean.len == 0) continue;
        return try allocator.dupe(u8, limit(versionSpan(clean) orelse clean, 64));
    }
    return null;
}

fn versionSpan(line: []const u8) ?[]const u8 {
    var start: usize = 0;
    while (start < line.len) {
        if (!std.ascii.isDigit(line[start])) {
            start += 1;
            continue;
        }
        var pos = start + 1;
        while (pos < line.len and std.ascii.isDigit(line[pos])) : (pos += 1) {}
        if (line.len - pos < 2 or line[pos] != '.' or !std.ascii.isDigit(line[pos + 1])) {
            start = pos;
            continue;
        }
        pos += 2;
        while (pos < line.len) : (pos += 1) {
            const byte = line[pos];
            if (!std.ascii.isAlphanumeric(byte) and std.mem.findScalar(u8, ".+-", byte) == null) break;
        }
        return line[start..pos];
    }
    return null;
}
