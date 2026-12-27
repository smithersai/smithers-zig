//! Character classes and scalar text rules shared by the failsafe YAML parser.
const std = @import("std");

const Allocator = std.mem.Allocator;

pub fn blank(byte: u8) bool {
    return byte == ' ' or byte == '\t';
}

pub fn flowIndicator(byte: u8) bool {
    return switch (byte) {
        ',', '[', ']', '{', '}' => true,
        else => false,
    };
}

pub fn anchorByte(byte: u8) bool {
    return !blank(byte) and byte != '\n' and byte != '\r' and !flowIndicator(byte);
}

pub fn tagByte(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or std.mem.findScalar(u8, "-#;/?:@&=+$_.!~*'()", byte) != null;
}

/// Counts UTF-16 code units, the unit the pinned diagnostics and key limit use.
pub fn utf16Length(source: []const u8) usize {
    var units: usize = 0;
    for (source) |byte| {
        if (byte & 0xc0 != 0x80) units += 1;
        if (byte >= 0xf0) units += 1;
    }
    return units;
}

/// Folds the raw lines of a plain or single-quoted scalar. Returns null for
/// U+2028 and U+2029 inside a folded scalar, whose text the pin truncates.
pub fn fold(arena: Allocator, raw: []const u8) Allocator.Error!?[]const u8 {
    if (std.mem.findScalar(u8, raw, '\n') == null) return try arena.dupe(u8, raw);
    if (std.mem.find(u8, raw, "\u{2028}") != null or std.mem.find(u8, raw, "\u{2029}") != null) return null;
    var output: std.ArrayList(u8) = try .initCapacity(arena, raw.len);
    var lines = std.mem.splitScalar(u8, raw, '\n');
    output.appendSliceAssumeCapacity(std.mem.trimEnd(u8, lines.first(), " \t\r"));
    var breaks: usize = 0;
    while (lines.next()) |line| {
        const last = lines.peek() == null;
        const content = if (last) std.mem.trimStart(u8, line, " \t") else std.mem.trim(u8, line, " \t\r");
        if (content.len == 0 and !last) {
            breaks += 1;
            continue;
        }
        if (breaks == 0) output.appendAssumeCapacity(' ') else output.appendNTimesAssumeCapacity('\n', breaks);
        output.appendSliceAssumeCapacity(content);
        breaks = 0;
    }
    return output.items;
}

pub fn single(arena: Allocator, raw: []const u8) Allocator.Error!?[]const u8 {
    const folded = (try fold(arena, raw)) orelse return null;
    return try std.mem.replaceOwned(u8, arena, folded, "''", "'");
}

pub const Escape = union(enum) { text: []const u8, invalid: usize };

/// Decodes the text between double quotes. An invalid escape reports its offset.
pub fn double(arena: Allocator, raw: []const u8) Allocator.Error!Escape {
    var output: std.ArrayList(u8) = try .initCapacity(arena, raw.len);
    var high: ?u21 = null;
    var index: usize = 0;
    while (index < raw.len) {
        const start = index;
        const byte = raw[index];
        index += 1;
        if (byte == '\\' and index < raw.len) {
            const code = switch (raw[index]) {
                '\r', '\n' => {
                    if (high != null) return .{ .invalid = start };
                    index += if (raw[index] == '\r') 2 else 1;
                    while (index < raw.len and blank(raw[index])) index += 1;
                    continue;
                },
                else => decodeEscape(raw, &index) orelse return .{ .invalid = start },
            };
            // The pin joins two escaped surrogate halves into one character.
            if (high) |lead| {
                if (code < 0xdc00 or code > 0xdfff) return .{ .invalid = start };
                try appendPoint(arena, &output, 0x10000 + ((lead - 0xd800) << 10) + (code - 0xdc00));
                high = null;
            } else if (code >= 0xd800 and code <= 0xdbff) {
                high = code;
            } else if (code >= 0xdc00 and code <= 0xdfff) {
                return .{ .invalid = start };
            } else {
                try appendPoint(arena, &output, code);
            }
            continue;
        }
        if (high != null) return .{ .invalid = start };
        switch (byte) {
            '\r' => {},
            '\n' => {
                var breaks: usize = 0;
                while (index < raw.len) : (index += 1) switch (raw[index]) {
                    ' ', '\t', '\r' => {},
                    '\n' => breaks += 1,
                    else => break,
                };
                if (breaks == 0) try output.append(arena, ' ') else try output.appendNTimes(arena, '\n', breaks);
            },
            ' ', '\t' => {
                while (index < raw.len and blank(raw[index])) index += 1;
                if (index == raw.len or (raw[index] != '\n' and raw[index] != '\r'))
                    try output.appendSlice(arena, raw[start..index]);
            },
            else => try output.append(arena, byte),
        }
    }
    if (high != null) return .{ .invalid = raw.len };
    return .{ .text = output.items };
}

fn appendPoint(arena: Allocator, output: *std.ArrayList(u8), point: u21) Allocator.Error!void {
    var bytes: [4]u8 = undefined;
    const length = std.unicode.utf8Encode(point, &bytes) catch unreachable;
    try output.appendSlice(arena, bytes[0..length]);
}

fn decodeEscape(raw: []const u8, index: *usize) ?u21 {
    const letter = raw[index.*];
    index.* += 1;
    const digits: usize = switch (letter) {
        'x' => 2,
        'u' => 4,
        'U' => 8,
        else => return switch (letter) {
            '0' => 0,
            'a' => 7,
            'b' => 8,
            't', '\t' => '\t',
            'n' => '\n',
            'v' => 11,
            'f' => 12,
            'r' => '\r',
            'e' => 27,
            ' ', '"', '/', '\\' => letter,
            'N' => 0x85,
            '_' => 0xa0,
            'L' => 0x2028,
            'P' => 0x2029,
            else => null,
        },
    };
    if (raw.len - index.* < digits) return null;
    var value: u32 = 0;
    for (raw[index.*..][0..digits]) |byte| {
        const digit = std.fmt.charToDigit(byte, 16) catch return null;
        value = (value << 4) | digit;
    }
    index.* += digits;
    return if (value > 0x10ffff) null else @intCast(value);
}

pub const Header = struct {
    folded: bool,
    indent: ?usize = null,
    chomp: enum { clip, strip, keep } = .clip,

    /// Accepts one indentation digit and one chomping mark in either order.
    pub fn parse(source: []const u8) ?Header {
        var header: Header = .{ .folded = source[0] == '>' };
        for (source[1..]) |byte| switch (byte) {
            '1'...'9' => {
                if (header.indent != null) return null;
                header.indent = byte - '0';
            },
            '+', '-' => {
                if (header.chomp != .clip) return null;
                header.chomp = if (byte == '+') .keep else .strip;
            },
            else => return null,
        };
        return header;
    }
};

pub const Line = struct {
    indent: usize,
    content: []const u8,

    fn empty(line: Line) bool {
        return line.content.len == 0;
    }
};

/// Joins block scalar lines. The final line is the text after the last break,
/// so a complete scalar ends with an empty line. `base` is its indentation.
pub fn block(arena: Allocator, header: Header, lines: []const Line, base: usize) Allocator.Error![]const u8 {
    var output: std.ArrayList(u8) = .empty;
    var first: usize = 0;
    while (first < lines.len and lines[first].empty()) first += 1;
    if (first == lines.len) {
        if (header.chomp == .keep and lines.len != 0) try output.appendNTimes(arena, '\n', @max(1, lines.len - 1));
        return output.items;
    }
    // Wider trailing blank lines are content, not chomping. Without `+` the pin
    // compares them with the first line instead of an explicit indentation.
    const width = if (header.chomp == .keep) base else @max(base, lines[first].indent);
    var end = lines.len;
    while (lines[end - 1].empty() and lines[end - 1].indent <= width) end -= 1;

    for (lines[0..first]) |line| {
        try output.appendNTimes(arena, ' ', line.indent -| base);
        try output.append(arena, '\n');
    }
    var separator: enum { none, space, newline } = .none;
    var after_spaced = false;
    for (lines[first..end]) |line| {
        const spaced = line.indent > base or (line.content.len != 0 and line.content[0] == '\t');
        if (!header.folded or spaced) {
            // A folded paragraph keeps its own break before spaced lines.
            if (header.folded and !after_spaced and separator == .newline) try output.append(arena, '\n');
            if (separator != .none) try output.append(arena, '\n');
            try output.appendNTimes(arena, ' ', line.indent -| base);
            try output.appendSlice(arena, line.content);
            separator = .newline;
            after_spaced = header.folded;
        } else if (line.empty()) {
            if (separator == .newline) try output.append(arena, '\n') else separator = .newline;
        } else {
            switch (separator) {
                .none => {},
                .space => try output.append(arena, ' '),
                .newline => try output.append(arena, '\n'),
            }
            try output.appendSlice(arena, line.content);
            separator = .space;
            after_spaced = false;
        }
    }
    switch (header.chomp) {
        .strip => {},
        .clip => try output.append(arena, '\n'),
        .keep => {
            for (lines[end..]) |_| try output.append(arena, '\n');
            if (output.items.len == 0 or output.items[output.items.len - 1] != '\n') try output.append(arena, '\n');
        },
    }
    return output.items;
}
