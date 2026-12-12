//! Bounded source spans for static metadata declarations.
const std = @import("std");
const lexer = @import("module_scan_tokens.zig");
const scanner = @import("module_scan.zig");

pub const Token = lexer.Token;
pub const Tokens = []const Token;
pub const Error = lexer.Error || error{MetadataLimit};
const Allocator = std.mem.Allocator;

pub const Declaration = struct { fields: Tokens, record: bool, tag: ?Token = null };

pub fn declaration(tokens: Tokens) ?Declaration {
    var depth: usize = 0;
    for (tokens, 0..) |token, index| {
        if (depth == 0 and is(token, "export") and is(at(tokens, index + 1), "default")) {
            const start = index + 2;
            if (is(at(tokens, start), "{")) {
                const end = closing(tokens, start) orelse return null;
                return .{ .fields = tokens[start + 1 .. end], .record = true };
            }
            if (is(at(tokens, start), "(") and is(at(tokens, start + 1), "{")) {
                const end = closing(tokens, start + 1) orelse return null;
                if (!is(at(tokens, end + 1), ")")) return null;
                return .{ .fields = tokens[start + 2 .. end], .record = true };
            }
            if (is(at(tokens, start), "Flow") and is(at(tokens, start + 1), ".") and
                is(at(tokens, start + 2), "make") and is(at(tokens, start + 3), "("))
            {
                const args = tokens[start + 4 ..];
                if (is(at(args, 0), "{")) {
                    const end = closing(args, 0) orelse return null;
                    return .{ .fields = args[1..end], .record = false };
                }
                var nested: usize = 0;
                for (args, 0..) |argument, position| {
                    if (nested == 0 and is(argument, ")")) break;
                    if (nested == 0 and is(argument, ",") and is(at(args, position + 1), "{")) {
                        const end = closing(args, position + 1) orelse return null;
                        return .{
                            .fields = args[position + 2 .. end],
                            .record = false,
                            .tag = if (position == 1 and args[0].kind == .string) args[0] else null,
                        };
                    }
                    changeDepth(&nested, argument);
                }
            }
        }
        changeDepth(&depth, token);
    }
    return null;
}

pub fn at(tokens: Tokens, position: usize) ?Token {
    return if (position < tokens.len) tokens[position] else null;
}

pub fn is(token: ?Token, value: []const u8) bool {
    return if (token) |actual| std.mem.eql(u8, actual.value, value) else false;
}

pub fn closing(tokens: Tokens, start: usize) ?usize {
    if (start >= tokens.len) return null;
    const expected: u8 = if (is(tokens[start], "(")) ')' else if (is(tokens[start], "{")) '}' else if (is(tokens[start], "[")) ']' else return null;
    var expected_closings: [64]u8 = undefined;
    expected_closings[0] = expected;
    var count: usize = 1;
    for (tokens[start + 1 ..], start + 1..) |token, i| {
        if (token.kind != .punctuation or token.value.len != 1) continue;
        const next: u8 = switch (token.value[0]) {
            '(' => ')',
            '{' => '}',
            '[' => ']',
            ')', '}', ']' => {
                if (expected_closings[count - 1] != token.value[0]) return null;
                count -= 1;
                if (count == 0) return i;
                continue;
            },
            else => continue,
        };
        if (count == expected_closings.len) return null;
        expected_closings[count] = next;
        count += 1;
    }
    return null;
}

pub fn unwrap(tokens: Tokens, open: []const u8) ?Tokens {
    if (!is(at(tokens, 0), open) or closing(tokens, 0) != tokens.len - 1) return null;
    return tokens[1 .. tokens.len - 1];
}

pub const Parts = struct {
    remaining: Tokens,

    pub fn next(parts: *Parts) ?Tokens {
        if (parts.remaining.len == 0) return null;
        var depth: usize = 0;
        for (parts.remaining, 0..) |token, index| {
            if (depth == 0 and is(token, ",")) {
                const result = parts.remaining[0..index];
                parts.remaining = parts.remaining[index + 1 ..];
                return result;
            }
            changeDepth(&depth, token);
        }
        const result = parts.remaining;
        parts.remaining = &.{};
        return result;
    }
};

pub fn changeDepth(depth: *usize, token: Token) void {
    if (token.kind != .punctuation or token.value.len != 1) return;
    switch (token.value[0]) {
        '{', '[', '(' => depth.* += 1,
        '}', ']', ')' => depth.* -|= 1,
        else => {},
    }
}

pub const Field = struct { name: []const u8, tokens: Tokens, offset: usize };
pub const Fields = struct {
    rows: []const Field = &.{},
    unknown_at: ?usize = null,

    pub fn get(self: Fields, name: []const u8) ?Field {
        for (self.rows) |entry| if (std.mem.eql(u8, entry.name, name)) return entry;
        return null;
    }
};

pub fn fields(allocator: Allocator, tokens: Tokens, limit: usize) Error!Fields {
    var parts: Parts = .{ .remaining = tokens };
    var found: Fields = .{};
    var result: std.ArrayList(Field) = .empty;
    var names: std.StringHashMapUnmanaged(void) = .empty;
    defer names.deinit(allocator);
    while (parts.next()) |part| {
        if (part.len == 0) continue;
        const first = part[0];
        const separator = part.len > 2 and is(part[1], ":");
        const known_name = if (separator or part.len == 1) key(first) else null;
        if (known_name) |name| {
            if (result.items.len >= limit) return error.MetadataLimit;
            const previous = try names.getOrPut(allocator, name);
            if (!previous.found_existing) {
                try result.append(allocator, .{ .name = name, .tokens = if (separator) part[2..] else part[0..1], .offset = first.raw_start });
                continue;
            }
        }
        found.unknown_at = found.unknown_at orelse first.raw_start;
    }
    found.rows = result.items;
    return found;
}

fn key(token: Token) ?[]const u8 {
    const value = if (token.kind == .identifier and !token.escaped)
        token.value
    else if (token.kind == .string and token.value.len >= 2 and
        (token.value[0] == '"' or token.value[0] == '\'') and std.mem.indexOfScalar(u8, token.value, '\\') == null)
        token.value[1 .. token.value.len - 1]
    else
        return null;
    return if (std.mem.eql(u8, value, "__proto__")) null else value;
}

pub fn string(allocator: Allocator, tokens: Tokens) Error!?[]const u8 {
    if (tokens.len != 1) return null;
    const value = (try scanner.stringLiteral(allocator, tokens[0])) orelse return null;
    return try allocator.dupe(u8, value);
}

pub fn stringArray(allocator: Allocator, tokens: Tokens, limit: usize) Error!?[]const []const u8 {
    const inside = unwrap(tokens, "[") orelse return null;
    var parts: Parts = .{ .remaining = inside };
    var result: std.ArrayList([]const u8) = .empty;
    while (parts.next()) |part| {
        if (result.items.len >= limit) return error.MetadataLimit;
        try result.append(allocator, (try string(allocator, part)) orelse return null);
    }
    return result.items;
}

pub fn boolean(tokens: Tokens) ?bool {
    if (tokens.len != 1 or tokens[0].escaped or tokens[0].kind != .identifier) return null;
    if (is(tokens[0], "true")) return true;
    if (is(tokens[0], "false")) return false;
    return null;
}

pub fn number(source: []const u8, tokens: Tokens) ?f64 {
    if (tokens.len == 0) return null;
    return decimal(source[tokens[0].raw_start..tokens[tokens.len - 1].raw_end], false);
}

pub fn decimal(source: []const u8, leading_zeroes: bool) ?f64 {
    if (source.len == 0) return null;
    var cursor: usize = if (source[0] == '-') 1 else 0;
    const whole = cursor;
    while (cursor < source.len and std.ascii.isDigit(source[cursor])) cursor += 1;
    const has_integer = whole != cursor;
    if (!leading_zeroes and cursor - whole > 1 and source[whole] == '0') return null;
    const decimal_point = cursor;
    if (cursor < source.len and source[cursor] == '.') {
        cursor += 1;
        while (cursor < source.len and std.ascii.isDigit(source[cursor])) cursor += 1;
    }
    if (!has_integer and cursor - decimal_point <= 1) return null;
    if (cursor < source.len and (source[cursor] == 'E' or source[cursor] == 'e')) {
        cursor += 1;
        if (cursor < source.len and (source[cursor] == '+' or source[cursor] == '-')) cursor += 1;
        const exponent = cursor;
        while (cursor < source.len and std.ascii.isDigit(source[cursor])) cursor += 1;
        if (cursor == exponent) return null;
    }
    if (cursor != source.len) return null;
    const parsed = std.fmt.parseFloat(f64, source) catch return null;
    return if (std.math.isFinite(parsed)) parsed else null;
}
