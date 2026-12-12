//! Single-line YAML failsafe scalars and flow collections.
const std = @import("std");
const json = @import("../rpc/json.zig");

const Allocator = std.mem.Allocator;
pub const Error = Allocator.Error || error{InvalidFrontmatter};
pub const max_depth = 32;
const max_nodes = 4096;

pub const Budget = struct {
    nodes: usize = 0,

    pub fn add(budget: *Budget, depth: usize) Error!void {
        if (depth >= max_depth or budget.nodes == max_nodes) return error.InvalidFrontmatter;
        budget.nodes += 1;
    }
};

pub fn parse(allocator: Allocator, budget: *Budget, source: []const u8, depth: usize) Error!json.Json {
    var parser: Parser = .{ .allocator = allocator, .budget = budget, .source = source };
    const value = try parser.value(depth, false);
    parser.whitespace();
    if (parser.position != source.len) return error.InvalidFrontmatter;
    return value;
}

pub fn key(allocator: Allocator, source: []const u8) Error![]const u8 {
    var budget: Budget = .{};
    const name = try parse(allocator, &budget, source, 0);
    if (name != .string or name.string.len == 0 or name.string.len > 4096) return error.InvalidFrontmatter;
    return name.string;
}

const Parser = struct {
    allocator: Allocator,
    budget: *Budget,
    source: []const u8,
    position: usize = 0,

    fn value(parser: *Parser, depth: usize, flow: bool) Error!json.Json {
        parser.whitespace();
        try parser.budget.add(depth);
        const opening = parser.peek() orelse return .{ .string = "" };
        return switch (opening) {
            '[' => parser.array(depth + 1),
            '{' => parser.object(depth + 1),
            '\'', '"' => .{ .string = try parser.quoted(opening) },
            else => .{ .string = try parser.plain(flow, false) },
        };
    }

    fn array(parser: *Parser, depth: usize) Error!json.Json {
        parser.position += 1;
        var values: std.json.Array = .init(parser.allocator);
        parser.whitespace();
        while (!parser.take(']')) {
            if (parser.peek() == null or parser.peek() == ',') return error.InvalidFrontmatter;
            try values.append(try parser.value(depth, true));
            parser.whitespace();
            if (parser.take(']')) break;
            if (!parser.take(',')) return error.InvalidFrontmatter;
            parser.whitespace();
        }
        return .{ .array = values };
    }

    fn object(parser: *Parser, depth: usize) Error!json.Json {
        parser.position += 1;
        var fields: json.Object = .empty;
        parser.whitespace();
        while (!parser.take('}')) {
            try parser.budget.add(depth);
            const opening = parser.peek() orelse return error.InvalidFrontmatter;
            const field = if (opening == '\'' or opening == '"') try parser.quoted(opening) else try parser.plain(true, true);
            if (field.len == 0 or field.len > 4096 or fields.contains(field)) return error.InvalidFrontmatter;
            parser.whitespace();
            if (!parser.take(':')) return error.InvalidFrontmatter;
            parser.whitespace();
            const child = switch (parser.peek() orelse return error.InvalidFrontmatter) {
                '}', ',' => @as(json.Json, .{ .string = "" }),
                else => try parser.value(depth, true),
            };
            try fields.put(parser.allocator, field, child);
            parser.whitespace();
            if (parser.take('}')) break;
            if (!parser.take(',')) return error.InvalidFrontmatter;
            parser.whitespace();
        }
        return .{ .object = fields };
    }

    fn plain(parser: *Parser, flow: bool, stop_colon: bool) Error![]const u8 {
        const begin = parser.position;
        const first = parser.peek() orelse return error.InvalidFrontmatter;
        if (std.mem.indexOfScalar(u8, "&*!|>%@\x60", first) != null) return error.InvalidFrontmatter;
        if ((first == '-' or first == '?') and
            (begin + 1 == parser.source.len or space(parser.source[begin + 1]))) return error.InvalidFrontmatter;
        while (parser.peek()) |byte| {
            if (flow and std.mem.indexOfScalar(u8, ",]}", byte) != null) break;
            if (flow and (byte == '[' or byte == '{')) return error.InvalidFrontmatter;
            if (byte == ':') {
                if (stop_colon) break;
                const edge = parser.position + 1;
                if (edge == parser.source.len or space(parser.source[edge]) or
                    (flow and std.mem.indexOfScalar(u8, ",]}", parser.source[edge]) != null))
                    return error.InvalidFrontmatter;
            }
            parser.position += 1;
        }
        const scalar = std.mem.trim(u8, parser.source[begin..parser.position], " \t");
        if (scalar.len == 0) return error.InvalidFrontmatter;
        return parser.allocator.dupe(u8, scalar);
    }

    fn quoted(parser: *Parser, quote: u8) Error![]const u8 {
        parser.position += 1;
        var result: std.ArrayList(u8) = .empty;
        while (parser.peek()) |byte| {
            parser.position += 1;
            if (byte == quote) {
                if (quote == '\'' and parser.take('\'')) {
                    try result.append(parser.allocator, '\'');
                    continue;
                }
                return result.items;
            }
            if (quote == '"' and byte == '\\') {
                try parser.escape(&result);
            } else {
                try result.append(parser.allocator, byte);
            }
        }
        return error.InvalidFrontmatter;
    }

    fn escape(parser: *Parser, result: *std.ArrayList(u8)) Error!void {
        const letter = parser.peek() orelse return error.InvalidFrontmatter;
        parser.position += 1;
        const code: u21 = switch (letter) {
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
            'x' => try parser.hex(2),
            'u' => try parser.hex(4),
            'U' => try parser.hex(8),
            else => return error.InvalidFrontmatter,
        };
        var bytes: [4]u8 = undefined;
        const count = std.unicode.utf8Encode(code, &bytes) catch return error.InvalidFrontmatter;
        try result.appendSlice(parser.allocator, bytes[0..count]);
    }

    fn hex(parser: *Parser, digits: usize) Error!u21 {
        if (parser.source.len - parser.position < digits) return error.InvalidFrontmatter;
        const raw = parser.source[parser.position..][0..digits];
        for (raw) |byte| if (!std.ascii.isHex(byte)) return error.InvalidFrontmatter;
        parser.position += digits;
        return std.fmt.parseInt(u21, raw, 16) catch error.InvalidFrontmatter;
    }

    fn peek(parser: *const Parser) ?u8 {
        if (parser.position == parser.source.len) return null;
        return parser.source[parser.position];
    }

    fn take(parser: *Parser, byte: u8) bool {
        if (parser.peek() != byte) return false;
        parser.position += 1;
        return true;
    }

    fn whitespace(parser: *Parser) void {
        while (parser.peek()) |byte| {
            if (!space(byte)) return;
            parser.position += 1;
        }
    }
};

pub fn space(byte: u8) bool {
    return byte == ' ' or byte == '\t';
}
