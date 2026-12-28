//! Single-line YAML failsafe scalars and flow collections.
const std = @import("std");
const json = @import("../rpc/json.zig");

const Allocator = std.mem.Allocator;
pub const Error = Allocator.Error || error{InvalidFrontmatter};
pub const max_depth = 32;
const max_nodes = 4096;

pub const Budget = struct {
    nodes: usize = 0,
    anchors: std.StringHashMapUnmanaged(json.Json) = .empty,

    pub fn add(budget: *Budget, depth: usize) Error!void {
        if (depth >= max_depth or budget.nodes == max_nodes) return error.InvalidFrontmatter;
        budget.nodes += 1;
    }

    pub fn anchor(budget: *Budget, allocator: Allocator, name: []const u8, value: json.Json) Error!void {
        if (budget.anchors.count() == 64 or budget.anchors.contains(name)) return error.InvalidFrontmatter;
        try budget.anchors.put(allocator, name, value);
    }

    fn reference(budget: *Budget, name: []const u8, depth: usize) Error!json.Json {
        const value = budget.anchors.get(name) orelse return error.InvalidFrontmatter;
        // The alias occurrence already charged its root. Charge every
        // projected descendant, even if the underlying native values share.
        try budget.descendants(value, depth);
        return value;
    }

    fn descendants(budget: *Budget, value: json.Json, depth: usize) Error!void {
        switch (value) {
            .array => |list| for (list.items) |child| {
                try budget.add(depth + 1);
                try budget.descendants(child, depth + 1);
            },
            .object => |fields| for (fields.values()) |child| {
                try budget.add(depth + 1);
                try budget.add(depth + 1);
                try budget.descendants(child, depth + 1);
            },
            else => {},
        }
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
            '&' => parser.anchored(depth, flow),
            '*' => parser.reference(depth),
            '\'', '"' => .{ .string = try parser.quoted(opening) },
            else => .{ .string = try parser.plain(flow, false) },
        };
    }

    fn anchored(parser: *Parser, depth: usize, flow: bool) Error!json.Json {
        const start = parser.position;
        const name = try anchorName(parser.source[start + 1 ..]);
        parser.position += name.len + 1;
        parser.whitespace();
        const first = parser.peek();
        if (first == '&' or first == '*') return error.InvalidFrontmatter;
        const blank = first == null or (flow and std.mem.indexOfScalar(u8, ",]}", first.?) != null);
        const item = if (blank) @as(json.Json, .{ .string = "" }) else child: {
            // The marker and its value represent one node.
            parser.budget.nodes -= 1;
            break :child try parser.value(depth, flow);
        };
        try parser.budget.anchor(parser.allocator, name, item);
        return item;
    }

    fn reference(parser: *Parser, depth: usize) Error!json.Json {
        const name = try anchorName(parser.source[parser.position + 1 ..]);
        parser.position += name.len + 1;
        return parser.budget.reference(name, depth);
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
        var compact: ?usize = null;
        while (parser.peek()) |byte| {
            if (flow and std.mem.indexOfScalar(u8, ",]}", byte) != null) break;
            if (flow and (byte == '[' or byte == '{')) return error.InvalidFrontmatter;
            if (byte == ':') {
                const edge = parser.position + 1;
                if (stop_colon) {
                    // Prefer the explicit separator in {fs:read: yes}. Retain
                    // the compact {key:value} form when none follows.
                    const first_separator = compact == null;
                    if (first_separator) compact = parser.position;
                    if (edge == parser.source.len or space(parser.source[edge]) or
                        std.mem.indexOfScalar(u8, ",[]{}", parser.source[edge]) != null or
                        (first_separator and std.mem.indexOfScalar(u8, "'\"&*", parser.source[edge]) != null))
                    {
                        compact = parser.position;
                        break;
                    }
                    parser.position += 1;
                    continue;
                }
                if (edge == parser.source.len or space(parser.source[edge]) or
                    (flow and std.mem.indexOfScalar(u8, ",]}", parser.source[edge]) != null))
                    return error.InvalidFrontmatter;
            }
            parser.position += 1;
        }
        if (compact) |separator| parser.position = separator;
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

pub fn anchorName(source: []const u8) Error![]const u8 {
    var length: usize = 0;
    for (source) |byte| {
        if (space(byte) or std.mem.indexOfScalar(u8, ",]}", byte) != null) break;
        if (!std.ascii.isAlphanumeric(byte) and byte != '-' and byte != '_' and byte != '.') return error.InvalidFrontmatter;
        length += 1;
        if (length > 128) return error.InvalidFrontmatter;
    }
    if (length == 0) return error.InvalidFrontmatter;
    return source[0..length];
}
