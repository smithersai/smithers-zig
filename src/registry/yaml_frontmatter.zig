//! Bounded YAML failsafe frontmatter over native JSON-shaped values.
const std = @import("std");
const json = @import("../rpc/json.zig");
const skill = @import("../core/skill.zig");
const inline_yaml = @import("yaml_inline.zig");

const Allocator = std.mem.Allocator;
const Json = json.Json;
const Error = skill.ParserError;
const max_bytes = 64 * 1024;
const max_lines = 4096;

pub const parser: skill.FrontmatterParser = .{ .context = null, .parse = parse };

fn parse(_: ?*anyopaque, arena: Allocator, io: std.Io, source: []const u8) Error!Json {
    try io.checkCancel();
    if (source.len > max_bytes or !std.unicode.utf8ValidateSlice(source)) return error.InvalidFrontmatter;
    for (source) |byte| {
        if ((byte < ' ' and byte != '\r' and byte != '\n' and byte != '\t') or byte == 0x7f)
            return error.InvalidFrontmatter;
    }
    var lines: std.ArrayList(Line) = .empty;
    var rest = source;
    while (rest.len != 0) {
        if (lines.items.len == max_lines) return error.InvalidFrontmatter;
        const edge = std.mem.indexOfScalar(u8, rest, '\n');
        const raw = rest[0 .. edge orelse rest.len];
        const body = if (std.mem.endsWith(u8, raw, "\r")) raw[0 .. raw.len - 1] else raw;
        if (std.mem.indexOfScalar(u8, body, '\r') != null) return error.InvalidFrontmatter;
        const indent = body.len - std.mem.trimStart(u8, body, " ").len;
        try lines.append(arena, .{ .raw = body, .indent = indent, .newline = edge != null });
        rest = if (edge) |end| rest[end + 1 ..] else "";
    }
    var cursor: Block = .{ .arena = arena, .io = io, .lines = lines.items };
    const first = (try cursor.peek()) orelse return .{ .object = .empty };
    const value = try cursor.node(first.indent, 0);
    if (try cursor.peek() != null) return error.InvalidFrontmatter;
    return value;
}

const Line = struct {
    raw: []const u8,
    indent: usize,
    newline: bool,

    fn content(line: Line) Error![]const u8 {
        const tail = line.raw[line.indent..];
        const text = std.mem.trimStart(u8, tail, " \t");
        if (text.len == 0 or text[0] == '#') return "";
        if (tail[0] == '\t') return error.InvalidFrontmatter;
        return withoutComment(tail);
    }
};

const Block = struct {
    arena: Allocator,
    io: std.Io,
    lines: []const Line,
    position: usize = 0,
    budget: inline_yaml.Budget = .{},

    fn peek(block: *Block) Error!?Line {
        while (block.position < block.lines.len) {
            if (block.position % 64 == 0) try block.io.checkCancel();
            const line = block.lines[block.position];
            if ((try line.content()).len != 0) return line;
            block.position += 1;
        }
        return null;
    }

    fn node(block: *Block, indent: usize, depth: usize) Error!Json {
        const line = (try block.peek()) orelse return error.InvalidFrontmatter;
        if (line.indent != indent) return error.InvalidFrontmatter;
        const content = try line.content();
        if (sequenceStart(content)) return block.sequence(indent, depth);
        if (mappingColon(content) != null and content[0] != '{' and content[0] != '[')
            return block.mapping(indent, depth, null);
        block.position += 1;
        return block.afterValue(content, indent, depth, false);
    }

    fn mapping(block: *Block, indent: usize, depth: usize, first: ?[]const u8) Error!Json {
        try block.budget.add(depth);
        var values: json.Object = .empty;
        if (first) |source| try block.pair(&values, source, indent, depth + 1);
        while (try block.peek()) |line| {
            if (line.indent != indent) break;
            const source = try line.content();
            if (sequenceStart(source) or mappingColon(source) == null) break;
            block.position += 1;
            try block.pair(&values, source, indent, depth + 1);
        }
        return .{ .object = values };
    }

    fn pair(block: *Block, values: *json.Object, source: []const u8, indent: usize, depth: usize) Error!void {
        const edge = mappingColon(source) orelse return error.InvalidFrontmatter;
        try block.budget.add(depth);
        const raw = std.mem.trim(u8, source[0..edge], " \t");
        if (raw.len == 0) return error.InvalidFrontmatter;
        if (raw[0] == '&' or raw[0] == '*') return error.InvalidFrontmatter;
        const name = try inline_yaml.key(block.arena, raw);
        if (values.contains(name)) return error.InvalidFrontmatter;
        const tail = std.mem.trim(u8, source[edge + 1 ..], " \t");
        try values.put(block.arena, name, try block.afterValue(tail, indent, depth, true));
    }

    fn sequence(block: *Block, indent: usize, depth: usize) Error!Json {
        try block.budget.add(depth);
        var values: std.json.Array = .init(block.arena);
        while (try block.peek()) |line| {
            if (line.indent != indent) break;
            const source = try line.content();
            if (!sequenceStart(source)) break;
            block.position += 1;
            const raw = source[1..];
            const item = std.mem.trimStart(u8, raw, " \t");
            const item_indent = indent + 1 + raw.len - item.len;
            const nested_map = item.len != 0 and item[0] != '{' and item[0] != '[' and mappingColon(item) != null;
            const value = if (nested_map)
                try block.mapping(item_indent, depth + 1, item)
            else
                try block.afterValue(item, indent, depth + 1, false);
            try values.append(value);
        }
        return .{ .array = values };
    }

    fn afterValue(block: *Block, source: []const u8, indent: usize, depth: usize, indentation_optional: bool) Error!Json {
        if (source.len == 0) {
            if (try block.peek()) |next| {
                if (next.indent > indent) return block.node(next.indent, depth);
                if (next.indent == indent and indentation_optional and sequenceStart(try next.content()))
                    return block.sequence(indent, depth);
            }
            try block.budget.add(depth);
            return .{ .string = "" };
        }
        if (source[0] == '&') {
            const name = try inline_yaml.anchorName(source[1..]);
            const tail = std.mem.trimStart(u8, source[name.len + 1 ..], " \t");
            if (tail.len != 0 and (tail[0] == '&' or tail[0] == '*')) return error.InvalidFrontmatter;
            const value = try block.afterValue(tail, indent, depth, indentation_optional);
            try block.budget.anchor(block.arena, name, value);
            return value;
        }
        if (source[0] == '|' or source[0] == '>') {
            try block.budget.add(depth);
            return .{ .string = try block.scalar(source, indent) };
        }
        const value = try inline_yaml.parse(block.arena, &block.budget, source, depth);
        if (value != .string or source[0] == '\'' or source[0] == '"' or source[0] == '*') return value;
        var folded: std.ArrayList(u8) = .empty;
        while (true) {
            const start = block.position;
            const line = (try block.peek()) orelse break;
            if (line.indent <= indent) break;
            // A continuation is already inside a plain scalar. A leading
            // apostrophe here is punctuation, not a new quoted node.
            const tail = plainContinuation(line.raw[line.indent..]);
            if (sequenceStart(tail) or mappingColon(tail) != null) return error.InvalidFrontmatter;
            if (folded.items.len == 0) try folded.appendSlice(block.arena, value.string);
            var blanks: usize = 0;
            for (block.lines[start..block.position]) |skipped| {
                if (std.mem.trim(u8, skipped.raw, " \t").len == 0) blanks += 1;
            }
            if (blanks == 0) try folded.append(block.arena, ' ') else try folded.appendNTimes(block.arena, '\n', blanks);
            try folded.appendSlice(block.arena, tail);
            block.position += 1;
        }
        return if (folded.items.len == 0) value else .{ .string = folded.items };
    }

    fn scalar(block: *Block, header: []const u8, parent: usize) Error![]const u8 {
        const config = try Header.decode(header);
        var indent: ?usize = if (config.indent) |amount| parent + amount else null;
        var output: std.ArrayList(u8) = .empty;
        var blanks: usize = 0;
        var seen = false;
        var last_more = false;
        while (block.position < block.lines.len) {
            if (block.position % 64 == 0) try block.io.checkCancel();
            const line = block.lines[block.position];
            const base = indent orelse line.indent;
            // Once indentation is known, anything beyond it is content,
            // even when that content consists entirely of spaces or tabs.
            if ((indent == null or line.indent < base or line.raw.len == base) and
                std.mem.trim(u8, line.raw, " \t").len == 0)
            {
                block.position += 1;
                blanks += @intFromBool(line.newline);
                continue;
            }
            if (line.indent <= parent) break;
            if (line.indent < base) return error.InvalidFrontmatter;
            indent = base;
            const more = inline_yaml.space(line.raw[base]);
            if (!seen) {
                try output.appendNTimes(block.arena, '\n', blanks);
            } else if (config.fold and !last_more and !more and blanks == 0) {
                try output.append(block.arena, ' ');
            } else {
                const before = if (config.fold and !last_more and !more) blanks else blanks + 1;
                try output.appendNTimes(block.arena, '\n', before);
            }
            try output.appendSlice(block.arena, line.raw[base..]);
            blanks = 0;
            seen = true;
            last_more = more;
            block.position += 1;
        }
        const remaining = blanks + @as(usize, @intFromBool(seen));
        switch (config.chomp) {
            .keep => try output.appendNTimes(block.arena, '\n', remaining),
            .clip => if (seen and remaining > 0) try output.append(block.arena, '\n'),
            .strip => {},
        }
        return output.items;
    }
};

const Header = struct {
    fold: bool,
    indent: ?usize = null,
    chomp: enum { strip, clip, keep } = .clip,

    fn decode(source: []const u8) Error!Header {
        if (source.len == 0 or source.len > 3) return error.InvalidFrontmatter;
        var header: Header = .{ .fold = source[0] == '>' };
        for (source[1..]) |byte| switch (byte) {
            '1'...'9' => {
                if (header.indent != null) return error.InvalidFrontmatter;
                header.indent = byte - '0';
            },
            '+', '-' => {
                if (header.chomp != .clip) return error.InvalidFrontmatter;
                header.chomp = if (byte == '+') .keep else .strip;
            },
            else => return error.InvalidFrontmatter,
        };
        return header;
    }
};

fn sequenceStart(source: []const u8) bool {
    return source.len != 0 and source[0] == '-' and (source.len == 1 or inline_yaml.space(source[1]));
}

fn skipQuoted(source: []const u8, start: usize) usize {
    const quote = source[start];
    var index = start + 1;
    while (index < source.len) {
        const byte = source[index];
        index += 1;
        if (quote == '"' and byte == '\\') {
            index = @min(source.len, index + 1);
            continue;
        }
        if (byte != quote) continue;
        if (quote == '\'' and index < source.len and source[index] == '\'') {
            index += 1;
            continue;
        }
        return index;
    }
    return index;
}

const Edge = enum { comment, colon };

// A comma starts a new node only inside a flow collection. A plain
// scalar can contain both commas and apostrophes. Anchors prefix nodes.
fn findEdge(source: []const u8, edge: Edge) ?usize {
    var scope: usize = 0;
    var fresh = true; // a node may start here

    var index: usize = 0;
    while (index < source.len) {
        const byte = source[index];
        if (inline_yaml.space(byte)) {
            index += 1;
            continue;
        }
        if (edge == .comment and byte == '#' and
            (index == 0 or inline_yaml.space(source[index - 1]))) return index;
        if (fresh and (byte == '\'' or byte == '"')) {
            index = skipQuoted(source, index);
            fresh = false;
            continue;
        }
        if (fresh and byte == '&') {
            while (index < source.len and !inline_yaml.space(source[index]) and
                std.mem.indexOfScalar(u8, ",]}", source[index]) == null) index += 1;
            continue;
        }
        const spaced = index + 1 == source.len or inline_yaml.space(source[index + 1]);
        const closes = scope != 0 and (byte == ']' or byte == '}');
        if ((fresh or scope != 0) and (byte == '[' or byte == '{')) {
            scope += 1;
            fresh = true;
        } else if (closes) {
            scope -= 1;
            fresh = false;
        } else if (byte == ':' and (spaced or scope != 0)) {
            if (edge == .colon and scope == 0) return index;
            fresh = true;
        } else {
            fresh = (scope != 0 and byte == ',') or
                (fresh and scope == 0 and byte == '-' and spaced);
        }
        index += 1;
    }
    return null;
}

fn withoutComment(source: []const u8) []const u8 {
    return std.mem.trimEnd(u8, source[0 .. findEdge(source, .comment) orelse source.len], " \t");
}

fn mappingColon(source: []const u8) ?usize {
    return findEdge(source, .colon);
}

fn plainContinuation(source: []const u8) []const u8 {
    for (source, 0..) |byte, index| {
        if (byte == '#' and (index == 0 or inline_yaml.space(source[index - 1])))
            return std.mem.trimEnd(u8, source[0..index], " \t");
    }
    return std.mem.trimEnd(u8, source, " \t");
}

test "frontmatter matches the pinned failsafe YAML scalar and collection projections" {
    const cases = [_]struct { source: []const u8, expected: []const u8 }{
        .{
            .source =
            \\description: Lint the Change's targets; cold # comment
            \\flows: [coding/CommandCheck, true, null]
            \\meta:
            \\  version: 12
            \\  pairs:
            \\    - name: 'it''s safe'
            \\      items: {format: json, retries: 2}
            \\capabilities:
            \\- "fs:read:**"
            \\- 'proc:spawn:fixture # literal'
            ,
            .expected =
            \\{"description":"Lint the Change's targets; cold","flows":["coding/CommandCheck","true","null"],"meta":{"version":"12","pairs":[{"name":"it's safe","items":{"format":"json","retries":"2"}}]},"capabilities":["fs:read:**","proc:spawn:fixture # literal"]}
            ,
        },
        .{
            .source =
            \\description: >-
            \\  folds two
            \\  lines
            \\
            \\  another paragraph
            \\notes: |+
            \\  literal
            \\    child
            \\
            \\end: true
            ,
            .expected =
            \\{"description":"folds two lines\nanother paragraph","notes":"literal\n  child\n\n","end":"true"}
            ,
        },
        .{
            .source =
            \\float: 2.5
            \\name: "screen\_wide\u0020é"
            \\slash: https://example.test:8080/path
            ,
            .expected = "{\"float\":\"2.5\",\"name\":\"screen\u{00a0}wide é\",\"slash\":\"https://example.test:8080/path\"}",
        },
    };
    for (cases) |item| {
        var memory: std.heap.ArenaAllocator = .init(std.testing.allocator);
        defer memory.deinit();
        const arena = memory.allocator();
        const output = try parse(null, arena, std.testing.io, item.source);
        const actual = try std.json.Stringify.valueAlloc(arena, output, .{});
        try std.testing.expectEqualStrings(item.expected, actual);
    }
}

test "bounded YAML frontmatter refuses ambiguous keys and alias expansion" {
    for ([_][]const u8{
        "duplicate: one\nduplicate: two",
        "nested: {same: one, same: two}",
        "anchor: &self [*self]",
        "typed: !!bool true",
        "bad: [one, two",
        "description: ok\n\tbad: indent",
    }) |input| {
        var storage: std.heap.ArenaAllocator = .init(std.testing.allocator);
        defer storage.deinit();
        try std.testing.expectError(error.InvalidFrontmatter, parse(null, storage.allocator(), std.testing.io, input));
    }
}

test "frontmatter accepts shared YAML anchors within an expanded-node budget" {
    var memory: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer memory.deinit();
    const arena = memory.allocator();
    const source =
        \\shared: &model
        \\  name: fixture
        \\  tools: [scan, review]
        \\first: *model
        \\second: {mode: &mode analysis, repeated: *mode}
    ;
    const actual = try std.json.Stringify.valueAlloc(arena, try parse(null, arena, std.testing.io, source), .{});
    const expected =
        \\{"shared":{"name":"fixture","tools":["scan","review"]},"first":{"name":"fixture","tools":["scan","review"]},"second":{"mode":"analysis","repeated":"analysis"}}
    ;
    try std.testing.expectEqualStrings(expected, actual);

    var expansion: std.Io.Writer.Allocating = .init(arena);
    defer expansion.deinit();
    try expansion.writer.writeAll("first: &x0 [small]\n");
    for (1..16) |stage| try expansion.writer.print("n{d}: &x{d} [*x{d}, *x{d}]\n", .{ stage, stage, stage - 1, stage - 1 });
    try std.testing.expectError(error.InvalidFrontmatter, parse(null, arena, std.testing.io, expansion.written()));
    try std.testing.expectError(error.InvalidFrontmatter, parse(null, arena, std.testing.io, "first: *missing\n"));
}

fn expectProjection(source: []const u8, expected: []const u8) !void {
    var memory: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer memory.deinit();
    const arena = memory.allocator();
    const output = try parse(null, arena, std.testing.io, source);
    try std.testing.expectEqualStrings(expected, try std.json.Stringify.valueAlloc(arena, output, .{}));
}

test "frontmatter treats tab-only lines between entries as blank" {
    try expectProjection("first: one\n\t\nsecond: two\n  \t\nthird: three",
        \\{"first":"one","second":"two","third":"three"}
    );
}

test "frontmatter folds a blank line containing a tab inside a plain scalar" {
    try expectProjection("text: one\n  \t\n  two\nname: ok\n",
        \\{"text":"one\ntwo","name":"ok"}
    );
}

test "frontmatter refuses tabs used to indent nested content" {
    for ([_][]const u8{
        "meta:\n\tname: value",
        "items:\n\t- one",
        "meta:\n  name: one\n  \tother: two",
    }) |source| {
        var memory: std.heap.ArenaAllocator = .init(std.testing.allocator);
        defer memory.deinit();
        try std.testing.expectError(error.InvalidFrontmatter, parse(null, memory.allocator(), std.testing.io, source));
    }
}

test "frontmatter strips a comment after a comma and apostrophe in plain prose" {
    try expectProjection("description: rock, 'n roll # comment\nname: ok\n",
        \\{"description":"rock, 'n roll","name":"ok"}
    );
}

test "frontmatter strips a comment from a plain continuation starting with an apostrophe" {
    try expectProjection("description: first\n  'tis second # comment\nname: ok\n",
        \\{"description":"first 'tis second","name":"ok"}
    );
}

test "frontmatter keeps a hash inside an anchored double-quoted mapping value" {
    try expectProjection("label: &label \"scan # literal\" # comment\ncopy: *label\n",
        \\{"label":"scan # literal","copy":"scan # literal"}
    );
}

test "frontmatter keeps a hash inside an anchored single-quoted sequence item" {
    try expectProjection("labels:\n  - &one 'it''s # one'\n  - *one\n",
        \\{"labels":["it's # one","it's # one"]}
    );
}

test "frontmatter accepts colons inside plain flow mapping keys" {
    try expectProjection("permissions: {fs:read: allow, proc:spawn: deny}\n",
        \\{"permissions":{"fs:read":"allow","proc:spawn":"deny"}}
    );
}

test "frontmatter accepts colons inside compact block mapping keys" {
    try expectProjection("permissions:\n  - fs:read: allow\n    proc:spawn: deny\n",
        \\{"permissions":[{"fs:read":"allow","proc:spawn":"deny"}]}
    );
}

test "frontmatter preserves hashes, apostrophes, and tab-only content in literal scalars" {
    try expectProjection("body: |\n  # heading\n  \t\n  it's, 'n # kept\nname: ok\n",
        \\{"body":"# heading\n\t\nit's, 'n # kept\n","name":"ok"}
    );
}

test "frontmatter keeps spaces beyond block scalar indentation" {
    try expectProjection("body: |-\n  alpha\n    \n  beta\n",
        \\{"body":"alpha\n  \nbeta"}
    );
}

test "frontmatter retains compact mapping values and quoted keys" {
    try expectProjection("a: {key:value, quoted:\"text # here\", url: https://example.test, \"k:v\":1}",
        \\{"a":{"key":"value","quoted":"text # here","url":"https://example.test","k:v":"1"}}
    );
}

test "frontmatter retains single component glob values in a compact mapping" {
    try expectProjection("a: {allow:fs:*}",
        \\{"a":{"allow":"fs:*"}}
    );
}

test "frontmatter retains multi-component glob values in a compact mapping" {
    try expectProjection("a: {allow:fs:read:**}",
        \\{"a":{"allow":"fs:read:**"}}
    );
}

test "frontmatter leaves punctuation inside compact plain values unchanged" {
    try expectProjection("a: {say:note:\"hi\", pair:one:&two}",
        \\{"a":{"say":"note:\"hi\"","pair":"one:&two"}}
    );
}
