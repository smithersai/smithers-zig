//! Failsafe YAML for Agent Skills frontmatter, matched to the pinned parser.
//! Input accepted here has the value the pin gives it. Input with no native
//! JSON value, more than one document, or more than the bounds is refused.
const std = @import("std");
const skill = @import("skill.zig");
const syntax = @import("yaml/parse.zig");
const text = @import("yaml/text.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Error = syntax.Error;

pub const max_bytes = syntax.max_bytes;
pub const max_lines = syntax.max_lines;
pub const max_nodes = syntax.max_nodes;
pub const max_depth = syntax.max_depth;
pub const max_anchors = syntax.max_anchors;
pub const max_key_bytes = syntax.max_key_bytes;
/// The pinned resource guard on aliases that repeat one anchored value.
pub const max_alias_count = 100;

/// Reports every refusal with the generic frontmatter message.
pub const parser: skill.FrontmatterParser = .{ .context = null, .parse = parse };

/// Keeps the message of the latest refusal for one caller. The message borrows
/// this value, names a line and column where the syntax fails, and never
/// quotes source text.
pub const Report = struct {
    buffer: [200]u8 = undefined,
    length: usize = 0,

    /// The report must stay at its address while the parser is in use.
    pub fn frontmatter(report: *Report) skill.FrontmatterParser {
        return .{ .context = report, .parse = parse, .explain = explain };
    }

    pub fn message(report: *const Report) ?[]const u8 {
        return if (report.length == 0) null else report.buffer[0..report.length];
    }

    fn explain(context: ?*anyopaque) ?[]const u8 {
        const report: *const Report = @ptrCast(@alignCast(context.?));
        return report.message();
    }

    fn record(report: *Report, source: []const u8, refusal: syntax.Refusal) void {
        var writer: std.Io.Writer = .fixed(&report.buffer);
        // Every summary is fixed text that fits with its position.
        write(&writer, source, refusal) catch unreachable;
        report.length = writer.end;
    }

    fn write(writer: *std.Io.Writer, source: []const u8, refusal: syntax.Refusal) std.Io.Writer.Error!void {
        try writer.writeAll(refusal.summary);
        const before = source[0 .. refusal.offset orelse return];
        const line = std.mem.countScalar(u8, before, '\n') + 1;
        const start = if (std.mem.findScalarLast(u8, before, '\n')) |edge| edge + 1 else 0;
        try writer.print(" at line {d}, column {d}", .{ line, text.utf16Length(before[start..]) + 1 });
    }
};

fn parse(context: ?*anyopaque, arena: Allocator, io: std.Io, source: []const u8) Error!Json {
    try io.checkCancel();
    const report: ?*Report = if (context) |pointer| @ptrCast(@alignCast(pointer)) else null;
    if (report) |sink| sink.length = 0;
    var tree: syntax.Parser = .{ .arena = arena, .io = io, .source = source };
    return project(&tree) catch |err| {
        if (err == error.InvalidFrontmatter) if (report) |sink| sink.record(tree.source, tree.refusal.?);
        return err;
    };
}

fn project(tree: *syntax.Parser) Error!Json {
    const root = try tree.document();
    // The caller owns the refusal of a document that is not a mapping.
    if (root.value != .mapping) return .null;
    if (tree.collection_key) return tree.fail(null, "Skill frontmatter mapping keys must be scalar strings");
    var projection: Projection = .{ .tree = tree };
    const value = try projection.node(root, 0);
    if (projection.refused) |summary| return tree.fail(null, summary);
    return value;
}

/// Converts the tree in document order. Aliases share the anchored value and
/// charge its whole expansion.
const Projection = struct {
    tree: *syntax.Parser,
    nodes: usize = 0,
    anchored: std.AutoHashMapUnmanaged(*const syntax.Node, Anchored) = .empty,
    /// The first reserved key or recursive alias. Conversion failures take precedence.
    refused: ?[]const u8 = null,

    const Anchored = struct {
        /// Null while the anchored collection is being converted.
        value: ?Json = null,
        count: usize = 1,
        weight: usize = 0,
    };

    fn node(projection: *Projection, source: *const syntax.Node, depth: usize) Error!Json {
        const arena = projection.tree.arena;
        try projection.charge(depth);
        if (source.anchored) try projection.anchored.put(arena, source, .{});
        const value: Json = switch (source.value) {
            .scalar => |scalar| .{ .string = scalar },
            .alias => |target| return projection.alias(target orelse return projection.unconvertible(), depth),
            .sequence => |items| list: {
                var values: std.json.Array = try .initCapacity(arena, items.items.len);
                for (items.items) |item| values.appendAssumeCapacity(try projection.node(item, depth + 1));
                break :list .{ .array = values };
            },
            .mapping => |mapping| object: {
                var fields: std.json.ObjectMap = .empty;
                try fields.ensureTotalCapacity(arena, mapping.pairs.items.len);
                for (mapping.pairs.items) |pair| {
                    const name = (try projection.node(pair.key, depth + 1)).string;
                    projection.reserved(name);
                    const field: Json = if (pair.value) |child|
                        try projection.node(child, depth + 1)
                    else missing: {
                        try projection.charge(depth + 1);
                        break :missing .null;
                    };
                    fields.putAssumeCapacity(name, field);
                }
                break :object .{ .object = fields };
            },
        };
        if (source.anchored) projection.anchored.getPtr(source).?.value = value;
        return value;
    }

    fn alias(projection: *Projection, target: *const syntax.Node, depth: usize) Error!Json {
        const anchored = projection.anchored.getPtr(target).?;
        anchored.count += 1;
        if (anchored.weight == 0) anchored.weight = projection.weight(target);
        if (anchored.count * anchored.weight > max_alias_count) return projection.unconvertible();
        const value = anchored.value orelse {
            if (projection.refused == null) projection.refused = "Skill frontmatter must not contain a recursive alias";
            return .null;
        };
        try projection.expand(value, depth);
        return value;
    }

    /// The most repeated alias below an anchored node, or one for a plain value.
    fn weight(projection: *const Projection, source: *const syntax.Node) usize {
        var most: usize = 0;
        switch (source.value) {
            .scalar => return 1,
            .alias => |target| {
                const anchored = projection.anchored.get(target orelse return 0) orelse return 0;
                return anchored.count * anchored.weight;
            },
            .sequence => |items| for (items.items) |item| {
                most = @max(most, projection.weight(item));
            },
            .mapping => |mapping| for (mapping.pairs.items) |pair| {
                most = @max(most, if (pair.value) |child| projection.weight(child) else 1, 1);
            },
        }
        return most;
    }

    fn expand(projection: *Projection, value: Json, depth: usize) Error!void {
        switch (value) {
            .array => |list| for (list.items) |child| {
                try projection.charge(depth + 1);
                try projection.expand(child, depth + 1);
            },
            .object => |fields| for (fields.values()) |child| {
                try projection.charge(depth + 1);
                try projection.charge(depth + 1);
                try projection.expand(child, depth + 1);
            },
            else => {},
        }
    }

    fn charge(projection: *Projection, depth: usize) Error!void {
        if (projection.nodes == max_nodes or depth >= max_depth)
            return projection.tree.fail(null, "Skill frontmatter exceeds the native YAML limits");
        projection.nodes += 1;
        if (projection.nodes % 256 == 0) try projection.tree.io.checkCancel();
    }

    fn reserved(projection: *Projection, name: []const u8) void {
        if (projection.refused != null) return;
        inline for (.{ "__proto__", "constructor", "prototype" }) |key| {
            if (std.mem.eql(u8, name, key)) projection.refused = "Skill frontmatter must not use the reserved key " ++ key;
        }
    }

    fn unconvertible(projection: *Projection) error{InvalidFrontmatter} {
        return projection.tree.fail(null, "Skill frontmatter could not be parsed or converted from YAML");
    }
};

const testing = std.testing;
const vectors = @import("yaml/vectors.zig");

fn expectValue(expected: Json, actual: Json) !void {
    switch (expected) {
        .object => |fields| {
            try testing.expect(actual == .object);
            try testing.expectEqual(fields.count(), actual.object.count());
            for (fields.keys(), fields.values()) |key, value|
                try expectValue(value, actual.object.get(key) orelse return error.TestExpectedEqual);
        },
        .array => |items| {
            try testing.expect(actual == .array);
            try testing.expectEqual(items.items.len, actual.array.items.len);
            for (items.items, actual.array.items) |left, right| try expectValue(left, right);
        },
        .string => |text_value| {
            try testing.expect(actual == .string);
            try testing.expectEqualStrings(text_value, actual.string);
        },
        else => try testing.expectEqual(expected, actual),
    }
}

/// The refusal message, or null when the source is accepted.
fn refusedWith(arena: Allocator, report: *Report, source: []const u8) !?[]const u8 {
    const adapter = report.frontmatter();
    const value = adapter.parse(adapter.context, arena, testing.io, source) catch |err| switch (err) {
        error.InvalidFrontmatter => return report.message().?,
        else => return err,
    };
    try testing.expectEqual(null, report.message());
    return if (value == .object) null else "Skill frontmatter must be a YAML mapping";
}

test "frontmatter YAML has the pinned value for every accepted vector" {
    for (vectors.accepted) |vector| {
        errdefer std.debug.print("source: {s}\n", .{vector[0]});
        var storage: std.heap.ArenaAllocator = .init(testing.allocator);
        defer storage.deinit();
        const arena = storage.allocator();
        const expected = try std.json.parseFromSliceLeaky(Json, arena, vector[1], .{});
        try expectValue(expected, try parse(null, arena, testing.io, vector[0]));
        if (std.mem.findScalar(u8, vector[0], '\r') != null) continue;
        const crlf = try std.mem.replaceOwned(u8, arena, vector[0], "\n", "\r\n");
        try expectValue(expected, try parse(null, arena, testing.io, crlf));
    }
}

test "frontmatter YAML refuses malformed and unconvertible vectors with a located message" {
    inline for (.{ vectors.refused, vectors.stricter }) |list| for (list) |vector| {
        errdefer std.debug.print("source: {s}\n", .{vector[0]});
        var storage: std.heap.ArenaAllocator = .init(testing.allocator);
        defer storage.deinit();
        var report: Report = .{};
        const message = try refusedWith(storage.allocator(), &report, vector[0]);
        try testing.expectEqualStrings(vector[1], message orelse return error.TestUnexpectedResult);
    };
}

test "frontmatter YAML refuses invalid UTF-8 and control characters" {
    var storage: std.heap.ArenaAllocator = .init(testing.allocator);
    defer storage.deinit();
    var report: Report = .{};
    for ([_][2][]const u8{
        .{ "a: \xff", "Skill frontmatter must be valid UTF-8" },
        .{ "a: \xed\xa0\x80", "Skill frontmatter must be valid UTF-8" },
        .{ "a: b\n\u{e9}: \x00", "Control characters are not allowed at line 2, column 4" },
        .{ "a: 'b\x7f'", "Control characters are not allowed at line 1, column 6" },
        .{ "a: b\rc: d", "Control characters are not allowed at line 1, column 5" },
        .{ "a: b\r", "Control characters are not allowed at line 1, column 5" },
    }) |vector| {
        const message = try refusedWith(storage.allocator(), &report, vector[0]);
        try testing.expectEqualStrings(vector[1], message.?);
    }
}

fn repeated(arena: Allocator, head: []const u8, item: []const u8, count: usize, tail: []const u8) ![]const u8 {
    var output: std.ArrayList(u8) = .empty;
    try output.appendSlice(arena, head);
    for (0..count) |_| try output.appendSlice(arena, item);
    try output.appendSlice(arena, tail);
    return output.items;
}

test "frontmatter YAML admits each bound and refuses one more" {
    var storage: std.heap.ArenaAllocator = .init(testing.allocator);
    defer storage.deinit();
    const arena = storage.allocator();
    const exceeded = "Skill frontmatter exceeds the native YAML limits";
    const long_key = "The : indicator must be at most 1024 chars after the start of an implicit block mapping key at line 1, column 1";
    const alias_refusal = "Skill frontmatter could not be parsed or converted from YAML";
    const Case = struct { head: []const u8, item: []const u8, count: usize, tail: []const u8 = "", message: []const u8 = exceeded };
    for ([_]Case{
        .{ .head = "a: ", .item = "b", .count = max_bytes - 3 },
        .{ .head = "a: b", .item = "\n", .count = max_lines - 1 },
        // The mapping, its key and the sequence take three nodes.
        .{ .head = "a: [", .item = "b,", .count = max_nodes - 3, .tail = "]" },
        .{ .head = "a:\n", .item = "- b\n", .count = max_nodes - 3 },
        // The anchored value itself is the first of the 100 counted uses.
        .{ .head = "a: &x [b, b, b, b, b, b, b, b, b, b]\nc: [", .item = "*x, ", .count = 99, .tail = "]", .message = alias_refusal },
        .{ .head = "? ", .item = "k", .count = max_key_bytes, .tail = "\n: v" },
        .{ .head = "", .item = "k", .count = 1024, .tail = ": v", .message = long_key },
        // The key limit counts UTF-16 units, two for each of these.
        .{ .head = "", .item = "\u{1f600}", .count = 512, .tail = ": v", .message = long_key },
        .{ .head = "a: &", .item = "x", .count = syntax.max_anchor_bytes, .tail = " b" },
    }) |case| {
        errdefer std.debug.print("case: {s}...\n", .{case.head});
        var report: Report = .{};
        const admitted = try repeated(arena, case.head, case.item, case.count, case.tail);
        try testing.expectEqual(null, try refusedWith(arena, &report, admitted));
        const refused = try repeated(arena, case.head, case.item, case.count + 1, case.tail);
        try testing.expectEqualStrings(case.message, (try refusedWith(arena, &report, refused)).?);
    }

    for ([_]usize{ max_depth - 2, max_depth - 1 }, [_]bool{ true, false }) |depth, admitted| {
        const flow = try repeated(arena, try repeated(arena, "a: ", "[", depth, "b"), "]", depth, "");
        const compact = try repeated(arena, "a:\n  ", "- ", depth, "b");
        for ([_][]const u8{ flow, compact }) |source| {
            var report: Report = .{};
            const message = try refusedWith(arena, &report, source);
            if (admitted) try testing.expectEqual(null, message) else try testing.expectEqualStrings(exceeded, message.?);
        }
    }

    var anchors: std.Io.Writer.Allocating = .init(arena);
    var report: Report = .{};
    for (0..max_anchors) |index| try anchors.writer.print("k{d}: &x{d} v\n", .{ index, index });
    try testing.expectEqual(null, try refusedWith(arena, &report, anchors.written()));
    try anchors.writer.writeAll("again: &x0 v\n");
    try testing.expectEqual(null, try refusedWith(arena, &report, anchors.written()));
    try anchors.writer.writeAll("more: &y v\n");
    try testing.expectEqualStrings(exceeded, (try refusedWith(arena, &report, anchors.written())).?);
}

test "alias expansion stops at the pinned count and the node budget" {
    var storage: std.heap.ArenaAllocator = .init(testing.allocator);
    defer storage.deinit();
    const arena = storage.allocator();
    var report: Report = .{};
    const unconvertible = "Skill frontmatter could not be parsed or converted from YAML";
    const nested = "a: &a [x, x]\nb: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]\nc: [";
    // `b` repeats `a` nine times, so its tenth use counts ten times ten.
    try testing.expectEqual(null, try refusedWith(arena, &report, nested ++ "*b, *b, *b, *b, *b, *b, *b, *b, *b]"));
    try testing.expectEqualStrings(unconvertible, (try refusedWith(arena, &report, nested ++ "*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]")).?);

    var doubled: std.Io.Writer.Allocating = .init(arena);
    try doubled.writer.writeAll("n0: &x0 [small]\n");
    for (1..24) |stage| try doubled.writer.print("n{d}: &x{d} [*x{d}, *x{d}]\n", .{ stage, stage, stage - 1, stage - 1 });
    try testing.expectEqualStrings(unconvertible, (try refusedWith(arena, &report, doubled.written())).?);

    // Empty collections never reach the pinned count, but each use charges its items.
    const wide = try repeated(arena, "a: &x [", "[], ", 500, "]\nb: [*x, *x, *x, *x, *x, *x, *x, *x]");
    try testing.expectEqualStrings("Skill frontmatter exceeds the native YAML limits", (try refusedWith(arena, &report, wide)).?);
}

test "skill parsing reports the frontmatter reason to the parser's owner" {
    const allocator = testing.allocator;
    const accepted_source =
        \\---
        \\name: &name fixture
        \\description: >-
        \\  Folds two
        \\  lines
        \\allowed-tools: "Read
        \\  Grep"
        \\metadata: {owner: *name,
        \\  tier: !!str 1}
        \\---
        \\Body
        \\
    ;
    var report: Report = .{};
    const adapter = report.frontmatter();
    const cases = [_]struct { source: []const u8, message: []const u8 }{
        .{
            .source = "---\nname: fixture\ndescription: d\nsecret: hunter2: x\n---\n",
            .message = "Nested mappings are not allowed in compact mappings at line 3, column 9",
        },
        .{
            .source = "---\nname: fixture\ndescription: {constructor: d}\n---\n",
            .message = "Skill frontmatter must not use the reserved key constructor",
        },
        .{ .source = "---\n- name\n---\n", .message = "Skill frontmatter must be a YAML mapping" },
    };
    for (cases) |case| {
        const refused = (try skill.parseSkill(allocator, testing.io, adapter, case.source)).refused;
        try testing.expectEqual(.skill_invalid_frontmatter, refused.code);
        try testing.expectEqualStrings(case.message, refused.message);
        const generic = (try skill.parseSkill(allocator, testing.io, parser, case.source)).refused;
        try testing.expectEqual(.skill_invalid_frontmatter, generic.code);
        try testing.expect(std.mem.find(u8, generic.message, " at line ") == null);

        var document = (try skill.parseSkill(allocator, testing.io, adapter, accepted_source)).ok;
        defer document.deinit();
        try testing.expectEqual(null, report.message());
        try testing.expectEqualStrings("Folds two lines", document.frontmatter.description);
        try testing.expectEqual(@as(usize, 2), document.frontmatter.allowed_tools.len);
        const metadata = document.frontmatter.extra.get("metadata").?.object;
        try testing.expectEqualStrings("fixture", metadata.get("owner").?.string);
        try testing.expectEqualStrings("1", metadata.get("tier").?.string);
        try testing.expectEqualStrings("Body\n", document.body);
    }
}

test "frontmatter YAML releases every allocation when one fails" {
    const Fixture = struct {
        fn run(allocator: Allocator) !void {
            var report: Report = .{};
            const source = "---\nname: fixture\ndescription: |\n  one\n   two\n\nmetadata: &m {a: 'b\n  c', \"\\u0064\": e}\n" ++
                "again: [*m, !!str f,\n  ? g : [h]]\n---\nBody\n";
            var result = try skill.parseSkill(allocator, testing.io, report.frontmatter(), source);
            result.ok.deinit();
            const refused = try skill.parseSkill(allocator, testing.io, report.frontmatter(), "---\na: [b, c\n---\n");
            try testing.expectEqualStrings("Flow sequence must end with a ] at line 2, column 1", refused.refused.message);
        }
    };
    try testing.checkAllAllocationFailures(testing.allocator, Fixture.run, .{});
}
