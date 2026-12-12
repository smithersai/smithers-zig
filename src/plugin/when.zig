//! Closed conjunction grammar for contribution conditions.
const std = @import("std");
const schema = @import("manifest_schema.zig");
const data = @import("json_data.zig");

const Allocator = std.mem.Allocator;
const Object = std.json.ObjectMap;

pub const Term = union(enum) { view: []const u8, item: []const u8, focus };
pub const Clause = struct { negated: bool, term: Term };
pub const When = struct {
    clauses: []const Clause,

    pub fn evaluate(condition: When, context: Context) bool {
        for (condition.clauses) |clause| {
            const holds = switch (clause.term) {
                .view => |name| if (context.view) |current| std.mem.eql(u8, current, name) else false,
                .item => |name| if (context.item) |current| truthy(current.get(name) orelse .null) else false,
                .focus => context.focus_input,
            };
            if (holds == clause.negated) return false;
        }
        return true;
    }

    pub fn view(condition: When) ?[]const u8 {
        for (condition.clauses) |clause| {
            if (!clause.negated and clause.term == .view) return clause.term.view;
        }
        return null;
    }
};

pub const Context = struct { view: ?[]const u8 = null, item: ?Object = null, focus_input: bool };
pub const Result = union(enum) { ok: When, failure: []const u8 };
pub const always: When = .{ .clauses = &.{} };

/// The result borrows the supplied arena. Parsed terms are detached from text.
pub fn parse(arena: Allocator, text: []const u8) Allocator.Error!Result {
    if (trim(text).len == 0) return .{ .ok = always };
    var clauses: std.ArrayList(Clause) = .empty;
    var parts = std.mem.splitSequence(u8, text, "&&");
    while (parts.next()) |raw| {
        const trimmed = trim(raw);
        const negated = std.mem.startsWith(u8, trimmed, "!");
        var term = parseTerm(if (negated) trim(trimmed[1..]) else trimmed) orelse
            return .{ .failure = try std.fmt.allocPrint(arena, "clause {d} is outside the when grammar", .{clauses.items.len + 1}) };
        switch (term) {
            .view => |*name| name.* = try arena.dupe(u8, name.*),
            .item => |*name| name.* = try arena.dupe(u8, name.*),
            .focus => {},
        }
        try clauses.append(arena, .{ .negated = negated, .term = term });
    }
    return .{ .ok = .{ .clauses = try clauses.toOwnedSlice(arena) } };
}

fn parseTerm(text: []const u8) ?Term {
    if (std.mem.eql(u8, text, "focus.input")) return .focus;
    if (std.mem.startsWith(u8, text, "item.")) {
        const field = text["item.".len..];
        return if (schema.matches(.field, field)) .{ .item = field } else null;
    }
    if (!std.mem.startsWith(u8, text, "view")) return null;
    const rest = trim(text["view".len..]);
    if (!std.mem.startsWith(u8, rest, "==")) return null;
    const name = trim(rest[2..]);
    return if (schema.matches(.qualified, name)) .{ .view = name } else null;
}

fn trim(text: []const u8) []const u8 {
    const valid = std.unicode.Utf8View.init(text) catch return text;
    var iter = valid.iterator();
    var start: ?usize = null;
    var end: usize = 0;
    while (iter.i < text.len) {
        const index = iter.i;
        const codepoint = iter.nextCodepoint() orelse break;
        switch (codepoint) {
            0x09...0x0d, 0x20, 0xa0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => continue,
            else => {},
        }
        if (start == null) start = index;
        end = iter.i;
    }
    const first = start orelse return "";
    return text[first..end];
}

fn truthy(value: std.json.Value) bool {
    return switch (value) {
        .null => false,
        .bool => |flag| flag,
        .string => |string| string.len != 0,
        .object, .array => true,
        .float, .integer, .number_string => numeric: {
            const n = data.number(value) orelse break :numeric false;
            break :numeric n != 0 and !std.math.isNan(n);
        },
    };
}

test "plugin when preserves Unicode whitespace, own fields, and the first positive view" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const condition = (try parse(allocator, "!view == dd/v && view\u{a0}==\u{feff}queue/queue && item.question && ! focus.input")).ok;
    try std.testing.expectEqualStrings("queue/queue", condition.view().?);
    var item: Object = .{};
    try item.put(allocator, "question", .{ .integer = 1 });
    try std.testing.expect(condition.evaluate(.{ .view = "queue/queue", .item = item, .focus_input = false }));
    try std.testing.expect(!condition.evaluate(.{ .view = "queue/queue", .item = item, .focus_input = true }));
    const inherited = (try parse(allocator, "item.constructor")).ok;
    try std.testing.expect(!inherited.evaluate(.{ .item = item, .focus_input = false }));
    try std.testing.expectEqualStrings("clause 2 is outside the when grammar", (try parse(allocator, "focus.input && item.a || item.b")).failure);
    try std.testing.expect((try parse(allocator, "\u{3000}\t")).ok.evaluate(.{ .focus_input = true }));
}
