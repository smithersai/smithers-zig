//! Deterministic text and recorded-action scoring.
const std = @import("std");
const ordering = @import("../bounded_json/object_order.zig");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const unicode = @import("../unicode_nfc.zig");
const lower = @import("../targets/unicode_lower.zig");
const scorers = @import("../scorers.zig");
const common = @import("common.zig");
const link_text = @import("check_links.zig");
const text = @import("text.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;

pub const Error = link_text.Error;
pub const Link = link_text.Link;
pub const links = link_text.links;
pub const Check = struct { id: []const u8, pass: bool, detail: []const u8 };
pub const Bounds = struct { min: ?usize = null, max: ?usize = null };
pub const max_detail = 200;
pub const path_extensions: []const []const u8 = &.{ "md", "json", "ts", "tsx", "js", "yaml", "yml", "txt", "log", "jsonl" };

/// Counts Unicode word tokens in the projected prose. URLs count as one word.
pub fn words(allocator: Allocator, input: []const u8) Error!usize {
    const prose = try link_text.project(allocator, input, .words);
    defer allocator.free(prose);
    var tokens = text.Tokens.init(prose) orelse return error.InvalidText;
    var tally: usize = 0;
    while (tokens.next()) |token| {
        var runes = std.unicode.Utf8View.initUnchecked(token).iterator();
        while (runes.nextCodepoint()) |point| {
            if (unicode.isLetterOrNumber(point)) {
                tally += 1;
                break;
            }
        }
    }
    return tally;
}

pub fn length(arena: Allocator, input: []const u8, bounds: Bounds) Error!Check {
    const tally = try words(arena, input);
    return checkedCount(arena, "length", tally, "words", bounds);
}

pub fn questions(allocator: Allocator, input: []const u8) Error!usize {
    const prose = try link_text.project(allocator, input, .words);
    defer allocator.free(prose);
    var at: usize = 0;
    var count_questions: usize = 0;
    while (std.mem.findScalarPos(u8, prose, at, '?')) |mark| {
        at = mark + 1;
        while (at < prose.len and prose[at] == '?') at += 1;
        if (at == prose.len) {
            count_questions += 1;
            break;
        }
        var iter = std.unicode.Utf8View.initUnchecked(prose[at..]).iterator();
        const point = iter.nextCodepoint() orelse break;
        if (text.whitespace(point) or (point < 128 and std.mem.findScalar(u8, "\"')]*_", @intCast(point)) != null)) count_questions += 1;
    }
    return count_questions;
}

pub fn barePaths(arena: Allocator, input: []const u8) Error!Check {
    const prose = try link_text.project(arena, input, .outside_links);
    defer arena.free(prose);
    var tokens = text.Tokens.init(prose) orelse return error.InvalidText;
    var paths: std.StringArrayHashMapUnmanaged(void) = .empty;
    defer paths.deinit(arena);
    while (tokens.next()) |raw| {
        const token = std.mem.trimEnd(u8, std.mem.trimStart(u8, raw, "`'\"([{<*_"), "`'\")]}>*_.,;:!?");
        if (link_text.schemeEnd(token)) |scheme| {
            if (std.mem.startsWith(u8, token[scheme..], "//")) continue;
        }
        const absolute = std.mem.startsWith(u8, token, "/Users/") or std.mem.startsWith(u8, token, "/home/") or std.mem.startsWith(u8, token, "~/");
        if (absolute or (std.mem.containsAtLeast(u8, token, 1, "/") and fileExtension(token))) {
            try paths.put(arena, token, {});
        }
    }
    if (paths.count() == 0) return .{ .id = "bare-paths", .pass = true, .detail = "none found" };
    return quotedDetail(arena, "bare-paths", "found: ", paths.keys());
}

fn fileExtension(token: []const u8) bool {
    const dot = std.mem.findScalarLast(u8, token, '.') orelse return false;
    const suffix = token[dot + 1 ..];
    for (path_extensions) |extension| if (std.ascii.eqlIgnoreCase(extension, suffix)) return true;
    return false;
}

pub const Action = struct { tool: []const u8, input: Json };
pub const Requirement = struct {
    name: []const u8,
    expected: union(enum) { string: []const u8, number: f64, boolean: bool, any_of: []const []const u8 },
};
pub const CountSpec = struct {
    tool: []const u8,
    where: ?[]const Requirement = null,
    bounds: Bounds = .{},
    id: ?[]const u8 = null,
};

pub fn count(arena: Allocator, actions: []const Action, spec: CountSpec) Error!Check {
    var tally: usize = 0;
    for (actions) |action| {
        if (std.mem.eql(u8, action.tool, spec.tool) and try satisfies(arena, action.input, spec.where)) tally += 1;
    }
    const id = spec.id orelse try std.fmt.allocPrint(arena, "count:{s}", .{spec.tool});
    const unit = try std.fmt.allocPrint(arena, "{s} calls", .{spec.tool});
    defer arena.free(unit);
    return checkedCount(arena, id, tally, unit, .{
        .min = spec.bounds.min orelse (if (spec.bounds.max == null) @as(usize, 1) else 0),
        .max = spec.bounds.max,
    });
}

fn satisfies(allocator: Allocator, value: Json, where: ?[]const Requirement) Error!bool {
    const requirements = where orelse return true;
    if (value != .object and value != .array) return false;
    for (requirements) |field| {
        const actual = if (value == .object) value.object.get(field.name) orelse return false else block: {
            if (std.mem.eql(u8, field.name, "length")) break :block Json{ .integer = @intCast(value.array.items.len) };
            const index = ordering.propertyIndex(field.name);
            if (index == std.math.maxInt(u32) or index >= value.array.items.len) return false;
            break :block value.array.items[index];
        };
        switch (field.expected) {
            .boolean => |expected| if (actual != .bool or actual.bool != expected) return false,
            .number => |expected| {
                const actual_number = if (actual == .float) actual.float else common.number(actual) orelse return false;
                if (actual_number != expected) return false;
            },
            .string => |expected| {
                if (actual != .string or !try stringEquals(allocator, actual.string, expected)) return false;
            },
            .any_of => |options| {
                if (actual != .string) return false;
                for (options) |expected| {
                    if (try stringEquals(allocator, actual.string, expected)) break;
                } else return false;
            },
        }
    }
    return true;
}

fn stringEquals(allocator: Allocator, a: []const u8, b: []const u8) Error!bool {
    if (!std.unicode.utf8ValidateSlice(a) or !std.unicode.utf8ValidateSlice(b)) return error.InvalidText;
    const left = try lower.lower(allocator, a);
    defer allocator.free(left);
    const right = try lower.lower(allocator, b);
    defer allocator.free(right);
    return std.mem.eql(u8, left, right);
}

fn checkedCount(arena: Allocator, id: []const u8, tally: usize, unit: []const u8, bounds: Bounds) Error!Check {
    if (bounds.min) |min| {
        if (tally < min) return .{ .id = id, .pass = false, .detail = try clipped(arena, try std.fmt.allocPrint(arena, "{d} {s} < {d}", .{ tally, unit, min })) };
    }
    if (bounds.max) |max| {
        if (tally > max) return .{ .id = id, .pass = false, .detail = try clipped(arena, try std.fmt.allocPrint(arena, "{d} {s} > {d}", .{ tally, unit, max })) };
    }
    return .{ .id = id, .pass = true, .detail = try clipped(arena, try std.fmt.allocPrint(arena, "{d} {s}", .{ tally, unit })) };
}

fn quotedDetail(arena: Allocator, id: []const u8, prefix: []const u8, tokens: []const []const u8) Error!Check {
    var detail: Io.Writer.Allocating = .init(arena);
    defer detail.deinit();
    detail.writer.writeAll(prefix) catch return error.OutOfMemory;
    for (tokens, 0..) |token, index| {
        if (index != 0) detail.writer.writeAll(", ") catch return error.OutOfMemory;
        canonical.writeWith(arena, &detail.writer, .{ .string = token }, .{ .lone_surrogates = .escape }) catch |err| switch (err) {
            error.OutOfMemory, error.WriteFailed => return error.OutOfMemory,
            else => return error.InvalidText,
        };
        if (detail.written().len > max_detail * 4) break;
    }
    return .{ .id = id, .pass = false, .detail = try clipped(arena, try detail.toOwnedSlice()) };
}

/// The source check details count UTF-16 units and retain whole code points.
fn clipped(arena: Allocator, detail: []const u8) Error![]const u8 {
    const units = std.unicode.calcWtf16LeLen(detail) catch return error.InvalidText;
    if (units <= max_detail) return detail;
    var iter = std.unicode.Wtf8View.initUnchecked(detail).iterator();
    var kept: usize = 0;
    while (true) {
        const boundary = iter.i;
        const point = iter.nextCodepoint() orelse return detail;
        kept += if (point > 0xffff) @as(usize, 2) else 1;
        if (kept >= max_detail) return std.mem.concat(arena, u8, &.{ detail[0..boundary], "…" });
    }
}

pub const Summary = struct { score: f64, pass: bool, failed: []const Check };
pub fn all(allocator: Allocator, checks: []const Check) Allocator.Error!Summary {
    var failed: std.ArrayList(Check) = .empty;
    defer failed.deinit(allocator);
    for (checks) |check| if (!check.pass) try failed.append(allocator, check);
    const score = if (checks.len == 0) 1 else @as(f64, @floatFromInt(checks.len - failed.items.len)) / @as(f64, @floatFromInt(checks.len));
    return .{ .score = score, .pass = failed.items.len == 0, .failed = try failed.toOwnedSlice(allocator) };
}

pub const Evaluator = struct {
    context: ?*anyopaque,
    checks: *const fn (?*anyopaque, Allocator, Io, common.Input) (common.EvalError || error{InvalidText})![]const Check,
};

/// The injected evaluator is borrowed for the life of the scorer.
pub fn scorer(allocator: Allocator, digest: crypto.Digest, declaration: scorers.Declaration, evaluate: *Evaluator) common.Error!scorers.Scorer {
    return scorers.make(allocator, digest, .{ .declaration = declaration, .score = .{ .context = evaluate, .score = evaluateChecks } });
}

fn evaluateChecks(context: ?*anyopaque, arena: Allocator, io: Io, input: common.Input) common.EvalError!common.Outcome {
    const evaluator: *const Evaluator = @ptrCast(@alignCast(context orelse return common.failed(.invalid_declaration, "The checks service is missing")));
    const checks = evaluator.checks(evaluator.context, arena, io, input) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |cause| return cause,
        error.InvalidText => return common.failed(.invalid_request, "A check input was not valid UTF-8"),
    };
    const summary = try all(arena, checks);
    defer arena.free(summary.failed);
    var reason: Io.Writer.Allocating = .init(arena);
    defer reason.deinit();
    reason.writer.print("{d}/{d} checks passed", .{ checks.len - summary.failed.len, checks.len }) catch return error.OutOfMemory;
    for (summary.failed) |failed| {
        reason.writer.print("; {s}: {s}", .{ failed.id, failed.detail }) catch return error.OutOfMemory;
    }
    var rows = try std.json.Array.initCapacity(arena, checks.len);
    for (checks) |check| {
        var row: std.json.ObjectMap = .empty;
        try row.ensureTotalCapacity(arena, 3);
        row.putAssumeCapacity("id", .{ .string = check.id });
        row.putAssumeCapacity("pass", .{ .bool = check.pass });
        row.putAssumeCapacity("detail", .{ .string = check.detail });
        rows.appendAssumeCapacity(.{ .object = row });
    }
    var meta: std.json.ObjectMap = .empty;
    try meta.ensureTotalCapacity(arena, 2);
    meta.putAssumeCapacity("pass", .{ .bool = summary.pass });
    meta.putAssumeCapacity("checks", .{ .array = rows });
    return .{ .scored = .{ .score = summary.score, .reason = try reason.toOwnedSlice(), .meta = .{ .object = meta } } };
}

test "checks preserve Slack and Markdown labels and strip only bare URL wrappers" {
    const allocator = std.testing.allocator;
    const options = [_]struct { raw: []const u8, expected: usize }{
        .{ .raw = "", .expected = 0 },
        .{ .raw = "  Hello,   world — 42 !  ", .expected = 3 },
        .{ .raw = "See <https://example.com/a/b|the design doc> now", .expected = 5 },
        .{ .raw = "See [the design doc](https://example.com/a/b) now", .expected = 5 },
        .{ .raw = "See <https://example.com/a/b> now", .expected = 2 },
        .{ .raw = "See https://example.com/a/b now", .expected = 3 },
    };
    for (options) |fixture| try std.testing.expectEqual(fixture.expected, try words(allocator, fixture.raw));
    const found = try links(allocator, "See <https://a.example/x>, <https://a.example/x|the doc>, <@U123>, " ++
        "[Foo](https://en.wikipedia.org/wiki/Foo_(bar)) and **`{https://example.com/users/alice_}`**.");
    defer allocator.free(found);
    try std.testing.expectEqual(@as(usize, 3), found.len);
    try std.testing.expectEqualStrings("the doc", found[0].label.?);
    try std.testing.expectEqualStrings("https://en.wikipedia.org/wiki/Foo_(bar)", found[1].url);
    try std.testing.expectEqualStrings("Foo", found[1].label.?);
    try std.testing.expectEqualStrings("https://example.com/users/alice_", found[2].url);
}

test "checks count questions in prose and file paths only outside links" {
    const allocator = std.testing.allocator;
    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    const arena = memory.allocator();
    try std.testing.expectEqual(@as(usize, 2), try questions(allocator, "[Ready?](https://example.test/?q=1) Are you sure?? _"));
    try std.testing.expectEqual(@as(usize, 0), try questions(allocator, "Read https://example.test/?q=1 then continue."));
    try std.testing.expectEqualStrings("found: \"/home/demo\", \"src/file.ZIG.json\"", (try barePaths(
        arena,
        "See /home/demo, [file](./docs/Foo_(bar).md), https://demo.test/a.md, and src/file.ZIG.json.",
    )).detail);
    try std.testing.expect((try barePaths(arena, "[spec](./docs/Foo_(bar).md), a/b and <file:///home/user/a.md|/home/user/a.md>")).pass);
    try std.testing.expectEqualStrings("4 words < 5", (try length(arena, "one two three four", .{ .min = 5 })).detail);
}

test "checks filter actions by strict values and grade caller-provided checks" {
    const Fixture = struct {
        fn run(_: ?*anyopaque, arena: Allocator, _: Io, _: common.Input) (common.EvalError || error{InvalidText})![]const Check {
            const scores = try arena.alloc(Check, 2);
            scores[0] = try length(arena, "one two", .{ .min = 2 });
            scores[1] = try length(arena, "one", .{ .min = 2 });
            return scores;
        }
    };
    const allocator = std.testing.allocator;
    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    const arena = memory.allocator();
    const opened = try std.json.parseFromSliceLeaky(Json, arena, "{\"path\":\"ÉTAPE\",\"ok\":true,\"retries\":1}", .{});
    const failed = try std.json.parseFromSliceLeaky(Json, arena, "{\"path\":\"étape\",\"ok\":1,\"retries\":\"1\"}", .{});
    const check = try count(arena, &.{
        .{ .tool = "read", .input = opened },
        .{ .tool = "read", .input = failed },
        .{ .tool = "other", .input = opened },
    }, .{ .tool = "read", .where = &.{
        .{ .name = "path", .expected = .{ .any_of = &.{ "wrong", "étape" } } },
        .{ .name = "ok", .expected = .{ .boolean = true } },
        .{ .name = "retries", .expected = .{ .number = 1 } },
    }, .bounds = .{ .max = 0 } });
    try std.testing.expectEqualStrings("count:read", check.id);
    try std.testing.expectEqualStrings("1 read calls > 0", check.detail);
    try std.testing.expect(!check.pass);
    var evaluator: Evaluator = .{ .context = null, .checks = Fixture.run };
    const configured = try scorer(allocator, .standard, .{ .id = "checks", .version = "1" }, &evaluator);
    var scored = try configured.score(allocator, std.testing.io, .{ .input = .null, .output = .null });
    defer scored.deinit();
    try std.testing.expectEqual(@as(f64, 0.5), scored.outcome.scored.score);
    try std.testing.expectEqualStrings("1/2 checks passed; length: 1 words < 2", scored.outcome.scored.reason.?);
    try std.testing.expectEqual(@as(usize, 2), scored.outcome.scored.meta.?.object.get("checks").?.array.items.len);
}
