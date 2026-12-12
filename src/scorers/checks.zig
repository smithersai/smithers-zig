//! Deterministic text and recorded-action scoring.
const std = @import("std");
const ordering = @import("../bounded_json/object_order.zig");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const unicode = @import("check_unicode.zig");
const lower = @import("../targets/unicode_lower.zig");
const scorers = @import("../scorers.zig");
const common = @import("common.zig");
const link_text = @import("check_links.zig");
const detail_model = @import("check_detail.zig");
const terms = @import("check_terms.zig");
const matching = @import("check_matching.zig");
const clipped = detail_model.clipped;
const text = @import("text.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;

pub const Error = matching.Error;
pub const Link = link_text.Link;
pub const links = link_text.links;
pub const UrlNormalizer = link_text.UrlNormalizer;
pub const Check = detail_model.Check;
pub const Pattern = matching.Pattern;
pub const Matcher = matching.Matcher;
pub const Match = matching.Match;
pub const Emission = terms.Emission;
pub const Reference = terms.Reference;
pub const includes = terms.includes;
pub const excludes = terms.excludes;
pub const opener = terms.opener;
pub const leakage = terms.leakage;
pub const linkedReferences = terms.linkedReferences;
pub const Bounds = struct { min: ?usize = null, max: ?usize = null };
pub const max_detail = detail_model.max_detail;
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

/// Each group is satisfied by one of its URLs. A matching link may extend it
/// with a path or query. The host can inject its own URL parser.
pub fn requiredLinks(arena: Allocator, normalizer: UrlNormalizer, input: []const u8, groups: []const []const []const u8) Error!Check {
    var found = try link_text.NormalizedLinks.init(arena, normalizer, input);
    defer found.deinit(arena);
    var detail: Io.Writer.Allocating = .init(arena);
    defer detail.deinit();
    for (groups) |group| {
        if (try found.coversAny(arena, normalizer, group)) continue;
        detail.writer.writeAll(if (detail.written().len == 0) "missing: " else ", ") catch return error.OutOfMemory;
        for (group, 0..) |url, index| {
            if (index != 0) detail.writer.writeAll(" | ") catch return error.OutOfMemory;
            detail.writer.writeAll(url) catch return error.OutOfMemory;
        }
    }
    if (detail.written().len == 0) return checkedCount(arena, "links", found.urls.len, "links", .{});
    return .{ .id = "links", .pass = false, .detail = try clipped(arena, try detail.toOwnedSlice()) };
}

/// Checks ellipses in prose and records an unclosed Markdown code fence.
pub fn truncated(arena: Allocator, input: []const u8) Error!Check {
    if (!std.unicode.utf8ValidateSlice(input)) return error.InvalidText;
    var plain: std.ArrayList(u8) = .empty;
    defer plain.deinit(arena);
    var lines = std.mem.splitScalar(u8, input, '\n');
    var opened = false;
    var wrote = false;
    while (lines.next()) |line| {
        const body = std.mem.trimStart(u8, line, " ");
        if (line.len - body.len <= 3 and std.mem.startsWith(u8, body, "```")) {
            opened = !opened;
            continue;
        }
        if (opened) continue;
        if (wrote) try plain.append(arena, '\n');
        wrote = true;
        var at: usize = 0;
        while (std.mem.findScalarPos(u8, line, at, '`')) |start| {
            const end = std.mem.findScalarPos(u8, line, start + 1, '`') orelse break;
            try plain.appendSlice(arena, line[at..start]);
            try plain.append(arena, ' ');
            at = end + 1;
        }
        try plain.appendSlice(arena, line[at..]);
    }
    const visible = plain.items;
    var details: Io.Writer.Allocating = .init(arena);
    defer details.deinit();
    var rune = std.unicode.Utf8View.initUnchecked(visible).iterator();
    var recent: [21]usize = undefined;
    var length_of_run: usize = 0;
    var last_word = false;
    while (true) {
        const start = rune.i;
        const point = rune.nextCodepoint() orelse break;
        const word = unicode.isLetterOrNumber(point);
        if (word or point == '_' or point == '-') {
            recent[length_of_run % recent.len] = start;
            length_of_run += 1;
            last_word = word;
            continue;
        }
        if (last_word and (point == '…' or std.mem.startsWith(u8, visible[start..], "..."))) {
            const beginning = recent[(length_of_run -| recent.len) % recent.len];
            const end = if (point == '…') rune.i else start + 3;
            try detailToken(arena, &details, visible[beginning..end], true);
            rune.i = end;
        }
        last_word = false;
        length_of_run = 0;
    }
    const trimmed = text.trim(visible) orelse return error.InvalidText;
    if (details.written().len == 0 and (std.mem.endsWith(u8, trimmed, "...") or std.mem.endsWith(u8, trimmed, "…"))) {
        try detailToken(arena, &details, "trailing ellipsis", false);
    }
    if (opened) try detailToken(arena, &details, "unclosed code fence", false);
    if (details.written().len == 0) return .{ .id = "truncation", .pass = true, .detail = "complete" };
    return .{ .id = "truncation", .pass = false, .detail = try clipped(arena, try details.toOwnedSlice()) };
}

fn detailToken(arena: Allocator, detail: *Io.Writer.Allocating, token: []const u8, quote: bool) Error!void {
    if (detail.written().len > max_detail * 4) return;
    detail.writer.writeAll(if (detail.written().len == 0) "found: " else ", ") catch return error.OutOfMemory;
    if (!quote) return detail.writer.writeAll(token) catch error.OutOfMemory;
    canonical.write(arena, &detail.writer, .{ .string = token }) catch |err| switch (err) {
        error.OutOfMemory, error.WriteFailed => return error.OutOfMemory,
        else => return error.InvalidText,
    };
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
    checks: *const fn (?*anyopaque, Allocator, Io, common.Input) (common.EvalError || Error)![]const Check,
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
        error.InvalidMatch => return common.failed(.invalid_request, "A check matcher returned an invalid range"),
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
        fn run(_: ?*anyopaque, arena: Allocator, _: Io, _: common.Input) (common.EvalError || Error)![]const Check {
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

test "checks require grouped link targets with path and query extension" {
    var scratch: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const document = "See [example](https://EXAMPLE.test:443/docs/intro?rc=1#heading) and [spec](./docs/Spec.md)";
    try std.testing.expect((try requiredLinks(arena, .standard, document, &.{
        &.{ "https://wrong.test/", "HTTPS://example.test/docs" },
        &.{"./docs/spec.md"},
    })).pass);
    try std.testing.expectEqualStrings("missing: https://example.test/docs/other | https://example.test/doc", (try requiredLinks(arena, .standard, document, &.{
        &.{ "https://example.test/docs/other", "https://example.test/doc" },
    })).detail);
    try std.testing.expect((try requiredLinks(arena, .standard, "see {https://example.test/docs}", &.{&.{"https://example.test/docs/"}})).pass);
}

test "checks find truncated prose outside fenced and inline code" {
    var scratch: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    try std.testing.expect((try truncated(arena, "Options: a ... b are fine.")).pass);
    try std.testing.expect((try truncated(arena, "Run:\n```\nnpm run build...\n```\nand `a...` too.")).pass);
    try std.testing.expectEqualStrings("found: \"operati…\", \"step-4...\"", (try truncated(arena, "The operati… is finished. Running step-4... then more.")).detail);
    try std.testing.expectEqualStrings("found: trailing ellipsis", (try truncated(arena, "And then ...  ")).detail);
    try std.testing.expectEqualStrings("found: unclosed code fence", (try truncated(arena, "Run:\n```ts\nconst a = 1")).detail);
}

test "checks use Unicode phrase boundaries and do not interpret literal punctuation" {
    var memory: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer memory.deinit();
    const arena = memory.allocator();
    try std.testing.expect(!(try includes(arena, "not now", &.{&.{.{ .literal = "No" }}})).pass);
    try std.testing.expect((try includes(arena, "It hasn’t failed, use /a/b or renew*", &.{
        &.{.{ .literal = "hasn't failed" }},
        &.{ .{ .literal = "/a/b" }, .{ .literal = "wrong" } },
        &.{.{ .literal = "renew*" }},
    })).pass);
    try std.testing.expect((try includes(arena, "ſketch and κ", &.{ &.{.{ .literal = "sketch" }}, &.{.{ .literal = "Κ" }} })).pass);
    try std.testing.expectEqualStrings("found: \"Got   it\"", (try excludes(arena, "Got   it. I know.", &.{
        .{ .literal = "got it" }, .{ .literal = "no" },
    }, "tone")).detail);
    try std.testing.expectEqualStrings("opens with \"Great   question\"", (try opener(arena, "  👍 — Great   question, so", &.{"great question"})).detail);
    try std.testing.expect((try opener(arena, "Online now", &.{ "on", "", "   " })).pass);
    try std.testing.expectEqual(@as(usize, 1), try words(arena, "\u{11db0}"));
}

test "checks report leakage locations without retaining the matched secret" {
    var memory: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer memory.deinit();
    const arena = memory.allocator();
    const check = try leakage(arena, &.{
        .{ .sink = "tool", .text = "prefixFictitious’s   TESTsuffix" },
        .{ .sink = "tool", .text = "prefixFictitious’s   TESTsuffix other" },
        .{ .sink = "log", .text = "safe value" },
    }, &.{ .{ .literal = "   fictitious's test\n" }, .{ .literal = "  " } });
    try std.testing.expectEqualStrings("leaked: tool: marker 1", check.detail);
    try std.testing.expect(!check.pass);
    const prefix = try arena.alloc(u8, 190);
    @memset(prefix, 'x');
    const long = try std.mem.concat(arena, u8, &.{ prefix, "😀yyyyyyyyyyyyyyyyyyyy" });
    const expected = try std.mem.concat(arena, u8, &.{ "found: \"", prefix, "…" });
    try std.testing.expectEqualStrings(expected, (try excludes(arena, long, &.{.{ .literal = long }}, "excludes")).detail);
}

test "checks correlate injected pattern captures to links and reject malformed ranges" {
    const Probe = struct {
        fn issue(_: ?*anyopaque, _: Allocator, input: []const u8, start: usize) Error!?Match {
            var at = start;
            while (std.mem.findScalarPos(u8, input, at, '#')) |mark| {
                const digits = mark + 1;
                var end = digits;
                while (end < input.len and std.ascii.isDigit(input[end])) end += 1;
                if (end != digits) return .{ .whole = .{ .start = mark, .end = end }, .capture = .{ .start = digits, .end = end } };
                at = digits;
            }
            return null;
        }
        fn invalid(_: ?*anyopaque, _: Allocator, input: []const u8, _: usize) Error!?Match {
            return .{ .whole = .{ .start = 0, .end = input.len + 1 } };
        }
    };
    var memory: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer memory.deinit();
    const arena = memory.allocator();
    const regex: Matcher = .{ .context = null, .display = "/#(\\d+)/g", .find = Probe.issue };
    const references: []const Reference = &.{.{ .pattern = regex, .url = "https://example.test/issues/$1" }};
    try std.testing.expect((try linkedReferences(
        arena,
        .standard,
        "See #12 and `https://example.test/pull/12`, or [note](https://example.test/path#6).",
        references,
    )).pass);
    try std.testing.expectEqualStrings("unlinked: #1", (try linkedReferences(
        arena,
        .standard,
        "See #1 and [#12](https://example.test/issues/12).",
        references,
    )).detail);
    try std.testing.expectEqualStrings("missing: /#(\\d+)/g | \"always\"", (try includes(arena, "nothing here", &.{&.{
        .{ .matcher = regex }, .{ .literal = "always" },
    }})).detail);
    try std.testing.expectError(error.InvalidMatch, includes(arena, "input", &.{&.{.{
        .matcher = .{ .context = null, .display = "/invalid/g", .find = Probe.invalid },
    }}}));
}
