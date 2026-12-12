//! Opening-context ranking over injected recall, judgment, and token costs.
const std = @import("std");
const unicode = @import("../unicode_nfc.zig");
const lowercase = @import("../targets/unicode_lower.zig");
const model = @import("model.zig");
const recall = @import("recall.zig");
const snapshot = @import("snapshot.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = model.Error;
const default_max_candidates = 30;

pub const Candidate = struct {
    kind: enum { memory, skill },
    bank: []const u8,
    key: []const u8,
    text: []const u8,
};

pub const Verdict = struct {
    index: f64,
    unnecessary: f64,
    withheld: bool,
};

pub const Judge = struct {
    context: ?*anyopaque,
    evaluate: *const fn (?*anyopaque, Allocator, Io, []const Candidate) anyerror![]const Verdict,
};

pub const Tokenizer = struct {
    context: ?*anyopaque,
    count: *const fn (?*anyopaque, []const u8) f64,
};

pub const Options = struct {
    query: []const u8,
    candidates: []const Candidate,
    judge: Judge,
    token_budget: f64,
    max_candidates: f64 = default_max_candidates,
    tokenizer: ?Tokenizer = null,
};

pub const Selection = struct {
    snapshot: snapshot.Snapshot,
    recalled: usize,
    judged: usize,
    inserted: usize,
    filtered: usize,
    skills_recalled: usize,
    skills_inserted: usize,
    bytes: usize,

    pub fn deinit(selection: *Selection) void {
        selection.snapshot.deinit();
    }
};

pub const Sources = struct {
    recall_service: recall.Service,
    banks: []const []const u8,
    skills: []const Candidate = &.{},

    pub const service_tag = "@smthrs/memory/Opening/Sources";

    pub fn read(sources: Sources, allocator: Allocator, io: Io, query: []const u8) Error!model.Owned([]const Candidate) {
        const arena = try model.newArena(allocator);
        errdefer model.release(arena);
        const scratch = arena.allocator();
        var recalled = try sources.recall_service.recall(sources.recall_service.context, allocator, io, .{
            .banks = sources.banks,
            .query = query,
            .max_tokens = 16_384,
        });
        defer recalled.deinit();
        const count = std.math.add(usize, recalled.value.len, sources.skills.len) catch return error.InvalidArgument;
        const candidates = try scratch.alloc(Candidate, count);
        for (recalled.value, candidates[0..recalled.value.len]) |row, *candidate| {
            candidate.* = try cloneCandidate(scratch, .{ .kind = .memory, .bank = row.bank, .key = row.key, .text = row.text });
        }
        for (sources.skills, candidates[recalled.value.len..]) |skill, *candidate| candidate.* = try cloneCandidate(scratch, skill);
        return .{ .arena = arena, .value = candidates };
    }
};

fn cloneCandidate(scratch: Allocator, candidate: Candidate) Allocator.Error!Candidate {
    return .{
        .kind = candidate.kind,
        .bank = try scratch.dupe(u8, candidate.bank),
        .key = try scratch.dupe(u8, candidate.key),
        .text = try scratch.dupe(u8, candidate.text),
    };
}

/// The returned slice owns its membership and borrows the candidate strings.
pub fn shortlist(allocator: Allocator, query: []const u8, candidates: []const Candidate, limit: f64) Error![]Candidate {
    if (!std.unicode.utf8ValidateSlice(query)) return error.InvalidArgument;
    const cap = maxItems(limit, candidates.len);
    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    const scratch = memory.allocator();
    const normalized = try lowercase.lower(scratch, query);
    var words: Words = .{ .bytes = normalized };
    var terms: std.StringHashMapUnmanaged(void) = .empty;
    while (words.next()) |word| {
        if (std.StaticStringMap(void).initComptime(.{
            .{ "the", {} },          .{ "a", {} },    .{ "an", {} },  .{ "is", {} },       .{ "are", {} },
            .{ "it", {} },           .{ "its", {} },  .{ "so", {} },  .{ "now", {} },      .{ "person", {} },
            .{ "conversation", {} }, .{ "asks", {} }, .{ "far", {} }, .{ "smithers", {} },
        }).has(word)) continue;
        try terms.put(scratch, word, {});
    }

    const ranked = try scratch.alloc(Rank, candidates.len);
    var ephemeral: std.heap.ArenaAllocator = .init(allocator);
    defer ephemeral.deinit();
    for (candidates, ranked, 0..) |candidate, *item, index| {
        _ = ephemeral.reset(.retain_capacity);
        item.* = .{ .index = index, .score = try score(ephemeral.allocator(), candidate, terms), .keep = false };
    }
    std.mem.sort(Rank, ranked, {}, Rank.ordered);
    var used: usize = 0;
    var by_kind = [2]usize{ 0, 0 };
    for (ranked) |*item| {
        const kind = @backingInt(candidates[item.index].kind);
        if (by_kind[kind] >= cap / 2) continue;
        item.keep = true;
        by_kind[kind] += 1;
        used += 1;
    }
    for (ranked) |*item| {
        if (used >= cap) break;
        if (item.keep) continue;
        item.keep = true;
        used += 1;
    }
    const result = try allocator.alloc(Candidate, used);
    var index: usize = 0;
    for (ranked) |item| {
        if (!item.keep) continue;
        result[index] = candidates[item.index];
        index += 1;
    }
    return result;
}

const Rank = struct {
    index: usize,
    score: usize,
    keep: bool,

    fn ordered(_: void, a: Rank, b: Rank) bool {
        if (a.score != b.score) return a.score > b.score;
        return a.index < b.index;
    }
};

const Words = struct {
    bytes: []const u8,
    offset: usize = 0,

    fn next(words: *Words) ?[]const u8 {
        const view = std.unicode.Utf8View.initUnchecked(words.bytes[words.offset..]);
        var iter = view.iterator();
        var start: ?usize = null;
        var end = words.offset;
        while (iter.nextCodepointSlice()) |span| {
            const point = std.unicode.utf8Decode(span) catch unreachable;
            if (unicode.isLetterOrNumber(point) or point == '_' or point == '-') {
                if (start == null) start = end;
            } else if (start) |first| {
                words.offset = end + span.len;
                return words.bytes[first..end];
            }
            end += span.len;
        }
        words.offset = words.bytes.len;
        return if (start) |first| words.bytes[first..end] else null;
    }
};

fn score(allocator: Allocator, candidate: Candidate, terms: std.StringHashMapUnmanaged(void)) Error!usize {
    if (terms.count() == 0) return 0;
    if (!std.unicode.utf8ValidateSlice(candidate.key) or !std.unicode.utf8ValidateSlice(candidate.text)) return error.InvalidArgument;
    const combined = try std.fmt.allocPrint(allocator, "{s} {s}", .{ candidate.key, candidate.text });
    const normalized = try lowercase.lower(allocator, combined);
    var words: Words = .{ .bytes = normalized };
    var hits: std.StringHashMapUnmanaged(void) = .empty;
    while (words.next()) |word| if (terms.contains(word)) try hits.put(allocator, word, {});
    return hits.count();
}

fn maxItems(value: f64, count: usize) usize {
    if (!std.math.isFinite(value) or value <= 0) return 0;
    if (value >= @as(f64, @floatFromInt(count))) return count;
    return @intFromFloat(value);
}

pub fn select(allocator: Allocator, io: Io, options: Options) anyerror!Selection {
    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    const scratch = memory.allocator();
    const items = try shortlist(scratch, options.query, options.candidates, options.max_candidates);
    try io.checkCancel();
    const verdicts = if (items.len == 0) &.{} else try options.judge.evaluate(options.judge.context, scratch, io, items);
    const ranks = try checkedRanks(scratch, verdicts, items.len);
    const budget = if (std.math.isFinite(options.token_budget)) @floor(@max(0, options.token_budget)) else 0;
    var rows: std.ArrayList(snapshot.Row) = .empty;
    try rows.ensureTotalCapacity(scratch, ranks.len);
    var count: usize = 0;
    var bytes: usize = 0;
    for (ranks) |rank| {
        try io.checkCancel();
        const item = items[rank.index];
        rows.appendAssumeCapacity(.{ .origin = .recall, .bank = item.bank, .key = item.key, .text = item.text });
        const rendered = try snapshot.render(allocator, rows.items);
        defer allocator.free(rendered);
        const cost = if (options.tokenizer) |tokenizer| tokenizer.count(tokenizer.context, rendered) else @as(f64, @floatFromInt(rendered.len));
        if (!std.math.isFinite(cost) or cost < 0 or cost > budget) {
            _ = rows.pop();
            continue;
        }
        bytes = rendered.len;
        count += @intFromBool(item.kind == .skill);
    }
    var skills: usize = 0;
    for (options.candidates) |item| skills += @intFromBool(item.kind == .skill);
    return .{
        .snapshot = try snapshot.clone(allocator, rows.items),
        .recalled = options.candidates.len,
        .judged = items.len,
        .inserted = rows.items.len,
        .filtered = options.candidates.len - rows.items.len,
        .skills_recalled = skills,
        .skills_inserted = count,
        .bytes = bytes,
    };
}

const Checked = struct {
    index: usize,
    unnecessary: f64,

    fn ordered(_: void, a: Checked, b: Checked) bool {
        if (a.unnecessary != b.unnecessary) return a.unnecessary < b.unnecessary;
        return a.index < b.index;
    }
};

fn checkedRanks(allocator: Allocator, verdicts: []const Verdict, size: usize) Error![]const Checked {
    var ranks: std.ArrayList(Checked) = .empty;
    const seen = try allocator.alloc(bool, size);
    @memset(seen, false);
    for (verdicts) |verdict| {
        if (!std.math.isFinite(verdict.index) or verdict.index < 0 or verdict.index >= @as(f64, @floatFromInt(size)) or
            verdict.index != @floor(verdict.index) or !std.math.isFinite(verdict.unnecessary) or
            verdict.unnecessary < 0 or verdict.unnecessary > 1) continue;
        const index: usize = @intFromFloat(verdict.index);
        if (seen[index]) continue;
        seen[index] = true;
        if (!verdict.withheld) try ranks.append(allocator, .{ .index = index, .unnecessary = verdict.unnecessary });
    }
    std.mem.sort(Checked, ranks.items, {}, Checked.ordered);
    return ranks.items;
}

pub fn boundedQuery(query: []const u8, max_bytes: usize) Error![]const u8 {
    if (!std.unicode.utf8ValidateSlice(query)) return error.InvalidArgument;
    var start = query.len -| max_bytes;
    while (start < query.len and query[start] & 0xc0 == 0x80) start += 1;
    return query[start..];
}

test "opening judge receives a balanced and stable shortlist and can withhold duplicated verdicts" {
    const Fixture = struct {
        fn judge(_: ?*anyopaque, _: Allocator, _: Io, candidates: []const Candidate) anyerror![]const Verdict {
            try std.testing.expectEqual(@as(usize, 2), candidates.len);
            try std.testing.expectEqualStrings("keyword", candidates[0].key);
            try std.testing.expectEqualStrings("skill", candidates[1].key);
            return &.{
                .{ .index = 0, .unnecessary = 0, .withheld = true },
                .{ .index = 0, .unnecessary = 0, .withheld = false },
                .{ .index = 1, .unnecessary = 0.5, .withheld = false },
                .{ .index = 2, .unnecessary = 0, .withheld = false },
            };
        }
    };
    const rows: []const Candidate = &.{
        .{ .kind = .memory, .bank = "b", .key = "keyword", .text = "a" },
        .{ .kind = .memory, .bank = "b", .key = "next", .text = "keyword" },
        .{ .kind = .skill, .bank = "skills", .key = "skill", .text = "tool" },
    };
    var selected = try select(std.testing.allocator, std.testing.io, .{
        .query = "the KEYWORD",
        .candidates = rows,
        .judge = .{ .context = null, .evaluate = Fixture.judge },
        .max_candidates = 2,
        .token_budget = 200,
    });
    defer selected.deinit();
    try std.testing.expectEqual(@as(usize, 1), selected.skills_inserted);
    try std.testing.expectEqual(@as(usize, 2), selected.filtered);
    try std.testing.expectEqualStrings("tool", selected.snapshot.value[0].text);
    try std.testing.expectEqualStrings("new", try boundedQuery("old🧋new", 6));
}
