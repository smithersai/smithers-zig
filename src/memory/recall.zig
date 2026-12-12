//! Smithers keyword recall and the shared conservative UTF-8 output cap.
const std = @import("std");
const unicode = @import("../unicode_nfc.zig");
const normalization = @import("text.zig");
const canonical = @import("../canonical.zig");
const bounded_json = @import("../bounded_json.zig");
const resource = @import("../capability/resource.zig");
const scope = @import("namespace.zig");
const model = @import("model.zig");
const search = @import("search.zig");
const fts = @import("fts_search.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = model.Error;
pub const page_size = 512;
pub const default_max_tokens = 2048;
pub const max_tokens = 64 * 1024;
pub const max_banks = 16;
pub const max_bank_code_units = 128;
pub const max_query_bytes = 16 * 1024;
pub const max_tag_groups = 16;

pub const Input = struct {
    banks: []const []const u8,
    query: []const u8,
    tag_groups: []const scope.TagGroup = &.{},
    max_tokens: ?usize = null,
    budget: ?enum { low, mid, high } = null,
};

pub const Result = struct {
    bank: []const u8,
    key: []const u8,
    text: []const u8,
    score: f64,
    updated_at_ms: ?i64 = null,
};

pub const Output = model.Owned([]const Result);

pub const Service = struct {
    context: ?*const anyopaque,
    recall: *const fn (?*const anyopaque, Allocator, Io, Input) Error!Output,
};

pub const Keyword = struct {
    reader: search.Reader,

    pub fn service(keyword: *const Keyword) Service {
        return .{ .context = keyword, .recall = invoke };
    }

    fn invoke(context: ?*const anyopaque, allocator: Allocator, io: Io, input: Input) Error!Output {
        const keyword: *const Keyword = @ptrCast(@alignCast(context orelse return error.Store));
        return keyword.recall(allocator, io, input);
    }

    pub fn recall(keyword: Keyword, allocator: Allocator, io: Io, input: Input) Error!Output {
        const limit = try validate(input);
        var memory: std.heap.ArenaAllocator = .init(allocator);
        defer memory.deinit();
        const banks = try scope.resolveBanks(memory.allocator(), input.banks);
        var terms = try normalizeQueryTerms(allocator, input.query);
        defer terms.deinit(allocator);
        var retained: Retained = .{};
        defer retained.deinit();
        if (terms.values.len == 0 or banks.len == 0) return capRecallResults(allocator, &.{}, limit);
        for (banks) |bank| {
            for ([_]search.Kind{ .fact, .note }) |kind| {
                try keyword.scan(allocator, io, bank, kind, terms.values, input.tag_groups, limit, &retained);
            }
        }
        return capRecallResults(allocator, retained.rows, limit);
    }

    fn scan(
        keyword: Keyword,
        allocator: Allocator,
        io: Io,
        bank: scope.Resolved,
        kind: search.Kind,
        terms: []const []const u8,
        tag_groups: []const scope.TagGroup,
        limit: usize,
        retained: *Retained,
    ) Error!void {
        var cursor: ?search.Cursor = null;
        var cursor_key: ?[]u8 = null;
        defer if (cursor_key) |owned| allocator.free(owned);
        while (true) {
            try io.checkCancel();
            var page = try keyword.reader.read(keyword.reader.context, allocator, io, .{
                .namespace = .{ .namespace = bank.namespace },
                .kinds = &.{kind},
                .limit = page_size,
                .tag_groups = tag_groups,
                .after = cursor,
            });
            defer page.deinit();
            if (page.value.len > page_size) return error.Store;
            var scored = try std.ArrayList(Result).initCapacity(allocator, retained.rows.len + page.value.len);
            defer scored.deinit(allocator);
            scored.appendSliceAssumeCapacity(retained.rows);
            for (page.value) |row| {
                if (row.kind != kind or !row.namespace.eql(bank.namespace) or !model.validTime(row.updated_at_ms)) return error.Store;
                if (row.status != null and row.status.? != .accepted) continue;
                if (row.text.len == 0 or !search.matchesTags(tag_groups, row.tags)) continue;
                const score = try scoreRow(allocator, terms, row.key, row.text);
                if (score != 0) scored.appendAssumeCapacity(.{
                    .bank = bank.bank,
                    .key = row.key,
                    .text = row.text,
                    .score = @floatFromInt(score),
                    .updated_at_ms = row.updated_at_ms,
                });
            }
            std.mem.sort(Result, scored.items, {}, less);
            try retained.update(allocator, scored.items, limit);
            if (page.value.len < page_size) return;
            const row = page.value[page.value.len - 1];
            try model.requireId(row.key);
            if (cursor) |previous| {
                if (row.updated_at_ms > previous.updated_at_ms or
                    (row.updated_at_ms == previous.updated_at_ms and std.mem.eql(u8, row.key, previous.key))) return error.Store;
            }
            const key = try allocator.dupe(u8, row.key);
            if (cursor_key) |owned| allocator.free(owned);
            cursor_key = key;
            cursor = .{ .key = key, .updated_at_ms = row.updated_at_ms };
        }
    }
};

pub const FullText = struct {
    reader: fts.Reader,

    pub fn service(binding: *const FullText) Service {
        return .{ .context = binding, .recall = invoke };
    }

    fn invoke(context: ?*const anyopaque, allocator: Allocator, io: Io, input: Input) Error!Output {
        const binding: *const FullText = @ptrCast(@alignCast(context orelse return error.Store));
        return binding.recall(allocator, io, input);
    }

    pub fn recall(binding: FullText, allocator: Allocator, io: Io, input: Input) Error!Output {
        const limit = try validate(input);
        var memory: std.heap.ArenaAllocator = .init(allocator);
        defer memory.deinit();
        const scratch = memory.allocator();
        const banks = try scope.resolveBanks(scratch, input.banks);
        const literal = try fts.literalFtsQuery(scratch, input.query);
        if (literal.len == 0 or banks.len == 0) return capRecallResults(allocator, &.{}, limit);

        const requested = @max(1, (limit + 255) / 256);
        var candidates: std.ArrayList(Result) = .empty;
        for (banks) |bank| {
            try io.checkCancel();
            var page = try binding.reader.read(binding.reader.context, allocator, io, .{
                .namespace = .{ .namespace = bank.namespace },
                .query = input.query,
                .tag_groups = input.tag_groups,
                .limit = requested * 5,
            });
            defer page.deinit();
            if (page.value.len > requested * 5) return error.Store;
            for (page.value) |match| {
                const row = match.row;
                if (!row.namespace.eql(bank.namespace) or !model.validTime(row.updated_at_ms) or !std.math.isFinite(match.score))
                    return error.Store;
                if (row.status != null and row.status.? != .accepted) continue;
                if (!search.matchesTags(input.tag_groups, row.tags)) continue;
                try candidates.append(scratch, try clone(scratch, .{
                    .bank = bank.bank,
                    .key = row.key,
                    .text = row.text,
                    .score = match.score,
                    .updated_at_ms = row.updated_at_ms,
                }));
            }
        }
        std.mem.sort(Result, candidates.items, {}, less);
        return capRecallResults(allocator, candidates.items[0..@min(requested, candidates.items.len)], limit);
    }
};

pub fn validate(input: Input) Error!usize {
    const limit = input.max_tokens orelse default_max_tokens;
    if (limit > max_tokens or input.banks.len > max_banks or input.query.len > max_query_bytes or input.tag_groups.len > max_tag_groups)
        return error.InvalidArgument;
    for (input.banks) |bank| {
        const width = std.unicode.calcUtf16LeLen(bank) catch return error.InvalidArgument;
        if (width == 0 or width > max_bank_code_units) return error.InvalidArgument;
    }
    return limit;
}

pub const Terms = struct {
    text: []u8,
    values: [][]const u8,

    pub fn deinit(terms: *Terms, allocator: Allocator) void {
        allocator.free(terms.values);
        allocator.free(terms.text);
        terms.* = undefined;
    }
};

pub fn normalizeQueryTerms(allocator: Allocator, value: []const u8) Error!Terms {
    const text = try normalization.normalized(allocator, value);
    errdefer allocator.free(text);
    var terms: std.ArrayList([]const u8) = .empty;
    defer terms.deinit(allocator);
    var cursor = std.unicode.Utf8View.initUnchecked(text).iterator();
    var start: ?usize = null;
    while (true) {
        const offset = cursor.i;
        const point = cursor.nextCodepoint() orelse break;
        if (point == '_' or point == '-' or unicode.isLetterOrNumber(point)) {
            if (start == null) start = offset;
            continue;
        }
        if (start) |first| try terms.append(allocator, text[first..offset]);
        start = null;
    }
    if (start) |first| try terms.append(allocator, text[first..]);
    return .{ .text = text, .values = try terms.toOwnedSlice(allocator) };
}

pub fn scoreRow(allocator: Allocator, query: []const []const u8, key: []const u8, text: []const u8) Error!usize {
    const combined = try std.mem.concat(allocator, u8, &.{ key, " ", text });
    defer allocator.free(combined);
    const haystack = try normalization.normalized(allocator, combined);
    defer allocator.free(haystack);
    var score: usize = 0;
    for (query) |term| {
        if (std.mem.find(u8, haystack, term) != null) score += 1;
    }
    return score;
}

pub fn compareResults(left: Result, right: Result) std.math.Order {
    if (left.score != right.score) return std.math.order(right.score, left.score);
    const time = std.math.order(right.updated_at_ms orelse 0, left.updated_at_ms orelse 0);
    if (time != .eq) return time;
    const key = resource.utf16Order(left.key, right.key);
    if (key != .eq) return key;
    return resource.utf16Order(left.bank, right.bank);
}

fn less(_: void, left: Result, right: Result) bool {
    return compareResults(left, right) == .lt;
}

const Selection = struct {
    budget: usize,
    used: usize = 2,
    count: usize = 0,

    const Position = union(enum) { empty, full, last: usize, done };

    fn append(selection: *Selection, row: Result) Error!Position {
        if (row.text.len == 0) return .empty;
        const known_bytes = try baseBytes(row);
        const separator: usize = if (selection.count == 0) 0 else 1;
        const available = selection.budget -| selection.used -| separator;
        if (available <= known_bytes) return .done;
        if (!std.unicode.utf8ValidateSlice(row.text)) return error.InvalidArgument;
        const byte_limit = available - known_bytes + 2;
        if (bounded_json.encodedStringBytes(row.text, byte_limit)) |text_bytes| {
            selection.used += separator + known_bytes + text_bytes - 2;
            selection.count += 1;
            return .full;
        }

        var cursor = std.unicode.Utf8View.initUnchecked(row.text).iterator();
        var bytes_left = byte_limit - 2;
        var ending: usize = 0;
        while (cursor.nextCodepointSlice()) |character| {
            const width = (bounded_json.encodedStringBytes(character, 6 + 2) orelse return error.InvalidArgument) - 2;
            if (width > bytes_left) break;
            bytes_left -= width;
            ending += character.len;
        }
        if (ending == 0) return .done;
        return .{ .last = ending };
    }
};

/// Returns the size of the result envelope with an empty text field.
fn baseBytes(row: Result) Error!usize {
    if (!std.math.isFinite(row.score)) return error.InvalidArgument;
    const bank = bounded_json.encodedStringBytes(row.bank, std.math.maxInt(usize)) orelse return error.InvalidArgument;
    const key = bounded_json.encodedStringBytes(row.key, std.math.maxInt(usize)) orelse return error.InvalidArgument;
    var buffer: [80]u8 = undefined;
    var writer = Io.Writer.fixed(&buffer);
    canonical.writeNumber(&writer, row.score) catch return error.InvalidArgument;
    const envelope = "{\"bank\":,\"key\":,\"text\":\"\",\"score\":}";
    const subtotal = envelope.len +| bank +| key +| writer.buffered().len;
    if (row.updated_at_ms) |time| {
        if (!model.validTime(time)) return error.InvalidArgument;
        writer.end = 0;
        writer.print("{d}", .{time}) catch return error.InvalidArgument;
        return subtotal +| ",\"updatedAtMs\":".len +| writer.buffered().len;
    }
    return subtotal;
}

pub fn capRecallResults(allocator: Allocator, rows: []const Result, byte_budget: usize) Error!Output {
    const arena = try model.newArena(allocator);
    errdefer model.release(arena);
    const owner = arena.allocator();
    var picked: std.ArrayList(Result) = .empty;
    var selection: Selection = .{ .budget = byte_budget };
    for (rows) |row| switch (try selection.append(row)) {
        .empty => continue,
        .done => break,
        .full => try picked.append(owner, try clone(owner, row)),
        .last => |end| {
            var truncated = row;
            truncated.text = row.text[0..end];
            try picked.append(owner, try clone(owner, truncated));
            break;
        },
    };
    return .{ .arena = arena, .value = picked.items };
}

const Retained = struct {
    owned: ?*std.heap.ArenaAllocator = null,
    rows: []const Result = &.{},

    fn deinit(retained: *Retained) void {
        if (retained.owned) |arena| model.release(arena);
        retained.* = undefined;
    }

    fn update(retained: *Retained, allocator: Allocator, scored: []const Result, budget: usize) Error!void {
        const arena = try model.newArena(allocator);
        errdefer model.release(arena);
        const owner = arena.allocator();
        var selected: std.ArrayList(Result) = .empty;
        var selection: Selection = .{ .budget = budget };
        for (scored) |row| switch (try selection.append(row)) {
            .empty => continue,
            .done => break,
            .full => try selected.append(owner, try clone(owner, row)),
            .last => {
                try selected.append(owner, try clone(owner, row));
                break;
            },
        };
        if (retained.owned) |previous| model.release(previous);
        retained.* = .{ .owned = arena, .rows = selected.items };
    }
};

fn clone(allocator: Allocator, row: Result) Allocator.Error!Result {
    return .{
        .bank = try allocator.dupe(u8, row.bank),
        .key = try allocator.dupe(u8, row.key),
        .text = try allocator.dupe(u8, row.text),
        .score = row.score,
        .updated_at_ms = row.updated_at_ms,
    };
}

test "keyword scoring uses Unicode normalization and preserves repeated query terms" {
    const allocator = std.testing.allocator;
    var terms = try normalizeQueryTerms(allocator, "Ｃａｆé ① ｶﾞ ﬃ β ΟΣ A-b_a café");
    defer terms.deinit(allocator);
    try std.testing.expectEqualDeep(@as([]const []const u8, &.{ "café", "1", "ガ", "ffi", "β", "ος", "a-b_a", "café" }), terms.values);
    try std.testing.expectEqual(@as(usize, 5), try scoreRow(allocator, terms.values, "CAFE\u{0301} ①", "𐐀β ｶﾞ"));
}

test "recall output caps UTF-8 JSON and stops at the first oversized ranked row" {
    const allocator = std.testing.allocator;
    const result: Result = .{ .bank = "work", .key = "item", .text = "𐐀é\nZ", .score = 2, .updated_at_ms = 100 };
    const base = try baseBytes(result);
    var full = try capRecallResults(allocator, &.{result}, base + 2 + 9);
    defer full.deinit();
    try std.testing.expectEqualStrings(result.text, full.value[0].text);
    var partial = try capRecallResults(allocator, &.{ result, .{ .bank = "a", .key = "a", .text = "x", .score = 1 } }, base + 2 + 5);
    defer partial.deinit();
    try std.testing.expectEqual(@as(usize, 1), partial.value.len);
    try std.testing.expectEqualStrings("𐐀", partial.value[0].text);
    var empty = try capRecallResults(allocator, &.{result}, base + 2 + 3);
    defer empty.deinit();
    try std.testing.expectEqual(@as(usize, 0), empty.value.len);
}
