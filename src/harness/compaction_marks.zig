//! Resolves judged compaction marks without losing protected frame evidence.
const std = @import("std");
const compaction = @import("compaction.zig");
const context = @import("context_window.zig");

const Allocator = std.mem.Allocator;
const Mark = context.Mark;
pub const Error = compaction.Error || std.Io.Cancelable;

pub const Answer = struct { remove: f64, keep: f64 };
pub const Facts = struct {
    frame: u53,
    person: bool,
    mutated: bool,
    checks: []const []const u8,
    answer: ?Answer = null,
};
pub const Pinned = enum { summary, steering, person, failing, mutated, pair, budget };
pub const Marked = struct { mark: Mark, pinned: ?Pinned = null };
pub const Pin = struct {
    reason: Pinned,
    mark: ?Mark = null,
    floor: ?Mark = null,
    pair: ?usize = null,
};

pub const Budget = struct {
    context_window: f64,
    reserve: f64,
    keep_recent: f64,
    suffix: f64,
    tokens: []const f64,
};

/// Facts align by occurrence rather than digest. A later suffix occurrence
/// can satisfy the newest failing-check pin for a label outside this prefix.
pub fn pins(
    allocator: Allocator,
    segments: []const *const context.Segment,
    prefix_length: usize,
    facts: []const ?Facts,
    failing: []const []const u8,
) Error![]?Pin {
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const temporary = scratch.allocator();
    const prefix = segments[0..@min(prefix_length, segments.len)];
    const result = try allocator.alloc(?Pin, prefix.len);
    errdefer allocator.free(result);
    var newest: std.StringHashMapUnmanaged(usize) = .empty;
    for (failing) |label| try newest.put(temporary, label, std.math.maxInt(usize));
    for (facts, 0..) |entry, index| {
        for (if (entry) |present| present.checks else &.{}) |label| {
            if (newest.getPtr(label)) |last| last.* = index;
        }
    }
    const protects = try temporary.alloc(bool, prefix.len);
    @memset(protects, false);
    var last = newest.valueIterator();
    while (last.next()) |index| if (index.* < protects.len) {
        protects[index.*] = true;
    };
    for (prefix, result, protects, 0..) |segment, *pin, is_newest, index| {
        const fact = if (index < facts.len) facts[index] else null;
        pin.* = own(segment.kind, fact, is_newest);
    }

    const unsafe = try compaction.exchangeBoundaries(temporary, prefix);
    var start: usize = 0;
    while (start < result.len) {
        var end = start + 1;
        while (unsafe[end]) : (end += 1) {}
        if (end > start + 1) pinPair(result[start..end], start);
        start = end;
    }
    return result;
}

fn own(kind: context.SegmentKind, facts: ?Facts, newest: bool) ?Pin {
    if (kind == .summary) return .{ .mark = .squash, .reason = .summary };
    if (kind == .steering) return .{ .mark = .keep, .reason = .steering };
    const fact = facts orelse return null;
    if (fact.person) return .{ .mark = .keep, .reason = .person };
    if (newest) return .{ .mark = .keep, .reason = .failing };
    if (fact.mutated) return .{ .floor = .squash, .reason = .mutated };
    return null;
}

fn pinPair(members: []?Pin, start: usize) void {
    var keep = false;
    var floor: ?Mark = null;
    for (members) |maybe| {
        const member = maybe orelse continue;
        keep = keep or member.mark == .keep;
        const required = member.floor orelse member.mark orelse continue;
        floor = if (floor) |present| stronger(present, required) else required;
    }
    for (members) |*maybe| {
        const member = maybe.* orelse Pin{ .reason = .pair };
        if (keep) {
            maybe.* = .{ .mark = .keep, .reason = if (member.mark == .keep) member.reason else .pair, .pair = start };
        } else if (member.mark != null) {
            maybe.* = member;
            maybe.*.?.pair = start;
        } else {
            maybe.* = .{ .floor = floor, .reason = if (member.floor == floor) member.reason else .pair, .pair = start };
        }
    }
}

pub fn unpinned(allocator: Allocator, pinned: []const ?Pin) Allocator.Error![]usize {
    var count: usize = 0;
    for (pinned) |maybe| count += @intFromBool(fixed(maybe) == null);
    const result = try allocator.alloc(usize, count);
    var index: usize = 0;
    for (pinned, 0..) |maybe, position| {
        if (fixed(maybe) != null) continue;
        result[index] = position;
        index += 1;
    }
    return result;
}

const summary_allowance = 4000;
const remove_at = 0.8;
const keep_at = 0.5;

const Unit = struct {
    strongest: Mark = .remove,
    protected: bool = false,
    probability: f64 = -std.math.inf(f64),
    first: ?usize = null,
    last: ?usize = null,
};

const Confidence = struct { position: usize, probability: f64 };

/// The caller frees the resulting marks with allocator. The judge's answers
/// are position-aligned with unpinned(), and ties demote the older span.
pub fn resolve(
    allocator: Allocator,
    answers: []const Answer,
    pinned: []const ?Pin,
    budget: Budget,
) Error!compaction.Result([]Marked) {
    if (budget.tokens.len != pinned.len) return .{ .invalid = .invalid_answers };
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const temporary = scratch.allocator();
    const asked = try unpinned(temporary, pinned);
    if (answers.len != asked.len) return .{ .invalid = .invalid_answers };
    const marks = try allocator.alloc(Marked, pinned.len);
    var transfer = false;
    defer if (!transfer) allocator.free(marks);
    const units = try temporary.alloc(Unit, marks.len);
    @memset(units, .{});
    const grouping = try temporary.alloc(usize, marks.len);
    const next_member = try temporary.alloc(?usize, marks.len);
    @memset(next_member, null);
    var next: usize = 0;
    for (pinned, marks, grouping, 0..) |pin, *marked, *group, index| {
        group.* = if (pin) |present| present.pair orelse index else index;
        if (group.* >= units.len) return .{ .invalid = .invalid_answers };
        const unit = &units[group.*];
        if (unit.last) |previous| {
            next_member[previous] = index;
        } else {
            unit.first = index;
        }
        unit.last = index;
        if (fixed(pin)) |mark| {
            marked.* = .{ .mark = mark, .pinned = pin.?.reason };
            unit.protected = true;
        } else {
            const answer = answers[next];
            next += 1;
            unit.probability = if (std.math.isNan(unit.probability) or std.math.isNan(answer.keep))
                std.math.nan(f64)
            else
                @max(unit.probability, answer.keep);
            const selected: Mark = if (answer.keep >= keep_at) .keep else if (answer.remove >= remove_at) .remove else .squash;
            marked.* = .{ .mark = selected };
            if (pin) |minimum| {
                if (minimum.floor) |floor| {
                    if (rank(floor) > rank(selected)) marked.* = .{ .mark = floor, .pinned = minimum.reason };
                }
            }
        }
        unit.strongest = stronger(unit.strongest, marked.mark);
    }

    var kept: f64 = 0;
    for (pinned, marks, grouping, budget.tokens) |pin, *marked, group, count| {
        const unit = &units[group];
        if (fixed(pin) == null and rank(unit.strongest) > rank(marked.mark))
            marked.* = .{ .mark = unit.strongest, .pinned = .pair };
        if (marked.mark != .keep) continue;
        kept += count;
    }

    var candidates: std.ArrayList(Confidence) = .empty;
    for (units, 0..) |unit, index| {
        if (unit.strongest == .keep and !unit.protected)
            try candidates.append(temporary, .{ .position = index, .probability = unit.probability });
    }
    std.mem.sort(Confidence, candidates.items, {}, weaker);
    const limit = budget.context_window - budget.reserve - budget.keep_recent / 2;
    for (candidates.items) |candidate| {
        if (kept + budget.suffix + summary_allowance <= limit) break;
        var member = units[candidate.position].first;
        while (member) |index| : (member = next_member[index]) {
            marks[index] = .{ .mark = .squash, .pinned = .budget };
            kept -= budget.tokens[index];
        }
    }
    transfer = true;
    return .{ .ok = marks };
}

fn fixed(pin: ?Pin) ?Mark {
    return if (pin) |present| present.mark else null;
}

fn rank(mark: Mark) u2 {
    return switch (mark) {
        .remove => 0,
        .squash => 1,
        .keep => 2,
    };
}

fn stronger(first: Mark, second: Mark) Mark {
    return if (rank(first) >= rank(second)) first else second;
}

fn weaker(_: void, first: Confidence, second: Confidence) bool {
    if (first.probability < second.probability) return true;
    if (second.probability < first.probability) return false;
    return first.position < second.position;
}

pub const Item = struct { tokens: u53, cell: []const u8, prose: []const u8, observed: []const u8 };
pub const Context = struct { task: []const u8, failing: []const []const u8 };
pub const Unjudged = struct { reason: []const u8, detail: []const u8, usage: []const std.json.Value = &.{} };
pub const Reading = struct { answers: []const Answer, asked: []const std.json.Value };
pub const ReadResult = union(enum) { ok: Reading, unjudged: Unjudged };
pub const Judge = struct {
    context: ?*anyopaque,
    /// Produces a whole reading with one positional answer per item.
    /// Receives provider-neutral IDs and bounded fields in a call-owned arena.
    read: *const fn (?*anyopaque, Allocator, std.Io, []const u8, Context, []const Item) Error!ReadResult,
};
pub const reader_id = "compaction/marks";
pub const field_bytes = 1024;
const recall = "the run record has the whole frame";

pub fn read(arena: Allocator, io: std.Io, evaluator: ?Judge, input: Context, items: []const Item) Error!ReadResult {
    if (items.len == 0) return .{ .ok = .{ .answers = &.{}, .asked = &.{} } };
    const judge = evaluator orelse return .{ .unjudged = .{ .reason = "unconfigured", .detail = "No evaluator is installed on this host" } };
    try io.checkCancel();
    const admitted = try arena.alloc(Item, items.len);
    for (items, admitted) |item, *projection| {
        try io.checkCancel();
        projection.* = .{
            .tokens = item.tokens,
            .cell = try shorten(arena, item.cell, .head),
            .prose = try shorten(arena, item.prose, .head),
            .observed = try shorten(arena, item.observed, .tail),
        };
    }
    const result = try judge.read(judge.context, arena, io, reader_id, input, admitted);
    try io.checkCancel();
    if (result == .ok and result.ok.answers.len != items.len)
        return .{ .unjudged = .{ .reason = "invalid", .detail = "The compaction reading did not answer every item" } };
    return result;
}

fn shorten(arena: Allocator, text: []const u8, side: enum { head, tail }) Error![]const u8 {
    if (!std.unicode.wtf8ValidateSlice(text)) return error.InvalidText;
    if (text.len <= field_bytes) return text;
    var storage: [96]u8 = undefined;
    const allowance = switch (side) {
        .head => std.fmt.bufPrint(&storage, "… [+{d}b, {s}]", .{ text.len, recall }),
        .tail => std.fmt.bufPrint(&storage, "[+{d}b, {s}] …", .{ text.len, recall }),
    } catch return error.InvalidText;
    const bytes = field_bytes - allowance.len;
    if (side == .head) {
        var end = bytes;
        while (continuationByte(text[end])) end -= 1;
        return std.fmt.allocPrint(arena, "{s}… [+{d}b, {s}]", .{ text[0..end], text.len - end, recall });
    }
    var start = text.len - bytes;
    while (continuationByte(text[start])) start += 1;
    return std.fmt.allocPrint(arena, "[+{d}b, {s}] …{s}", .{ start, recall, text[start..] });
}

fn continuationByte(byte: u8) bool {
    return byte & 0xc0 == 0x80;
}

test {
    _ = @import("compaction_marks_conformance.zig");
}
