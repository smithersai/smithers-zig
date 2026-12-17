//! Assertions over ordered, caller-supplied execution evidence.
const std = @import("std");

const Allocator = std.mem.Allocator;
pub const TerminalStatus = enum { completed, aborted, failed, suspended };
pub const Entry = struct {
    index: u64,
    step_key: []const u8,
    kind: []const u8,
    outcome: TerminalStatus,
    value: ?std.json.Value = null,

    fn earlier(_: void, left: Entry, right: Entry) bool {
        return left.index < right.index;
    }
};

pub const JournalAssertionError = union(enum) {
    step_not_executed: []const u8,
    execution_order_mismatch: struct { expected: []const []const u8, matched: usize },
    terminal_status_mismatch: struct { expected: TerminalStatus, actual: ?TerminalStatus },
    effect_not_executed: []const u8,
    effect_kind_mismatch: []const u8,
    effect_journaled_more_than_once: struct { step_key: []const u8, count: usize },
    missing_idempotency_key: struct { step_key: []const u8, expected: []const u8, index: u64 },
    idempotency_key_mismatch: struct { step_key: []const u8, expected: []const u8, actual: std.json.Value, index: u64 },
};

pub const ExactlyOnceUnsupportedError = error{ExactlyOnceUnsupported};

/// Owns a stable index-ordered copy of the entries. Entry text and values
/// borrow caller data. Assertions return a failure detail on mismatch.
pub const JournalExpectations = struct {
    entries: []const Entry,

    pub fn init(allocator: Allocator, unordered: []const Entry) Allocator.Error!JournalExpectations {
        const entries = try allocator.dupe(Entry, unordered);
        std.mem.sort(Entry, entries, {}, Entry.earlier);
        return .{ .entries = entries };
    }

    pub fn deinit(journal: *JournalExpectations, allocator: Allocator) void {
        allocator.free(journal.entries);
        journal.* = undefined;
    }

    pub fn executed(journal: JournalExpectations, step_key: []const u8) ?JournalAssertionError {
        for (journal.entries) |entry| if (std.mem.eql(u8, entry.step_key, step_key)) return null;
        return .{ .step_not_executed = step_key };
    }

    pub fn executedInOrder(journal: JournalExpectations, expected: []const []const u8) ?JournalAssertionError {
        var matched: usize = 0;
        for (journal.entries) |entry| {
            if (matched == expected.len) break;
            if (std.mem.eql(u8, entry.step_key, expected[matched])) matched += 1;
        }
        return if (matched == expected.len) null else .{ .execution_order_mismatch = .{ .expected = expected, .matched = matched } };
    }

    pub fn terminal(journal: JournalExpectations, expected: TerminalStatus) ?JournalAssertionError {
        const actual = if (journal.entries.len != 0) journal.entries[journal.entries.len - 1].outcome else null;
        return if (actual == expected) null else .{ .terminal_status_mismatch = .{ .expected = expected, .actual = actual } };
    }

    pub fn prefix(journal: JournalExpectations, through: u64) []const Entry {
        for (journal.entries, 0..) |entry, i| if (entry.index > through) return journal.entries[0..i];
        return journal.entries;
    }

    pub fn effect(journal: JournalExpectations, step_key: []const u8) EffectExpectations {
        return .{ .entries = journal.entries, .step_key = step_key };
    }
};

pub const EffectExpectations = struct {
    entries: []const Entry,
    step_key: []const u8,

    pub fn atLeastOnce(effect: EffectExpectations) ?JournalAssertionError {
        const counts = effect.tally();
        return if (counts.effects == 0) effect.missing(counts.named) else null;
    }

    pub fn journaledAtMostOnce(effect: EffectExpectations) ?JournalAssertionError {
        const counts = effect.tally();
        if (counts.effects == 0 and counts.named != 0) return .{ .effect_kind_mismatch = effect.step_key };
        if (counts.effects <= 1) return null;
        return .{ .effect_journaled_more_than_once = .{ .step_key = effect.step_key, .count = counts.effects } };
    }

    pub fn idempotencyKey(effect: EffectExpectations, expected: []const u8) ?JournalAssertionError {
        var named: usize = 0;
        var matched = false;
        var mismatch: ?JournalAssertionError = null;
        for (effect.entries) |entry| {
            if (!std.mem.eql(u8, entry.step_key, effect.step_key)) continue;
            named += 1;
            if (!std.mem.eql(u8, entry.kind, "effect")) continue;
            matched = true;
            const key = idempotencyValue(entry.value) orelse return .{ .missing_idempotency_key = .{ .step_key = effect.step_key, .expected = expected, .index = entry.index } };
            if (mismatch == null and (key != .string or !std.mem.eql(u8, key.string, expected))) {
                mismatch = .{ .idempotency_key_mismatch = .{ .step_key = effect.step_key, .expected = expected, .actual = key, .index = entry.index } };
            }
        }
        return if (matched) mismatch else effect.missing(named);
    }

    /// Journal evidence cannot establish exactly-once external execution.
    pub fn exactlyOnce(_: EffectExpectations) ExactlyOnceUnsupportedError!void {
        return error.ExactlyOnceUnsupported;
    }

    fn tally(effect: EffectExpectations) struct { named: usize, effects: usize } {
        var named: usize = 0;
        var effects: usize = 0;
        for (effect.entries) |entry| {
            if (!std.mem.eql(u8, entry.step_key, effect.step_key)) continue;
            named += 1;
            if (std.mem.eql(u8, entry.kind, "effect")) effects += 1;
        }
        return .{ .named = named, .effects = effects };
    }

    fn missing(effect: EffectExpectations, named: usize) JournalAssertionError {
        return if (named != 0) .{ .effect_kind_mismatch = effect.step_key } else .{ .effect_not_executed = effect.step_key };
    }
};

fn idempotencyValue(value: ?std.json.Value) ?std.json.Value {
    const object = value orelse return null;
    return if (object == .object) object.object.get("idempotencyKey") else null;
}

test "journal assertions use stable recorded order and allow intervening entries" {
    const testing = std.testing;
    const rows = [_]Entry{
        .{ .index = 3, .step_key = "complete", .kind = "step", .outcome = .completed },
        .{ .index = 2, .step_key = "review", .kind = "effect", .outcome = .completed },
        .{ .index = 0, .step_key = "read", .kind = "step", .outcome = .completed },
        .{ .index = 2, .step_key = "retry", .kind = "step", .outcome = .aborted },
    };
    var journal = try JournalExpectations.init(testing.allocator, &rows);
    defer journal.deinit(testing.allocator);
    try testing.expectEqual(null, journal.executed("review"));
    try testing.expectEqualStrings("missing", journal.executed("missing").?.step_not_executed);
    try testing.expectEqual(null, journal.executedInOrder(&.{ "read", "retry", "complete" }));
    try testing.expectEqual(null, journal.executedInOrder(&.{}));
    try testing.expectEqual(1, journal.executedInOrder(&.{ "review", "read" }).?.execution_order_mismatch.matched);
    try testing.expectEqual(null, journal.terminal(.completed));
    try testing.expectEqual(.completed, journal.terminal(.failed).?.terminal_status_mismatch.actual.?);
    const prefix = journal.prefix(2);
    try testing.expectEqual(3, prefix.len);
    try testing.expectEqualStrings("review", prefix[1].step_key);
    try testing.expectEqualStrings("retry", prefix[2].step_key);
    var empty = try JournalExpectations.init(testing.allocator, &.{});
    defer empty.deinit(testing.allocator);
    try testing.expectEqual(null, empty.terminal(.aborted).?.terminal_status_mismatch.actual);
}

test "journal assertions distinguish effect kinds, absence and duplicate deliveries" {
    const testing = std.testing;
    const allocator = testing.allocator;
    var keyed: std.json.ObjectMap = .{};
    defer keyed.deinit(allocator);
    try keyed.put(allocator, "idempotencyKey", .{ .string = "known" });
    const rows = [_]Entry{
        .{ .index = 0, .step_key = "read", .kind = "step", .outcome = .completed },
        .{ .index = 1, .step_key = "send", .kind = "step", .outcome = .completed },
        .{ .index = 2, .step_key = "review", .kind = "effect", .outcome = .completed, .value = .{ .object = keyed } },
        .{ .index = 3, .step_key = "review", .kind = "effect", .outcome = .aborted },
        .{ .index = 4, .step_key = "send", .kind = "effect", .outcome = .completed, .value = .{ .object = keyed } },
    };
    var journal = try JournalExpectations.init(allocator, &rows);
    defer journal.deinit(allocator);
    try testing.expectEqualStrings("read", journal.effect("read").atLeastOnce().?.effect_kind_mismatch);
    try testing.expectEqualStrings("read", journal.effect("read").journaledAtMostOnce().?.effect_kind_mismatch);
    try testing.expectEqualStrings("absent", journal.effect("absent").idempotencyKey("known").?.effect_not_executed);
    try testing.expectEqual(null, journal.effect("absent").journaledAtMostOnce());
    try testing.expectEqual(null, journal.effect("send").atLeastOnce());
    try testing.expectEqual(null, journal.effect("send").journaledAtMostOnce());
    try testing.expectEqual(null, journal.effect("send").idempotencyKey("known"));
    const mismatch = journal.effect("send").idempotencyKey("wrong").?.idempotency_key_mismatch;
    try testing.expectEqualStrings("known", mismatch.actual.string);
    try testing.expectEqual(2, journal.effect("review").journaledAtMostOnce().?.effect_journaled_more_than_once.count);
    try testing.expectEqual(3, journal.effect("review").idempotencyKey("wrong").?.missing_idempotency_key.index);
    try testing.expectError(error.ExactlyOnceUnsupported, journal.effect("send").exactlyOnce());
}
