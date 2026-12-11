//! Replay of the original append-only answer journal.
const std = @import("std");
const dates = @import("dates.zig");
const crypto = @import("../crypto.zig");
const wire = @import("wire.zig");

const Allocator = std.mem.Allocator;
pub const Error = wire.Error || crypto.DigestError;
pub const Action = enum { option, approve, changes, later, undo };
pub const Answer = struct {
    itemId: []const u8,
    answerId: []const u8,
    action: Action,
    at: ?[]const u8 = null,
    title: []const u8 = "",
    text: []const u8 = "",
    option: ?[]const u8 = null,
    undoes: ?[]const u8 = null,
    digest: ?[]const u8 = null,
    addedAt: ?[]const u8 = null,
};
pub const maximum_journal = 32 * 1024 * 1024;
const maximum_line = 256 * 1024;
const maximum_answers = 65_536;
const Stack = std.ArrayList(Answer);
const Stacks = std.array_hash_map.String(Stack);

pub const Replay = struct {
    answers: []const Answer,
    stacks: Stacks,

    /// All allocations belong to the request arena.
    pub fn fromText(arena: Allocator, digester: crypto.Digest, log: []const u8) Error!Replay {
        if (log.len > maximum_journal) return error.ResourceLimit;
        var answers: std.ArrayList(Answer) = .empty;
        var stacks: Stacks = .empty;
        var lines = std.mem.splitScalar(u8, log, '\n');
        while (lines.next()) |line| {
            if (line.len > maximum_line) continue;
            if (std.mem.trim(u8, line, " \t\r\n").len == 0) continue;
            const parsed = wire.parse(arena, line, maximum_line) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => continue,
            };
            const value = parsed.value;
            const item = wire.text(value, "itemId") orelse {
                parsed.deinit();
                continue;
            };
            const action = std.meta.stringToEnum(Action, wire.text(value, "action") orelse "") orelse {
                parsed.deinit();
                continue;
            };
            if (answers.items.len == maximum_answers) return error.ResourceLimit;
            const id = wire.text(value, "answerId") orelse try legacy(arena, digester, answers.items.len, line);
            const answer: Answer = .{
                .itemId = item,
                .answerId = id,
                .action = action,
                .at = wire.text(value, "at"),
                .title = wire.text(value, "title") orelse "",
                .text = wire.text(value, "text") orelse "",
                .option = wire.text(value, "option"),
                .undoes = wire.text(value, "undoes"),
                .digest = wire.text(value, "digest"),
                .addedAt = wire.text(value, "addedAt"),
            };
            try answers.append(arena, answer);
            const entry = try stacks.getOrPut(arena, answer.itemId);
            if (!entry.found_existing) entry.value_ptr.* = .empty;
            const stack = entry.value_ptr;
            if (action == .undo) {
                const previous = stack.getLastOrNull() orelse continue;
                const target = answer.undoes orelse "";
                if (target.len == 0 or same(previous.answerId, target)) _ = stack.pop();
            } else try stack.append(arena, answer);
        }
        return .{ .answers = answers.items, .stacks = stacks };
    }

    pub fn hidden(replay: Replay, item: wire.Json, clock: dates.Clock, now: i64) bool {
        const id = wire.text(item, "id") orelse return false;
        const stack = replay.stacks.get(id) orelse return false;
        const top = stack.getLastOrNull() orelse return false;
        if (top.digest) |digest| {
            if (digest.len != 0 and !same(digest, wire.text(item, "digest") orelse "")) return false;
        }
        const when = clock.parsed(top.at);
        if (wire.text(item, "addedAt")) |added| {
            if (added.len != 0) {
                if (top.addedAt != null and top.addedAt.?.len != 0) {
                    if (!same(added, top.addedAt.?)) return false;
                } else if (when) |at| {
                    if (clock.parsed(added)) |generation| if (generation > at) return false;
                }
            }
        }
        if (top.action == .later) return if (when) |at| @as(i128, now) - at < dates.day_ms else false;
        return true;
    }

    pub fn last(replay: Replay) ?Answer {
        var found: ?Answer = null;
        for (replay.stacks.values()) |stack| {
            for (stack.items) |answer| {
                if (found == null or latest(answer.at, found.?.at)) found = answer;
            }
        }
        return found;
    }

    pub fn verify(replay: Replay, reference: ?[]const u8) ?Answer {
        const ref = reference orelse return null;
        if (ref.len == 0) return null;
        var index = replay.answers.len;
        while (index > 0) {
            index -= 1;
            const answer = replay.answers[index];
            if (answer.action == .undo) continue;
            if (same(answer.itemId, ref)) return answer;
            const at = answer.at orelse continue;
            if (same(at, ref)) return answer;
            if (ref.len > answer.itemId.len and std.mem.startsWith(u8, ref, answer.itemId) and
                ref[answer.itemId.len] == '@' and same(ref[answer.itemId.len + 1 ..], at)) return answer;
        }
        return null;
    }

    pub fn doneToday(replay: Replay, clock: dates.Clock, now: i64) usize {
        var count: usize = 0;
        for (replay.stacks.values()) |stack| {
            for (stack.items) |answer| {
                switch (answer.action) {
                    .option, .approve, .changes => {
                        const at = clock.parsed(answer.at) orelse continue;
                        if (clock.sameDay(at, now)) count += 1;
                    },
                    .later, .undo => {},
                }
            }
        }
        return count;
    }

    /// Earliest represented visibility change without a storage mutation.
    pub fn nextExpiry(replay: Replay, items: []const wire.Json, clock: dates.Clock, now: i64) ?i64 {
        var result: ?i64 = null;
        for (items) |item| {
            const stack = replay.stacks.get(wire.text(item, "id") orelse continue) orelse continue;
            const top = stack.getLastOrNull() orelse continue;
            if (top.action != .later or !replay.hidden(item, clock, now)) continue;
            const at = clock.parsed(top.at) orelse continue;
            const expiry = at +| dates.day_ms;
            result = if (result) |current| @min(current, expiry) else expiry;
        }
        return result;
    }
};

fn newest(left: []const u8, right: []const u8) bool {
    return std.mem.order(u8, left, right) != .lt;
}

fn latest(left: ?[]const u8, right: ?[]const u8) bool {
    return if (left) |at| if (right) |previous| newest(at, previous) else false else false;
}

fn legacy(arena: Allocator, digester: crypto.Digest, ordinal: usize, line: []const u8) Error![]const u8 {
    const encoded = try std.json.Stringify.valueAlloc(arena, .{ ordinal, line }, .{});
    defer arena.free(encoded);
    const hash = try digester.digest(encoded);
    return std.fmt.allocPrint(arena, "legacy-{s}", .{&hash});
}

fn same(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
