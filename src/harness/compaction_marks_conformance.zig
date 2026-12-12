const std = @import("std");
const canonical = @import("../canonical.zig");
const context = @import("context_window.zig");
const marks = @import("compaction_marks.zig");
const compaction = @import("compaction.zig");
const crypto = @import("../crypto.zig");

test "judged compaction pins occurrences, protects whole exchanges, and honors a newer suffix check" {
    const allocator = std.testing.allocator;
    var input = try canonical.parseDocument(allocator,
        \\[
        \\  {"role":"assistant","content":[{"type":"tool-call","id":"fixture","name":"tool","arguments":"{}"}],"stopReason":"tool-calls"},
        \\  {"role":"tool","content":[{"type":"tool-result","toolCallId":"fixture","toolName":"tool","output":"ok"}]},
        \\  {"role":"user","content":[{"type":"text","text":"same bytes"}]}
        \\]
    );
    defer input.deinit();
    const items = input.value.array.items;
    var window = try context.ContextWindow.make(allocator, .{ .digest = .standard }, .{
        .model_id = "fixture",
        .segments = &.{
            .{ .kind = .summary, .zone = .tail, .content = items[2..3] },
            .{ .kind = .transcript, .zone = .tail, .content = items[0..1] },
            .{ .kind = .transcript, .zone = .tail, .content = items[1..2] },
            .{ .kind = .transcript, .zone = .tail, .content = items[2..3] },
            .{ .kind = .transcript, .zone = .tail, .content = items[2..3] },
            .{ .kind = .steering, .zone = .tail, .content = items[2..3] },
            .{ .kind = .transcript, .zone = .tail, .content = items[2..3] },
        },
    });
    defer window.deinit();
    const pins = try marks.pins(allocator, window.segments, 6, &.{
        null,
        .{ .frame = 1, .mutated = true, .person = false, .checks = &.{} },
        .{ .frame = 2, .mutated = false, .person = true, .checks = &.{} },
        .{ .frame = 3, .mutated = false, .person = false, .checks = &.{"later"} },
        .{ .frame = 4, .mutated = true, .person = false, .checks = &.{"old-failure"} },
        null,
        .{ .frame = 6, .mutated = false, .person = false, .checks = &.{"later"} },
    }, &.{ "later", "old-failure" });
    defer allocator.free(pins);
    try std.testing.expectEqualSlices(?marks.Pin, &.{
        .{ .reason = .summary, .mark = .squash },
        .{ .reason = .pair, .mark = .keep, .pair = 1 },
        .{ .reason = .person, .mark = .keep, .pair = 1 },
        null,
        .{ .reason = .failing, .mark = .keep },
        .{ .reason = .steering, .mark = .keep },
    }, pins);
    try std.testing.expectEqual(window.segments[3].digest, window.segments[4].digest);
    const requested = try marks.unpinned(allocator, pins);
    defer allocator.free(requested);
    try std.testing.expectEqualSlices(usize, &.{3}, requested);
    const output = (try marks.resolve(allocator, &.{.{ .remove = 0.8, .keep = 0.499 }}, pins, .{
        .context_window = 10_000,
        .reserve = 0,
        .keep_recent = 0,
        .suffix = 0,
        .tokens = &.{ 100, 100, 100, 100, 100, 100 },
    })).ok;
    defer allocator.free(output);
    try std.testing.expectEqualSlices(marks.Marked, &.{
        .{ .mark = .squash, .pinned = .summary },
        .{ .mark = .keep, .pinned = .pair },
        .{ .mark = .keep, .pinned = .person },
        .{ .mark = .remove },
        .{ .mark = .keep, .pinned = .failing },
        .{ .mark = .keep, .pinned = .steering },
    }, output);
}

test "budget demotes least-confident keeps and older ties as whole spans, retaining fixed marks and floors" {
    const allocator = std.testing.allocator;
    const pins = [_]?marks.Pin{
        .{ .reason = .pair, .pair = 0 },
        .{ .reason = .pair, .floor = .squash, .pair = 0 },
        null,
        null,
        .{ .reason = .person, .mark = .keep },
        .{ .reason = .mutated, .floor = .squash },
    };
    const answers = [_]marks.Answer{
        .{ .remove = 0.9, .keep = 0.5 },
        .{ .remove = 0.9, .keep = 0.2 },
        .{ .remove = 0.8, .keep = 0.5 },
        .{ .remove = 0.1, .keep = 0.8 },
        .{ .remove = 0.9, .keep = 0.1 },
    };
    var budget: marks.Budget = .{ .context_window = 6100, .reserve = 0, .keep_recent = 0, .suffix = 100, .tokens = &.{ 100, 100, 500, 1000, 500, 100 } };
    const reduced = (try marks.resolve(allocator, &answers, &pins, budget)).ok;
    defer allocator.free(reduced);
    try std.testing.expectEqualSlices(marks.Marked, &.{
        .{ .mark = .squash, .pinned = .budget },
        .{ .mark = .squash, .pinned = .budget },
        .{ .mark = .keep },
        .{ .mark = .keep },
        .{ .mark = .keep, .pinned = .person },
        .{ .mark = .squash, .pinned = .mutated },
    }, reduced);
    budget.context_window -= 100;
    const tighter = (try marks.resolve(allocator, &answers, &pins, budget)).ok;
    defer allocator.free(tighter);
    try std.testing.expectEqual(marks.Marked{ .mark = .squash, .pinned = .budget }, tighter[2]);
    try std.testing.expectEqual(marks.Marked{ .mark = .keep }, tighter[3]);
    try std.testing.expectEqual(compaction.InvalidStep.invalid_answers, (try marks.resolve(allocator, answers[1..], &pins, budget)).invalid);
}

test "injected compaction judge gets exact code-point aligned limits and publishes only a complete reading" {
    const Record = struct {
        calls: usize = 0,
        partial: bool = false,

        fn read(state: ?*anyopaque, _: std.mem.Allocator, _: std.Io, reader: []const u8, input: marks.Context, items: []const marks.Item) marks.Error!marks.ReadResult {
            const record: *@This() = @ptrCast(@alignCast(state.?));
            record.calls += 1;
            if (!std.mem.eql(u8, reader, "compaction/marks") or !std.mem.eql(u8, input.task, "fixture") or items.len != 1)
                return error.InvalidContextContent;
            const item = items[0];
            if (item.tokens != 123 or item.cell.len > 1024 or item.observed.len > 1024 or !std.unicode.utf8ValidateSlice(item.cell) or !std.unicode.utf8ValidateSlice(item.observed))
                return error.InvalidContextContent;
            if (!std.mem.startsWith(u8, item.cell, "START😀😀") or !std.mem.endsWith(u8, item.cell, "the run record has the whole frame]") or
                !std.mem.startsWith(u8, item.observed, "[+") or !std.mem.endsWith(u8, item.observed, "😀😀END") or !std.mem.eql(u8, "  short  ", item.prose))
                return error.InvalidContextContent;
            const head = try crypto.Digest.standard.digest(item.cell);
            const tail = try crypto.Digest.standard.digest(item.observed);
            if (!std.mem.eql(u8, &head, "0f33d1b5fff4a6dd1a92d7891b0e7984bca55e5589814681ecbac73ac45c54cd") or
                !std.mem.eql(u8, &tail, "337141792ae07dba56d7dfc05fd988230de41cb8ac801b351d7dcb910732d05f"))
                return error.InvalidContextContent;
            const answers: []const marks.Answer = if (record.partial) &.{} else &.{.{ .keep = 0.6, .remove = 0.1 }};
            return .{ .ok = .{ .answers = answers, .asked = &.{} } };
        }
    };
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const owned = arena.allocator();
    var record: Record = .{};
    const judge: marks.Judge = .{ .context = &record, .read = Record.read };
    var text: [1608]u8 = undefined;
    @memcpy(text[0..5], "START");
    for (0..400) |index| {
        const start = 5 + index * 4;
        @memcpy(text[start..][0..4], "😀");
    }
    @memcpy(text[1605..], "END");
    const item: marks.Item = .{ .tokens = 123, .cell = &text, .prose = "  short  ", .observed = &text };
    const input: marks.Context = .{ .task = "fixture", .failing = &.{} };
    const valid = try marks.read(owned, std.testing.io, judge, input, &.{item});
    try std.testing.expect(valid == .ok);
    try std.testing.expectEqual(@as(f64, 0.6), valid.ok.answers[0].keep);
    record.partial = true;
    const partial = try marks.read(owned, std.testing.io, judge, input, &.{item});
    try std.testing.expect(partial == .unjudged);
    try std.testing.expectEqual(@as(usize, 2), record.calls);
    const missing = try marks.read(owned, std.testing.io, null, input, &.{item});
    try std.testing.expectEqualStrings("unconfigured", missing.unjudged.reason);
}
