//! Focused journal contract tests based on the upstream SQL conformance cases.
const std = @import("std");
const journal = @import("../journal.zig");

test "durable retries use the original receipt and compare only redacted, canonical bytes" {
    const gpa = std.testing.allocator;
    var memory: journal.MemoryStore = .init(gpa);
    defer memory.deinit();
    const log: journal.Journal = .{
        .io = std.testing.io,
        .store = memory.store(),
        .redactor = .structural,
        .digest = .standard,
    };
    const first = try std.json.parseFromSlice(std.json.Value, gpa, "{\"token\":\"synthetic-one\",\"id\":1}", .{});
    defer first.deinit();
    const second = try std.json.parseFromSlice(std.json.Value, gpa, "{\"id\":1,\"token\":\"synthetic-two\"}", .{});
    defer second.deinit();
    var input: journal.Input = .{
        .run_id = "run",
        .source_id = "source",
        .source_seq = 12,
        .event_type = "example",
        .payload = first.value,
    };
    const accepted = try log.emitDurableUnfenced(gpa, input);
    try std.testing.expectEqual(journal.DurableReceipt{ .accepted = .{ .seq = 0, .source_seq = 12 } }, accepted);
    input.payload = second.value;
    const duplicate = try log.emitDurableUnfenced(gpa, input);
    try std.testing.expectEqual(journal.DurableReceipt{ .duplicate = .{ .seq = 0, .source_seq = 12 } }, duplicate);
    input.payload = .{ .integer = 2 };
    try std.testing.expectError(error.IdempotencyConflict, log.emitDurableUnfenced(gpa, input));
    input.dedupe = .identity;
    try std.testing.expectEqual(duplicate, try log.emitDurableUnfenced(gpa, input));
    input.source_seq = null;
    const next = try log.emitDurableUnfenced(gpa, input);
    try std.testing.expectEqual(journal.DurableReceipt{ .accepted = .{ .seq = 1, .source_seq = 13 } }, next);

    var page = try log.entries(gpa, .{ .run_id = "run", .limit = 5 });
    defer page.deinit();
    try std.testing.expectEqual(@as(usize, 2), page.entries.len);
    try std.testing.expectEqualStrings("{\"id\":1,\"token\":\"[REDACTED]\"}", page.entries[0].payload_json);
    try std.testing.expectEqual(@as(?journal.Seq, 1), (try log.head("run")).max_seq);
}

test "the ownership fence precedes deduplication and filtered cursors are exclusive" {
    const gpa = std.testing.allocator;
    var memory: journal.MemoryStore = .init(gpa);
    defer memory.deinit();
    const log: journal.Journal = .{
        .io = std.testing.io,
        .store = memory.store(),
        .redactor = .structural,
        .digest = .standard,
    };
    const original: journal.OwnerId = .{ .host_id = "host", .pid = 1, .nonce = "a" };
    const replacement: journal.OwnerId = .{ .host_id = "host", .pid = 1, .nonce = "b" };
    try memory.setOwner(log.io, "run", original);
    var event: journal.Input = .{
        .run_id = "run",
        .source_id = "source",
        .source_seq = 0,
        .event_type = "matched",
        .payload = .null,
    };
    _ = try log.emitDurable(gpa, event, original);
    try memory.setOwner(log.io, "run", replacement);
    try std.testing.expectError(error.FenceLost, log.emitDurable(gpa, event, original));
    try std.testing.expect((try log.emitDurable(gpa, event, replacement)) == .duplicate);
    for ([_][]const u8{ "ignored", "matched", "matched", "ignored" }) |event_type| {
        event.source_seq = null;
        event.event_type = event_type;
        _ = try log.emitDurable(gpa, event, replacement);
    }
    var page = try log.entries(gpa, .{
        .run_id = "run",
        .after = 0,
        .event_types = &.{"matched"},
        .order = .desc,
        .limit = 1,
    });
    defer page.deinit();
    try std.testing.expectEqual(@as(journal.Seq, 3), page.entries[0].seq);
    try std.testing.expect(page.has_more);
    var ranged = try log.entries(gpa, .{ .run_id = "run", .after = 3, .event_types = &.{"matched"}, .limit = 1 });
    defer ranged.deinit();
    try std.testing.expectEqual(@as(usize, 0), ranged.entries.len);
    try std.testing.expect(!ranged.has_more);
}

test "compaction checkpoints replay and retains producer deduplication atomically" {
    const gpa = std.testing.allocator;
    var memory: journal.MemoryStore = .init(gpa);
    defer memory.deinit();
    const log: journal.Journal = .{
        .io = std.testing.io,
        .store = memory.store(),
        .redactor = .structural,
        .digest = .standard,
    };
    const owner: journal.OwnerId = .{ .host_id = "host", .pid = 1, .nonce = "lease" };
    try memory.setOwner(log.io, "run", owner);
    var event: journal.Input = .{
        .run_id = "run",
        .source_id = "source",
        .event_type = "state",
        .payload = .null,
    };
    for (0..4) |_| _ = try log.emitDurable(gpa, event, owner);
    var saved = try log.checkpoint(gpa, .{ .run_id = "run", .seq = 2, .state_json = "{ \"state\": 2 }" }, owner, null);
    defer saved.deinit();
    try std.testing.expectEqualStrings("{ \"state\": 2 }", saved.state_json);
    try std.testing.expectEqual(journal.Compacted{ .checkpoint_seq = 2, .deleted = 2 }, try log.compact(.{ .run_id = "run" }, owner, null));
    try std.testing.expectEqual(journal.Compacted{ .checkpoint_seq = 2, .deleted = 0 }, try log.compact(.{ .run_id = "run" }, owner, null));
    var detail: journal.ErrorDetail = .{};
    try std.testing.expectError(error.Compacted, log.entriesWithDetail(gpa, .{ .run_id = "run", .limit = 10 }, &detail));
    try std.testing.expectEqual(@as(?journal.Seq, 2), detail.checkpoint_seq);
    var replay = try log.entries(gpa, .{ .run_id = "run", .after = 1, .limit = 10 });
    defer replay.deinit();
    try std.testing.expectEqual(@as(usize, 2), replay.entries.len);
    try std.testing.expectEqual(@as(journal.Seq, 2), replay.entries[0].seq);
    var latest = (try log.latestCheckpoint(gpa, "run")).?;
    defer latest.deinit();
    try std.testing.expect(latest.compacted_at_ms != null);
    event.source_seq = 0;
    try std.testing.expectEqual(journal.DurableReceipt{ .duplicate = .{ .seq = 0, .source_seq = 0 } }, try log.emitDurable(gpa, event, owner));
    event.payload = .{ .bool = true };
    try std.testing.expectError(error.IdempotencyConflict, log.emitDurable(gpa, event, owner));
    event.source_seq = null;
    try std.testing.expectEqual(journal.DurableReceipt{ .accepted = .{ .seq = 4, .source_seq = 4 } }, try log.emitDurable(gpa, event, owner));
}

test "live followers prevent compaction from evicting unread entries" {
    const gpa = std.testing.allocator;
    var memory: journal.MemoryStore = .init(gpa);
    defer memory.deinit();
    const log: journal.Journal = .{
        .io = std.testing.io,
        .store = memory.store(),
        .redactor = .structural,
        .digest = .standard,
    };
    const owner: journal.OwnerId = .{ .host_id = "host", .pid = 1, .nonce = "lease" };
    try memory.setOwner(log.io, "run", owner);
    const input: journal.Input = .{ .run_id = "run", .source_id = "source", .event_type = "state", .payload = .null };
    var stream = try log.stream(.{ .run_id = "run", .limit = 2 }, null);
    defer stream.deinit();
    for (0..3) |_| _ = try log.emitDurable(gpa, input, owner);
    var saved = try log.checkpoint(gpa, .{ .run_id = "run", .seq = 2, .state_json = "null" }, owner, null);
    defer saved.deinit();
    var detail: journal.ErrorDetail = .{};
    try std.testing.expectError(error.ReaderBehind, log.compact(.{ .run_id = "run" }, owner, &detail));
    try std.testing.expectEqual(@as(?journal.Seq, 2), detail.checkpoint_seq);
    var first = (try stream.next(gpa, .none, null)).?;
    defer first.deinit();
    try std.testing.expectEqual(@as(usize, 2), first.entries.len);
    try std.testing.expectEqual(@as(journal.Seq, 1), first.entries[1].seq);
    _ = try log.compact(.{ .run_id = "run" }, owner, null);
    var second = (try stream.next(gpa, .none, null)).?;
    defer second.deinit();
    try std.testing.expectEqual(@as(usize, 1), second.entries.len);
    try std.testing.expectEqual(@as(journal.Seq, 2), second.entries[0].seq);
    const instant: std.Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(0) } };
    try std.testing.expect((try stream.next(gpa, instant, null)) == null);
    _ = try log.emitDurable(gpa, input, owner);
    var new = (try stream.next(gpa, instant, null)).?;
    defer new.deinit();
    try std.testing.expectEqual(@as(journal.Seq, 3), new.entries[0].seq);
}
