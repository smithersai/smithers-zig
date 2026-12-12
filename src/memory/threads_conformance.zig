//! Namespace, idempotency and transactional compaction in real SQL stores.
const std = @import("std");
const db = @import("../database.zig");
const caps = @import("../capability.zig");
const scope = @import("namespace.zig");
const native = @import("threads.zig");
const crypto = @import("../crypto.zig");

pub fn verify(writer: *db.DurableWriter) !void {
    const expect = std.testing.expect;
    const equal = std.testing.expectEqual;
    const allocator = writer.allocator;
    const Fixture = struct {
        time: i64 = 60,
        draws: usize = 0,

        fn now(context: ?*const anyopaque, _: std.Io) std.Io.Cancelable!i64 {
            const fixture: *const @This() = @ptrCast(@alignCast(context.?));
            return fixture.time;
        }

        fn random(context: ?*anyopaque, _: std.Io, bytes: []u8) crypto.host.EntropyError!void {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            if (bytes.len != 16) return error.EntropyUnavailable;
            fixture.draws += 1;
            @memset(bytes, 0x3f);
        }

        fn admin(_: ?*anyopaque, _: std.Io, _: @import("model.zig").Administration.Operation) std.Io.Cancelable!bool {
            return true;
        }
    };
    var fixture: Fixture = .{};
    var grants = try caps.CapabilitySet.fromPatterns(allocator, &.{
        try caps.parsePattern("memory:*:flow-thread-fixture"),
        try caps.parsePattern("memory:*:user-thread-fixture"),
    });
    defer grants.deinit();
    const authority: scope.ScopedAuthority = .{
        .namespaces = &.{ .{ .kind = .flow, .id = "thread-fixture" }, .{ .kind = .user, .id = "thread-fixture" } },
        .capabilities = &grants,
    };
    var store: native.Store = .{
        .writer = writer,
        .clock = .{ .context = &fixture, .now_ms = Fixture.now },
        .random = .{ .context = &fixture, .draw = Fixture.random },
        .authority = authority.authority(),
    };
    const flow: scope.Input = .{ .bank = "flow-thread-fixture" };
    const user: scope.Input = .{ .bank = "user-thread-fixture" };
    const conversation: native.GetThreadInput = .{ .namespace = flow, .thread_id = "conversation" };
    const peer: native.GetThreadInput = .{ .namespace = user, .thread_id = conversation.thread_id };
    try std.testing.expectError(error.InvalidNamespace, store.listThreads(allocator, null));
    try std.testing.expectError(error.InvalidNamespace, store.listThreadRefs(allocator));
    store.administration = .{ .context = null, .check = Fixture.admin };

    var metadata: std.json.Value = .{ .object = .empty };
    defer metadata.object.deinit(allocator);
    try metadata.object.put(allocator, "z", .{ .integer = 3 });
    try metadata.object.put(allocator, "10", .{ .integer = 2 });
    try metadata.object.put(allocator, "2", .{ .integer = 1 });
    const input: native.CreateThreadInput = .{ .namespace = flow, .id = conversation.thread_id, .title = "Fixture", .metadata = metadata };
    var first = try store.createThread(allocator, input);
    defer first.deinit();
    try equal(@as(i64, 60), first.value.created_at_ms);
    try std.testing.expectEqualStrings("2", first.value.metadata.?.object.keys()[0]);
    try std.testing.expectEqualStrings("10", first.value.metadata.?.object.keys()[1]);
    try equal(@as(usize, 0), fixture.draws);
    fixture.time = 90;
    var replay = try store.createThread(allocator, input);
    defer replay.deinit();
    try equal(@as(i64, 60), replay.value.created_at_ms);
    var changed = input;
    changed.title = "replacement";
    try std.testing.expectError(error.IdempotencyConflict, store.createThread(allocator, changed));
    var generated = try store.createThread(allocator, .{ .namespace = flow, .metadata = @as(std.json.Value, .null) });
    defer generated.deinit();
    try std.testing.expectEqualStrings("3f3f3f3f-3f3f-4f3f-bf3f-3f3f3f3f3f3f", generated.value.id);
    try expect(generated.value.metadata.? == .null);
    try equal(@as(usize, 1), fixture.draws);
    try expect((try store.getThread(allocator, peer)) == null);

    const message: native.AppendMessageOnceInput = .{
        .namespace = flow,
        .thread_id = conversation.thread_id,
        .id = "first",
        .role = "student",
        .text = "é♥",
    };
    var persisted = try store.appendMessageOnce(allocator, message);
    defer persisted.deinit();
    try equal(@as(i64, 90), persisted.value.at);
    fixture.time = 100;
    var repeated = try store.appendMessageOnce(allocator, message);
    defer repeated.deinit();
    try equal(@as(i64, 90), repeated.value.at);
    var conflicting = message;
    conflicting.at = 99;
    try std.testing.expectError(error.IdempotencyConflict, store.appendMessageOnce(allocator, conflicting));
    conflicting = message;
    conflicting.text = "different";
    try std.testing.expectError(error.IdempotencyConflict, store.appendMessageOnce(allocator, conflicting));

    const prior: native.Message = .{ .thread_id = conversation.thread_id, .id = "\x01leading", .role = "student", .text = "x", .at = 90 };
    try store.appendMessage(allocator, .{ .namespace = flow, .message = prior });
    try store.appendMessage(allocator, .{ .namespace = user, .message = prior });
    try equal(@as(u64, 1), try store.countMessages(allocator, peer));
    const stats = try store.messageStats(allocator, conversation);
    try equal(@as(u64, 2), stats.messages);
    try equal(@as(u64, 3), stats.code_points);
    try equal(@as(u64, 6), stats.bytes);
    var later = try store.listMessages(allocator, .{ .thread = conversation, .limit = 1, .cursor = .{ .at = 90, .id = prior.id } });
    defer later.deinit();
    try equal(@as(usize, 1), later.value.len);
    try std.testing.expectEqualStrings(message.id, later.value[0].id);

    const summary: native.Message = .{ .thread_id = conversation.thread_id, .id = "summary", .role = "system", .text = "summary note", .at = 110 };
    var stale = prior;
    stale.text = "stale source";
    try std.testing.expectError(error.CompactionConflict, store.compactMessages(allocator, .{
        .thread = conversation,
        .summary = summary,
        .source_messages = &.{ persisted.value, stale },
    }));
    try equal(@as(u64, 2), try store.countMessages(allocator, conversation));
    const request: native.CompactMessagesInput = .{ .thread = conversation, .summary = summary, .source_messages = &.{ prior, persisted.value, prior } };
    try equal(@as(u64, 2), try store.compactMessages(allocator, request));
    try std.testing.expectError(error.IdempotencyConflict, store.compactMessages(allocator, request));
    var compacted = try store.listMessages(allocator, .{ .thread = conversation });
    defer compacted.deinit();
    try equal(@as(usize, 1), compacted.value.len);
    try std.testing.expectEqualStrings(summary.text, compacted.value[0].text);
    var state = (try store.getThread(allocator, conversation)) orelse return error.MissingThread;
    defer state.deinit();
    try equal(@as(i64, 90), state.value.updated_at_ms);
    var scoped = try store.listThreads(allocator, flow);
    defer scoped.deinit();
    try equal(@as(usize, 2), scoped.value.len);
    var all = try store.listThreads(allocator, null);
    defer all.deinit();
    try expect(all.value.len >= 3);
    var refs = try store.listThreadRefs(allocator);
    defer refs.deinit();
    try equal(all.value.len, refs.value.len);
    try equal(@as(u64, 1), try store.deleteMessages(allocator, .{ .thread = conversation, .ids = &.{ summary.id, summary.id, message.id } }));
    try expect(try store.deleteThread(allocator, conversation));
    try expect(!try store.deleteThread(allocator, conversation));
    try equal(@as(u64, 1), try store.countMessages(allocator, peer));
}
