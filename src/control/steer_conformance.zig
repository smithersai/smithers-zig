//! Exercises scoped Steer RPC admission using the durable queue and run store.
const std = @import("std");
const database = @import("../database.zig");
const journal = @import("../journal.zig");
const json = @import("../rpc/json.zig");
const notifications = @import("../notifications.zig");
const runs = @import("../run_store.zig");
const protocol = @import("protocol.zig");
const steer = @import("steer.zig");

pub fn verify(allocator: std.mem.Allocator, io: std.Io, store: runs.RunStore, history: *journal.SqliteStore) !void {
    const Fixture = struct {
        wakes: usize = 0,
        queue: notifications.NotificationQueue,
        allocator: std.mem.Allocator,

        fn sabotage(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
            _ = try tx.execute(
                "CREATE TRIGGER fail_steer BEFORE INSERT ON flows_journal_events WHEN NEW.event_type='control.steer.enqueued' " ++
                    "BEGIN SELECT RAISE(ABORT,'fixture'); END",
                &.{},
                null,
            );
        }

        fn repair(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
            _ = try tx.execute("DROP TRIGGER fail_steer", &.{}, null);
        }

        fn wake(context: ?*anyopaque, _: std.Io, run_id: []const u8, message_id: []const u8) (std.Io.Cancelable || error{WakeFailed})!void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.WakeFailed));
            var queued = fixture.queue.pending(fixture.allocator, run_id) catch return error.WakeFailed;
            defer queued.deinit();
            for (queued.notifications) |item| if (std.mem.eql(u8, item.id, message_id)) {
                fixture.wakes += 1;
                return;
            };
            return error.WakeFailed;
        }
    };
    const run_id = "run-steer-native";
    const actor: protocol.Actor = .{ .id = "steerer", .kind = "user" };
    try store.createLaunched(run_id, "{\"flowName\":\"fixture\"}", .{ .sequence = 100, .actor = actor });
    const notices: notifications.SqliteJournalStore = .{ .writer = history.writer, .redactor = .structural, .clock = store.clock };
    const queue: notifications.DurableQueue = .{ .backend = notices.backend(), .digest = .standard, .capacity = 1 };
    var fixture: Fixture = .{ .queue = queue.service(), .allocator = allocator };
    const service: steer.SqliteService = .{
        .store = store,
        .history = history,
        .redactor = .structural,
        .capacity = 1,
        .handoff = .{ .context = &fixture, .wake = Fixture.wake },
    };
    var owned: std.heap.ArenaAllocator = .init(allocator);
    defer owned.deinit();
    const scratch = owned.allocator();
    const value = try std.json.parseFromSliceLeaky(json.Json, scratch,
        \\{"runId":"run-steer-native","message":{"runId":"run-steer-native","messageId":"message-1",
        \\"createdAt":61.5,"principal":{"id":"spoofed","kind":"operator","stampedAt":0},
        \\"attribution":{"spoofed":"alice"},"body":"synthetic steer"},"idempotencyKey":"steer-once","version":1}
    , .{});
    const input = try steer.Input.decode(scratch, value);
    const access: protocol.Access = .{ .principal = .{ .actor = actor, .stamped_at = 1 } };
    var other = access;
    other.principal.actor.kind = "operator";
    const port = service.service();
    try std.testing.expect((try port.admit(port.context, scratch, io, other, input)).fail == .RunNotFound);

    var mismatch = input;
    mismatch.message_run_id = "different";
    try std.testing.expect((try port.admit(port.context, scratch, io, access, mismatch)).fail == .InvalidInput);
    try history.writer.write(.{ .context = null, .run = Fixture.sabotage });
    try std.testing.expect((try port.admit(port.context, scratch, io, access, input)).fail == .PersistenceError);
    var after_rollback = try fixture.queue.pending(allocator, run_id);
    defer after_rollback.deinit();
    try std.testing.expectEqual(@as(usize, 0), after_rollback.notifications.len);
    try std.testing.expectEqual(@as(usize, 0), fixture.wakes);
    try history.writer.write(.{ .context = null, .run = Fixture.repair });
    const admitted = (try port.admit(port.context, scratch, io, access, input)).receipt.object;
    try std.testing.expectEqualStrings("Accepted", try json.field(admitted, "_tag"));
    try std.testing.expectEqualStrings("synthetic steer", try json.field(admitted, "inputBody"));
    try std.testing.expect(!admitted.get("inputConsumed").?.bool);
    try std.testing.expectEqual(@as(usize, 1), fixture.wakes);
    var pending = try fixture.queue.pending(allocator, run_id);
    defer pending.deinit();
    try std.testing.expectEqual(@as(usize, 1), pending.notifications.len);
    const notice = pending.notifications[0];
    try std.testing.expectEqualStrings("user:steerer", notice.provenance.source_actor);
    try std.testing.expect(notice.provenance.attribution == null);

    var later = access;
    later.principal.stamped_at = 7;
    const replayed = (try port.admit(port.context, scratch, io, later, input)).receipt.object;
    try std.testing.expectEqualStrings("AlreadyApplied", try json.field(replayed, "_tag"));
    try std.testing.expectEqualStrings("synthetic steer", try json.field(replayed, "inputBody"));
    try std.testing.expectEqual(@as(usize, 1), fixture.wakes);
    var changed = input;
    changed.item = .{ .message = "edited" };
    try std.testing.expectEqualStrings("Conflict", try json.field((try port.admit(port.context, scratch, io, access, changed)).receipt.object, "_tag"));
    changed.key = "steer-more";
    changed.message_id = "message-2";
    const full = (try port.admit(port.context, scratch, io, access, changed)).fail.NotificationError;
    try std.testing.expectEqual(.notification_full, full.code);

    var drained = try fixture.queue.drain(allocator, .{
        .run_id = run_id,
        .target_lineage_id = run_id,
        .boundary = "turn-one",
        .would_idle = false,
    });
    defer drained.deinit();
    try std.testing.expectEqual(@as(usize, 1), drained.notifications.len);
    changed = input;
    changed.key = "steer-edit";
    changed.version = 2;
    changed.item = .{ .message = "missed edit" };
    const consumed = (try port.admit(port.context, scratch, io, access, changed)).receipt.object;
    try std.testing.expectEqualStrings("synthetic steer", try json.field(consumed, "inputBody"));
    try std.testing.expect(consumed.get("inputConsumed").?.bool);
    try std.testing.expectEqual(@as(usize, 1), fixture.wakes);

    const log: journal.Journal = .{ .io = io, .store = history.service(), .digest = .standard, .redactor = .structural };
    var entries = try log.entries(allocator, .{ .run_id = run_id, .limit = 12 });
    defer entries.deinit();
    var enqueued: usize = 0;
    for (entries.entries) |entry| {
        if (!std.mem.eql(u8, entry.event_type, steer.enqueued_event)) continue;
        enqueued += 1;
        const fact = (try std.json.parseFromSliceLeaky(json.Json, scratch, entry.payload_json, .{})).object;
        try std.testing.expectEqual(@as(f64, 61.5), fact.get("createdAt").?.float);
        try std.testing.expect(!fact.contains("body"));
    }
    try std.testing.expectEqual(@as(usize, 1), enqueued);
    const owner: runs.OwnerId = .{ .host_id = "fixture", .pid = 8, .nonce = "claim" };
    try std.testing.expectEqual(.activated, try store.claimAndOwn(run_id, .{}, owner, 200, null));
    try std.testing.expectEqual(.transitioned, try store.transitionOwned(run_id, owner, .completed, null, .any));
    const terminal = (try port.admit(port.context, scratch, io, access, input)).receipt.object;
    try std.testing.expectEqualStrings("Terminal", try json.field(terminal, "_tag"));
    try std.testing.expectEqualStrings("completed", try json.field(terminal, "status"));
}
