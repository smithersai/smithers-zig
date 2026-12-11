const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const journal = @import("../journal.zig");
const model = @import("model.zig");
const SqliteJournalStore = @import("sqlite.zig").SqliteJournalStore;
const DurableQueue = @import("durable.zig").DurableQueue;

const Observer = struct {
    fn event(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}

    fn clock(_: ?*anyopaque, _: std.Io) i64 {
        return 100;
    }
};

pub fn sqliteConformance(allocator: std.mem.Allocator, io: std.Io, lib_path: []const u8) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path: [std.fs.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &path);
    const filename = try std.fmt.allocPrintSentinel(allocator, "{s}/notifications.sqlite", .{path[0..length]}, 0);
    defer allocator.free(filename);
    var library = try sqlite.Library.open(lib_path);
    defer library.close();
    {
        var first = try sqlite.Connection.open(&library, io, filename, .{});
        defer first.close() catch |err| std.log.err("closing first notification connection: {t}", .{err});
        var second = try sqlite.Connection.open(&library, io, filename, .{});
        defer second.close() catch |err| std.log.err("closing second notification connection: {t}", .{err});
        var writer_a: db.DurableWriter = .{ .client = first.service(), .io = io, .allocator = allocator, .observer = observer };
        var writer_b: db.DurableWriter = .{ .client = second.service(), .io = io, .allocator = allocator, .observer = observer };
        const a: SqliteJournalStore = .{ .writer = &writer_a, .redactor = .structural, .clock = clock };
        const b: SqliteJournalStore = .{ .writer = &writer_b, .redactor = .structural, .clock = clock };
        try a.initialize();
        try b.initialize();
        const queue_a: DurableQueue = .{ .backend = a.backend(), .digest = .standard, .capacity = 1 };
        const queue_b: DurableQueue = .{ .backend = b.backend(), .digest = .standard, .capacity = 1 };
        try concurrency(allocator, io, queue_a.service(), queue_b.service());
        try versioned(allocator, queue_a.service(), queue_b.service());
        try coalescing(allocator, a.backend(), b.backend());
        try redaction(allocator, a, queue_a.service());
        try rollback(allocator, &a, queue_b.service());
    }
    var reopened = try sqlite.Connection.open(&library, io, filename, .{});
    defer reopened.close() catch |err| std.log.err("closing reopened notification connection: {t}", .{err});
    var writer: db.DurableWriter = .{ .client = reopened.service(), .io = io, .allocator = allocator, .observer = observer };
    const sql: SqliteJournalStore = .{ .writer = &writer, .redactor = .structural, .clock = clock };
    const queue: DurableQueue = .{ .backend = sql.backend(), .digest = .standard };
    var replay = try queue.service().drain(allocator, .{ .run_id = "edits", .target_lineage_id = "edits", .boundary = "turn", .would_idle = false });
    defer replay.deinit();
    try std.testing.expect(replay.duplicate);
    try std.testing.expectEqual(@as(usize, 1), replay.notifications.len);
    try std.testing.expectEqualStrings("edited", replay.notifications[0].payload.string);
}

const observer: db.WriteObserver = .{ .context = null, .event = Observer.event };
const clock: @import("../run_store.zig").Clock = .{ .context = null, .now_ms = Observer.clock };

fn concurrency(allocator: std.mem.Allocator, io: std.Io, first: model.NotificationQueue, second: model.NotificationQueue) !void {
    const Race = struct {
        fn admit(out: *model.Error!model.AdmissionReceipt, allocator_for_worker: std.mem.Allocator, queue: model.NotificationQueue, id: []const u8) void {
            out.* = queue.admit(allocator_for_worker, "capacity", .humanSteer("capacity", id, "person:test", .{ .string = id }, null), null);
        }
    };
    var left: model.Error!model.AdmissionReceipt = error.NotificationUnavailable;
    defer if (left) |*receipt| receipt.deinit() else |_| {};
    var right: model.Error!model.AdmissionReceipt = error.NotificationUnavailable;
    defer if (right) |*receipt| receipt.deinit() else |_| {};
    var group: std.Io.Group = .init;
    defer group.cancel(io);
    try group.concurrent(io, Race.admit, .{ &left, allocator, first, "left" });
    try group.concurrent(io, Race.admit, .{ &right, allocator, second, "right" });
    try group.await(io);
    const a = try left;
    const b = try right;
    try std.testing.expect((a.decision == .admitted) != (b.decision == .admitted));
    const refused = if (a.decision == .admitted) b else a;
    try std.testing.expectEqual(model.AdmissionDecision.@"rejected-full", refused.decision);
    try std.testing.expectEqual(@as(?u64, null), refused.seq);
    var delivered = try second.drain(allocator, .{ .run_id = "capacity", .target_lineage_id = "capacity", .boundary = "turn", .would_idle = false });
    defer delivered.deinit();
    try std.testing.expectEqual(@as(usize, 1), delivered.notifications.len);
    var retry = try first.admit(allocator, "capacity", .humanSteer("capacity", refused.notification_id, "person:test", .{ .string = refused.notification_id }, null), null);
    defer retry.deinit();
    try std.testing.expectEqual(model.AdmissionDecision.admitted, retry.decision);
    try std.testing.expectEqual(@as(?u64, 2), retry.seq);
}

fn versioned(allocator: std.mem.Allocator, a: model.NotificationQueue, b: model.NotificationQueue) !void {
    var notice: model.Notification = .humanSteer("edits", "answer", "person:test", .{ .string = "initial" }, null);
    var initial = try a.admit(allocator, "edits", notice, 1);
    defer initial.deinit();
    notice.payload = .{ .string = "edited" };
    var edit = try b.admit(allocator, "edits", notice, 2);
    defer edit.deinit();
    try std.testing.expectEqual(model.AdmissionDecision.coalesced, edit.decision);
    try std.testing.expectEqual(@as(?u64, 0), initial.seq);
    try std.testing.expectEqual(@as(?u64, 1), edit.seq);
    var delivered = try a.drain(allocator, .{ .run_id = "edits", .target_lineage_id = "edits", .boundary = "turn", .would_idle = true, .cutoff_seq = 0 });
    defer delivered.deinit();
    try std.testing.expectEqual(@as(usize, 1), delivered.notifications.len);
    try std.testing.expectEqualStrings("edited", delivered.notifications[0].payload.string);
    notice.payload = .{ .string = "too late" };
    var consumed = try b.admit(allocator, "edits", notice, 3);
    defer consumed.deinit();
    try std.testing.expect(consumed.consumed and consumed.duplicate);
    try std.testing.expectEqualStrings("edited", consumed.consumed_notification.?.payload.string);
    notice.provenance.source_actor = "person:somebody-else";
    try std.testing.expectError(error.NotificationIdReused, b.admit(allocator, "edits", notice, 4));
}

fn coalescing(allocator: std.mem.Allocator, a: @import("store.zig").Store, b: @import("store.zig").Store) !void {
    const queue_a: DurableQueue = .{ .backend = a, .digest = .standard, .capacity = 2 };
    const queue_b: DurableQueue = .{ .backend = b, .digest = .standard, .capacity = 2 };
    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    const payload = try std.json.parseFromSliceLeaky(std.json.Value, memory.allocator(), "[\"record\"]", .{});
    var value: model.Notification = .humanSteer("root", "system/one", "system", payload, null);
    value.tag = .@"system-event";
    value.delivery = .queue;
    value.coalescing_key = "shared";
    var initial = try queue_a.service().admit(allocator, "coalescing", value, null);
    defer initial.deinit();
    value.id = "system/fork";
    value.target_lineage_id = "fork";
    var forked = try queue_b.service().admit(allocator, "coalescing", value, null);
    defer forked.deinit();
    try std.testing.expectEqual(model.AdmissionDecision.admitted, forked.decision);
    value.id = "system/latest";
    value.target_lineage_id = "root";
    var updated = try queue_b.service().admit(allocator, "coalescing", value, null);
    defer updated.deinit();
    try std.testing.expectEqual(model.AdmissionDecision.coalesced, updated.decision);
    var pending = try queue_a.service().pending(allocator, "coalescing");
    defer pending.deinit();
    try std.testing.expectEqual(@as(usize, 2), pending.notifications.len);
    try std.testing.expectEqualStrings("system/latest", pending.notifications[0].id);
    try std.testing.expectEqualStrings("system/fork", pending.notifications[1].id);
    var detached = pending.notifications[0].payload.array;
    try detached.ensureTotalCapacity(detached.capacity + 1);
    var drain = try queue_a.service().drain(allocator, .{
        .run_id = "coalescing",
        .target_lineage_id = "root",
        .boundary = "idle",
        .would_idle = true,
    });
    defer drain.deinit();
    try std.testing.expectEqual(@as(usize, 1), drain.notifications.len);
    try std.testing.expectEqualStrings("system/latest", drain.notifications[0].id);
}

fn redaction(allocator: std.mem.Allocator, sql: SqliteJournalStore, normal: model.NotificationQueue) !void {
    const Rewriter = struct {
        fn apply(_: ?*anyopaque, arena: std.mem.Allocator, value: std.json.Value, limit: usize) journal.JournalError!std.json.Value {
            var sanitized = try journal.Redactor.structural.apply(arena, value, limit);
            if (sanitized == .object) {
                if (sanitized.object.getPtr("notification")) |item| {
                    if (item.object.getPtr("targetLineageId")) |field| field.* = .{ .string = "rewritten" };
                }
            }
            return sanitized;
        }
    };
    var alternate = sql;
    alternate.redactor = .{ .context = null, .apply_fn = Rewriter.apply };
    const queue: DurableQueue = .{ .backend = alternate.backend(), .digest = .standard };
    var parse: std.heap.ArenaAllocator = .init(allocator);
    defer parse.deinit();
    const data = try std.json.parseFromSliceLeaky(std.json.Value, parse.allocator(), "{\"authorization\":\"synthetic\"}", .{});
    const value: model.Notification = .humanSteer("redaction", "ask", "person:test", data, null);
    var detail: model.Diagnostic = .{};
    try std.testing.expectError(error.NotificationInvalid, queue.service().admitWithDetail(allocator, "redaction", value, null, &detail));
    try std.testing.expectEqualStrings("targetLineageId", detail.path.?);
    var accepted = try normal.admit(allocator, "redaction", value, null);
    defer accepted.deinit();
    try std.testing.expectEqual(@as(?u64, 0), accepted.seq);
    var duplicate = try normal.admit(allocator, "redaction", value, null);
    defer duplicate.deinit();
    try std.testing.expect(duplicate.duplicate);
    var waiting = try normal.pending(allocator, "redaction");
    defer waiting.deinit();
    try std.testing.expectEqual(@as(usize, 1), waiting.notifications.len);
    try std.testing.expectEqualStrings("[REDACTED]", waiting.notifications[0].payload.object.get("authorization").?.string);
}

fn rollback(allocator: std.mem.Allocator, sql: *const SqliteJournalStore, witness: model.NotificationQueue) !void {
    const Fixture = struct {
        allocator: std.mem.Allocator,
        sql: *const SqliteJournalStore,

        fn abort(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            const binding: SqliteJournalStore.InTransaction = .{ .journal_store = fixture.sql, .transaction = tx };
            const queue: DurableQueue = .{ .backend = binding.backend(), .digest = .standard };
            const value: model.Notification = .humanSteer("rolled-back", "borrowed", "person:test", .null, null);
            var provisional = queue.service().admit(fixture.allocator, "rolled-back", value, null) catch return error.InvalidStatement;
            defer provisional.deinit();
            var visible = queue.service().pending(fixture.allocator, "rolled-back") catch return error.InvalidStatement;
            defer visible.deinit();
            if (visible.notifications.len != 1) return error.InvalidStatement;
            return error.Constraint;
        }
    };
    var fixture: Fixture = .{ .allocator = allocator, .sql = sql };
    try std.testing.expectError(error.Constraint, sql.writer.write(.{ .context = &fixture, .run = Fixture.abort }));
    var after = try witness.pending(allocator, "rolled-back");
    defer after.deinit();
    try std.testing.expectEqual(@as(usize, 0), after.notifications.len);
}
