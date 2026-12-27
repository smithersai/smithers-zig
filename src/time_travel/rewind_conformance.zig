const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const travel = @import("../time_travel.zig");
const rewind = @import("rewind_store.zig");

const frame: travel.Frame = .{ .lineage_id = "root", .seq = 7 };

pub fn sqliteRewindConformance(allocator: std.mem.Allocator, io: std.Io, lib_path: []const u8) !void {
    const Observer = struct {
        fn record(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &path);
    const filename = try std.fmt.allocPrintSentinel(allocator, "{s}/rewind.sqlite", .{path[0..len]}, 0);
    defer allocator.free(filename);
    var library = try sqlite.Library.open(lib_path);
    defer library.close();
    var first = try sqlite.Connection.open(&library, io, filename, .{});
    defer first.close() catch |err| std.log.err("closing first rewind test SQLite connection: {t}", .{err});
    var second = try sqlite.Connection.open(&library, io, filename, .{});
    defer second.close() catch |err| std.log.err("closing second rewind test SQLite connection: {t}", .{err});
    const observer: db.WriteObserver = .{ .context = null, .event = Observer.record };
    var writer_a: db.DurableWriter = .{ .client = first.service(), .io = io, .allocator = allocator, .observer = observer };
    var writer_b: db.DurableWriter = .{ .client = second.service(), .io = io, .allocator = allocator, .observer = observer };
    const a: rewind.SqlRewindStore = .{ .writer = &writer_a, .quarantine = travel.sql_run_quarantine };
    const b: rewind.SqlRewindStore = .{ .writer = &writer_b, .quarantine = travel.sql_run_quarantine };
    try a.initialize();
    try b.initialize();
    _ = try writer_a.client.execute(allocator, io, "CREATE TABLE flows_runs (run_id TEXT PRIMARY KEY, waiting_reason TEXT, " ++
        "waiting_wake_at_ms INTEGER, waiting_token TEXT, waiting_request TEXT)", &.{}, null);
    _ = try writer_a.client.execute(allocator, io, "INSERT INTO flows_runs VALUES ('run', 'timer', 12345, 'old-token', 'saved request')", &.{}, null);
    try exerciseQuarantine(b, a, allocator);
    try exerciseReceiptsAndRollback(a, b, allocator);
    try @import("run_store_conformance.zig").run(allocator, io, &library);
}

fn exerciseQuarantine(a: rewind.SqlRewindStore, b: rewind.SqlRewindStore, allocator: std.mem.Allocator) !void {
    const initial: rewind.Audit = .{
        .id = "audit-a",
        .run_id = "run",
        .frame = frame,
        .status = .in_progress,
        .rate_limit = .{ .integer = 2 },
        .detail = .{ .string = "planned" },
    };
    var cycle: std.json.Array = .init(allocator);
    defer cycle.deinit();
    try cycle.append(.null);
    cycle.items[0] = .{ .array = cycle };
    var invalid = initial;
    invalid.detail = .{ .array = cycle };
    try std.testing.expectError(error.Invalid, a.writeAudit(invalid));

    try a.writeAudit(initial);
    try expectWait(b.writer, .{ .reason = "quarantine", .token = "time-travel:audit-a" });
    var competing = initial;
    competing.id = "audit-b";
    try std.testing.expectError(error.Busy, b.writeAudit(competing));
    try std.testing.expectError(error.NotFound, a.updateAudit("audit-b", .{ .status = .failed }));

    var open = try b.pendingAudits(allocator);
    defer open.deinit();
    try std.testing.expectEqual(@as(usize, 1), open.items.len);
    try std.testing.expectEqualStrings(initial.id, open.items[0].id);
    try std.testing.expectEqualStrings("root", open.items[0].frame.lineage_id);
    try std.testing.expectEqual(frame.seq, open.items[0].frame.seq);
    try std.testing.expectEqualStrings("planned", open.items[0].detail.?.string);
    try a.updateAudit(initial.id, .{ .detail = .null });
    var advanced = try b.pendingAudits(allocator);
    defer advanced.deinit();
    try std.testing.expectEqual(@as(i64, 2), advanced.items[0].rate_limit.?.integer);
    try std.testing.expect(advanced.items[0].detail.? == .null);
    try std.testing.expectEqualStrings("planned", open.items[0].detail.?.string);
    try a.updateAudit(initial.id, .{ .status = .failed });
    try expectWait(b.writer, .{ .reason = "timer", .token = "old-token", .wake = 12345, .request = "saved request" });

    try b.writeAudit(competing);
    try a.updateAudit(initial.id, .{ .status = .completed });
    try expectWait(b.writer, .{ .reason = "quarantine", .token = "time-travel:audit-b" });
    try b.updateAudit(competing.id, .{ .status = .completed });
    try expectWait(a.writer, .{});
    var closed = try a.pendingAudits(allocator);
    defer closed.deinit();
    try std.testing.expectEqual(@as(usize, 0), closed.items.len);
}

fn exerciseReceiptsAndRollback(a: rewind.SqlRewindStore, b: rewind.SqlRewindStore, allocator: std.mem.Allocator) !void {
    const audit: rewind.Audit = .{ .id = "audit-c", .run_id = "run", .frame = frame, .status = .in_progress };
    try a.writeAudit(audit);
    const ReceiptWrite = struct {
        store: rewind.SqlRewindStore,
        wrote: bool = false,
        const receipt: rewind.Receipt = .{ .id = "receipt", .audit_id = "audit-c", .effect_id = "refunded", .receipt = .{ .string = "lookup-42" } };

        fn run(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
            const request: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            request.store.recordReceiptIn(tx, receipt) catch return error.InvalidStatement;
            request.store.updateAuditIn(tx, audit.id, .{ .status = .completed }) catch return error.InvalidStatement;
            request.wrote = true;
            return error.Constraint;
        }
    };
    var aborted: ReceiptWrite = .{ .store = a };
    try std.testing.expectError(error.Constraint, a.writer.write(.{ .context = &aborted, .run = ReceiptWrite.run }));
    try std.testing.expect(aborted.wrote);
    try expectWait(b.writer, .{ .reason = "quarantine", .token = "time-travel:audit-c" });
    var after_rollback = try b.pendingAudits(allocator);
    defer after_rollback.deinit();
    try std.testing.expectEqual(@as(usize, 1), after_rollback.items.len);
    try b.recordReceipt(ReceiptWrite.receipt);
    try std.testing.expectError(error.Unknown, a.recordReceipt(ReceiptWrite.receipt));

    const ReceiptRow = struct {
        found: bool = false,

        fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
            const row: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            if (fields.len != 1 or fields[0].value != .text or row.found) return error.InvalidStatement;
            if (!std.mem.eql(u8, fields[0].value.text, "\"lookup-42\"")) return error.InvalidStatement;
            row.found = true;
        }
    };
    var read: ReceiptRow = .{};
    try b.writer.query("SELECT receipt_json FROM flows_time_travel_receipts WHERE id = 'receipt' AND audit_id = 'audit-c' AND effect_id = 'refunded'", &.{}, .{ .context = &read, .row = ReceiptRow.read });
    try std.testing.expect(read.found);

    _ = try b.writer.client.execute(allocator, b.writer.io, "UPDATE flows_runs SET waiting_request = 'broken' WHERE run_id = 'run'", &.{}, null);
    try std.testing.expectError(error.Unknown, a.updateAudit(audit.id, .{ .status = .failed }));
    var recoverable = try b.pendingAudits(allocator);
    defer recoverable.deinit();
    try std.testing.expectEqual(@as(usize, 1), recoverable.items.len);
    try std.testing.expectEqualStrings(audit.id, recoverable.items[0].id);
}

const ExpectedWait = struct {
    reason: ?[]const u8 = null,
    token: ?[]const u8 = null,
    wake: ?i64 = null,
    request: ?[]const u8 = null,
    found: bool = false,

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const expected: *ExpectedWait = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fields.len != 4 or expected.found) return error.InvalidStatement;
        if (!matches(fields[0].value, expected.reason) or !matches(fields[1].value, expected.token)) return error.InvalidStatement;
        if (expected.wake) |wake| {
            if (fields[2].value != .integer or fields[2].value.integer != wake) return error.InvalidStatement;
        } else if (fields[2].value != .null) return error.InvalidStatement;
        // A quarantine request is the opaque serialized wait image.
        if (!std.mem.eql(u8, expected.reason orelse "", "quarantine") and !matches(fields[3].value, expected.request)) return error.InvalidStatement;
        expected.found = true;
    }

    fn matches(value: db.Value, expected: ?[]const u8) bool {
        const text = expected orelse return value == .null;
        return value == .text and std.mem.eql(u8, value.text, text);
    }
};

fn expectWait(writer: *db.DurableWriter, wait: ExpectedWait) !void {
    var expected = wait;
    try writer.query("SELECT waiting_reason, waiting_token, waiting_wake_at_ms, waiting_request FROM flows_runs WHERE run_id = 'run'", &.{}, .{ .context = &expected, .row = ExpectedWait.read });
    try std.testing.expect(expected.found);
}
