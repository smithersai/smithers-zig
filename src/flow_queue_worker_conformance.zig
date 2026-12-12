//! A durable worker turn replays a recorded handler when delivery is retried.
const std = @import("std");
const db = @import("database.zig");
const deferred = @import("durable_deferred.zig");
const effect_queue = @import("effect_queue.zig");
const queue = @import("flow_queue.zig");
const identity = @import("step_identity.zig");
const worker = @import("flow_queue_worker.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
const exit = "{\"_id\":\"Exit\",\"_tag\":\"Success\",\"value\":true}";

pub fn run(store: effect_queue.Store) !void {
    const writer = store.writer;
    const allocator = writer.allocator;
    const io = writer.io;
    _ = try writer.client.execute(allocator, io, "CREATE TABLE fixture_queue_handler (execution TEXT PRIMARY KEY, exit_json TEXT NOT NULL)", &.{}, null);
    _ = try writer.client.execute(allocator, io, "CREATE TABLE fixture_queue_delivery (execution TEXT PRIMARY KEY, exit_json TEXT NOT NULL)", &.{}, null);
    const definition: queue.Queue = .{
        .name = "approval-fixture",
        .codec = .{ .context = null, .make = construct, .encode = construct, .idempotency = key },
    };
    const services: queue.Services = .{ .digest = .standard, .ordinals = .{ .context = null, .next = ordinal } };
    const caller: queue.Caller = .{ .flow = "Fixture", .execution = "caller" };
    var prepared = try queue.prepare(allocator, io, services, definition, caller, .{ .string = "fixture" }, .{
        .trace_id = "0123456789abcdef0123456789abcdef",
        .span_id = "0123456789abcdef",
        .sampled = false,
    });
    defer prepared.deinit();
    try std.testing.expect(try prepared.submit(allocator, store));
    try std.testing.expect(!try prepared.submit(allocator, store));
    var host: Host = .{ .writer = writer, .address = prepared.address };
    const drive: worker.Worker = .{
        .name = definition.name,
        .store = store,
        .runtime = .{ .context = &host, .execute = Host.execute, .complete = Host.complete },
        .retry_policy = .{ .initial_ms = 1, .factor = 1, .max_ms = 1 },
    };
    try std.testing.expectEqual(.redelivered, try drive.turn(allocator));
    try std.testing.expectEqual(@as(usize, 1), host.handled);
    try std.testing.expectEqual(@as(usize, 1), host.deliveries);
    const rows = try writer.client.execute(
        allocator,
        io,
        "UPDATE effect_queue SET visible_at='2000-01-01 00:00:00' WHERE queue_name='DurableQueue/approval-fixture'",
        &.{},
        null,
    );
    try std.testing.expectEqual(@as(u64, 1), rows);
    try std.testing.expectEqual(.completed, try drive.turn(allocator));
    try std.testing.expectEqual(@as(usize, 1), host.handled);
    try std.testing.expectEqual(@as(usize, 2), host.deliveries);
    try std.testing.expectEqual(.idle, try drive.turn(allocator));
    var wrong = prepared.offer;
    wrong.id = "foreign-item";
    var foreign = try store.apply(allocator, .{ .offer = wrong });
    defer foreign.deinit();
    try std.testing.expect(foreign.outcome.offered == .inserted);
    try std.testing.expectEqual(.invalid_token, try drive.turn(allocator));
    try std.testing.expectEqual(@as(usize, 1), host.handled);
    try std.testing.expectEqual(@as(usize, 2), host.deliveries);
}

fn construct(_: ?*anyopaque, _: Allocator, _: Io, input: Json) queue.Error!Json {
    if (input != .string) return error.InvalidQueuePayload;
    return input;
}

fn key(_: ?*anyopaque, _: Allocator, value: Json) queue.Error![]const u8 {
    return value.string;
}

fn ordinal(_: ?*anyopaque, _: Allocator, _: []const u8) identity.IdentityError!u64 {
    return 0;
}

const Host = struct {
    writer: *db.DurableWriter,
    address: deferred.Address,
    handled: usize = 0,
    deliveries: usize = 0,

    fn execute(context: ?*anyopaque, allocator: Allocator, io: Io, item: worker.Item) worker.Runtime.Error!worker.Runtime.Execution {
        const host: *Host = @ptrCast(@alignCast(context orelse return error.ProgrammingError));
        if (!std.mem.eql(u8, item.flow, "DurableQueue/approval-fixture/item") or
            !std.mem.eql(u8, item.handle_action, "DurableQueue/approval-fixture/handle") or
            !std.mem.eql(u8, item.complete_action, "DurableQueue/approval-fixture/complete") or
            !std.mem.eql(u8, item.execution, host.address.deferred_name) or
            item.payload != .string or !std.mem.eql(u8, item.payload.string, "fixture") or item.parent == null)
            return error.ProgrammingError;
        const pg = host.writer.client.dialect == .postgres;
        const insert = if (pg)
            "INSERT INTO fixture_queue_handler(execution,exit_json) VALUES($1,$2) ON CONFLICT DO NOTHING"
        else
            "INSERT INTO fixture_queue_handler(execution,exit_json) VALUES(?1,?2) ON CONFLICT DO NOTHING";
        const changed = host.writer.client.execute(allocator, io, insert, &.{
            .{ .text = item.execution }, .{ .text = exit },
        }, null) catch |err| return executionError(err);
        host.handled += @intCast(changed);
        const select = if (pg)
            "SELECT exit_json FROM fixture_queue_handler WHERE execution=$1"
        else
            "SELECT exit_json FROM fixture_queue_handler WHERE execution=?1";
        var reply: Read = .{ .allocator = allocator };
        host.writer.query(select, &.{.{ .text = item.execution }}, .{ .context = &reply, .row = Read.receive }) catch |err|
            return executionError(err);
        return .{ .undelivered = reply.raw orelse return error.ProgrammingError };
    }

    fn complete(context: ?*anyopaque, allocator: Allocator, io: Io, address: deferred.Address, bytes: []const u8) worker.Runtime.Error!void {
        const host: *Host = @ptrCast(@alignCast(context orelse return error.ProgrammingError));
        if (!std.mem.eql(u8, host.address.flow_name, address.flow_name) or
            !std.mem.eql(u8, host.address.execution_id, address.execution_id) or
            !std.mem.eql(u8, host.address.deferred_name, address.deferred_name) or !std.mem.eql(u8, bytes, exit))
            return error.ProgrammingError;
        host.deliveries += 1;
        if (host.deliveries == 1) return error.CompletionUnavailable;
        const insert = if (host.writer.client.dialect == .postgres)
            "INSERT INTO fixture_queue_delivery(execution,exit_json) VALUES($1,$2) ON CONFLICT DO NOTHING"
        else
            "INSERT INTO fixture_queue_delivery(execution,exit_json) VALUES(?1,?2) ON CONFLICT DO NOTHING";
        _ = host.writer.client.execute(allocator, io, insert, &.{
            .{ .text = address.deferred_name }, .{ .text = bytes },
        }, null) catch |err| return executionError(err);
    }
};

const Read = struct {
    allocator: Allocator,
    raw: ?[]const u8 = null,

    fn receive(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const read: *Read = @ptrCast(@alignCast(context orelse return error.Schema));
        if (read.raw != null or fields.len != 1 or fields[0].value != .text) return error.Schema;
        read.raw = try read.allocator.dupe(u8, fields[0].value.text);
    }
};

fn executionError(err: db.DatabaseError) worker.Runtime.Error {
    return switch (err) {
        error.Canceled, error.OutOfMemory => |cause| cause,
        else => error.ExecutionUnavailable,
    };
}
