//! The pinned durable deferred/clock journal envelopes and producer identities.
const std = @import("std");
const db = @import("../database.zig");
const native = @import("../journal_upstream_store.zig");
const provenance = @import("provenance.zig");
const waits = @import("waits.zig");

const Allocator = std.mem.Allocator;
const Tx = db.Transaction;

pub const Journal = struct {
    store: native.Store,
    services: native.AppendServices,
    source_id: []const u8,

    pub fn sink(journal: *const Journal) waits.EventSink {
        return .{ .context = @constCast(journal), .record = record };
    }

    fn record(context: ?*anyopaque, tx: *Tx, fact: waits.Fact) waits.Error!void {
        const journal: *const Journal = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        var arena: std.heap.ArenaAllocator = .init(tx.writer.allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        switch (fact) {
            .deferred_completed => |complete| {
                const row = complete.row;
                const address = row.address;
                try journal.emit(tx, scratch, .{ address.flow_name, address.execution_id, address.deferred_name }, "deferred", "deferred-completed", .{
                    .flowName = address.flow_name,
                    .executionId = address.execution_id,
                    .deferredName = address.deferred_name,
                    .completedAtMs = row.completed_at_ms,
                    .exitDigest = @as([]const u8, &complete.digest.exit),
                    .metadataDigest = if (complete.digest.metadata) |*bytes| @as(?[]const u8, bytes) else null,
                });
            },
            .deferred_consumed => |input| {
                const address = input.address;
                try journal.emit(tx, scratch, .{ address.flow_name, address.execution_id, address.deferred_name }, "deferred-consumed", "deferred-consumed", .{
                    .flowName = address.flow_name,
                    .executionId = address.execution_id,
                    .deferredName = address.deferred_name,
                    .consumedAtMs = input.at_ms,
                });
            },
            .clock_scheduled => |row| {
                const address = row.address;
                try journal.emit(tx, scratch, .{ address.flow_name, address.execution_id, address.clock_name }, "clock", "clock-scheduled", .{
                    .flowName = address.flow_name,
                    .executionId = address.execution_id,
                    .clockName = address.clock_name,
                    .deferredName = row.deferred_name,
                    .dueAtMs = row.due_at_ms,
                });
            },
            .clock_completed => |row| {
                const address = row.address;
                try journal.emit(tx, scratch, .{ address.flow_name, address.execution_id, address.clock_name }, "clock-completed", "clock-completed", .{
                    .flowName = address.flow_name,
                    .executionId = address.execution_id,
                    .clockName = address.clock_name,
                    .completedAtMs = row.completed_at_ms orelse return error.DecodeFailed,
                });
            },
        }
    }

    fn emit(journal: *const Journal, tx: *Tx, scratch: Allocator, address: [3][]const u8, producer: []const u8, suffix: []const u8, payload: anytype) waits.Error!void {
        const tuple = try std.json.Stringify.valueAlloc(scratch, address, .{});
        const source = try std.fmt.allocPrint(scratch, "{s}:{s}:{s}", .{ journal.source_id, producer, tuple });
        const event = try std.mem.concat(scratch, u8, &.{ "flows.engine.", suffix });
        const lineage = try provenance.journalLineage(scratch, address[1]);
        _ = try journal.store.appendInTransaction(tx, scratch, .{
            .run_id = address[1],
            .source_id = source,
            .source_seq = 0,
            .event_type = event,
            .payload = try asValue(scratch, payload),
            .meta = try provenance.object(scratch, &.{.{ "lineageId", .{ .string = lineage } }}),
        }, .unfenced, journal.services);
    }
};

fn asValue(allocator: Allocator, value: anytype) Allocator.Error!std.json.Value {
    var result: std.json.ObjectMap = .{};
    errdefer result.deinit(allocator);
    inline for (@typeInfo(@TypeOf(value)).@"struct".field_names) |name| {
        const field = @field(value, name);
        try result.put(allocator, name, switch (@TypeOf(field)) {
            []const u8 => .{ .string = field },
            ?[]const u8 => if (field) |string| .{ .string = string } else .null,
            i64 => .{ .integer = field },
            else => @compileError("unsupported deferred journal field"),
        });
    }
    return .{ .object = result };
}
