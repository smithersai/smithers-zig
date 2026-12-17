//! Optional transaction-scoped publication to the pinned companion stream.
const std = @import("std");
const db = @import("../database.zig");
const journal = @import("../journal.zig");
const upstream = @import("../journal_upstream_store.zig");
const model = @import("model.zig");

pub const Sink = struct {
    context: ?*anyopaque,
    record: *const fn (?*anyopaque, *db.Transaction, []const u8, model.Fact, model.OwnerId, ?i64) db.DatabaseError!void,
    /// Uses the current run's partition and acquires any additional scope.
    run_partitioned: bool = false,

    pub const none: Sink = .{ .context = null, .record = ignore, .run_partitioned = true };

    fn ignore(_: ?*anyopaque, _: *db.Transaction, _: []const u8, _: model.Fact, _: model.OwnerId, _: ?i64) db.DatabaseError!void {}
};

pub const Companion = struct {
    store: upstream.Store,
    services: upstream.AppendServices,

    pub fn service(companion: *const Companion) Sink {
        return .{ .context = @constCast(companion), .record = record, .run_partitioned = true };
    }

    fn record(context: ?*anyopaque, tx: *db.Transaction, run: []const u8, fact: model.Fact, owner: model.OwnerId, grant: ?i64) db.DatabaseError!void {
        const self: *const Companion = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        var arena: std.heap.ArenaAllocator = .init(tx.writer.allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const stream = journal.companionRunId(scratch, self.services.digest, "run-store", run) catch |err| return dbError(err);
        var owner_fields: std.json.ObjectMap = .{};
        try owner_fields.put(scratch, "hostId", .{ .string = owner.host_id });
        try owner_fields.put(scratch, "pid", .{ .integer = @intCast(owner.pid) });
        try owner_fields.put(scratch, "nonce", .{ .string = owner.nonce });
        var payload: std.json.ObjectMap = .{};
        try payload.put(scratch, "runId", .{ .string = run });
        try payload.put(scratch, "owner", .{ .object = owner_fields });
        try payload.put(scratch, "grantedAtMs", if (grant) |millis| .{ .integer = millis } else .null);
        var meta: std.json.ObjectMap = .{};
        try meta.put(scratch, "runId", .{ .string = run });
        const event_type = switch (fact) {
            .claimed => "flows.consensus.claimed",
            .activated => "flows.consensus.activated",
            .released => "flows.consensus.released",
            .stolen => "flows.consensus.stolen",
            .expired => "flows.consensus.expired",
        };
        _ = self.store.appendInTransaction(tx, scratch, .{
            .run_id = stream,
            .source_id = "flows.run-store",
            .event_type = event_type,
            .payload = .{ .object = payload },
            .meta = .{ .object = meta },
        }, .unfenced, self.services) catch |err| return dbError(err);
    }
};

fn dbError(err: upstream.TransactionError) db.DatabaseError {
    return switch (err) {
        error.OutOfMemory, error.Canceled, error.Busy, error.Constraint, error.DatabaseIo, error.Schema, error.UnsupportedBackend, error.UnknownDatabaseFailure, error.RollbackFailed, error.PublicationFailed, error.InvalidStatement, error.InvalidTransaction => |cause| cause,
        else => error.UnknownDatabaseFailure,
    };
}
