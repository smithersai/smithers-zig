//! Fence adapter for the shared native run-store snapshot relation.
const std = @import("std");
const crypto = @import("../crypto.zig");
const database = @import("../database.zig");
const run_store = @import("../run_store.zig");
const model = @import("model.zig");

pub const NativeRunFence = struct {
    digest: crypto.Digest,

    pub fn service(fence: *const NativeRunFence) model.RunFence {
        return .{ .context = fence, .check_fn = check };
    }

    fn check(
        context: ?*const anyopaque,
        tx: *database.Transaction,
        run_id: []const u8,
        owner: model.OwnerId,
    ) database.DatabaseError!model.FenceStatus {
        const fence: *const NativeRunFence = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const key = run_store.storageKey(fence.digest, run_id) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Canceled => return error.Canceled,
            else => return error.UnknownDatabaseFailure,
        };
        var reader: FenceReader = .{ .allocator = tx.writer.allocator, .run_id = run_id, .owner = owner };
        const query = switch (tx.writer.client.dialect) {
            .sqlite => "SELECT payload FROM smithers_native_state WHERE id = ?1",
            .postgres => "SELECT payload FROM smithers_native_state WHERE id = $1 FOR UPDATE",
        };
        _ = try tx.execute(query, &.{.{ .text = &key }}, .{ .context = &reader, .row = FenceReader.read });
        return reader.result;
    }
};

const FenceReader = struct {
    allocator: std.mem.Allocator,
    run_id: []const u8,
    owner: model.OwnerId,
    result: model.FenceStatus = .run_not_found,

    fn read(context: ?*anyopaque, fields: []const database.Field) database.DatabaseError!void {
        const reader: *FenceReader = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (reader.result != .run_not_found or fields.len != 1 or fields[0].value != .blob) {
            reader.result = .corrupt;
            return;
        }
        const Projection = struct { runId: []const u8, snapshot: run_store.RunSnapshot };
        const data = std.json.parseFromSlice(Projection, reader.allocator, fields[0].value.blob, .{
            .ignore_unknown_fields = true,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                reader.result = .corrupt;
                return;
            },
        };
        defer data.deinit();
        if (!std.mem.eql(u8, reader.run_id, data.value.runId)) {
            reader.result = .corrupt;
            return;
        }
        const snap = data.value.snapshot;
        const valid = if (snap.owner) |owner| owner.eql(reader.owner) else false;
        reader.result = if (valid and snap.status == .running) .owned else .lost;
    }
};
