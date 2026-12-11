//! Consensus over the native RunStore on the journal writer's connection.
const std = @import("std");
const db = @import("../database.zig");
const crypto = @import("../crypto.zig");
const run_store = @import("../run_store.zig");
const model = @import("model.zig");
const SqliteStore = @import("sqlite_store.zig");

pub const NativeConsensus = struct {
    digest: crypto.Digest,
    max_row_bytes: usize = 32 * 1024 * 1024,

    pub fn service(consensus: *NativeConsensus) SqliteStore.Consensus {
        return .{ .context = consensus, .guard = guard };
    }

    fn guard(context: ?*anyopaque, tx: *db.Transaction, id: model.RunId, owner: model.OwnerId) db.DatabaseError!bool {
        const consensus: *const NativeConsensus = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (tx.writer.client.dialect != .sqlite) return error.UnsupportedBackend;
        const key = run_store.storageKey(consensus.digest, id) catch return error.InvalidStatement;
        var reader: Reader = .{ .allocator = tx.writer.allocator, .id = id, .owner = owner, .max = consensus.max_row_bytes };
        _ = try tx.execute("SELECT payload FROM smithers_native_state WHERE id = ?1", &.{.{ .text = &key }}, .{ .context = &reader, .row = Reader.read });
        return reader.accepted;
    }
};

const Reader = struct {
    allocator: std.mem.Allocator,
    id: model.RunId,
    owner: model.OwnerId,
    max: usize,
    accepted: bool = false,

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const reader: *Reader = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fields.len != 1 or fields[0].value != .blob or fields[0].value.blob.len > reader.max) return error.InvalidStatement;
        const document = std.json.parseFromSlice(run_store.RunRow, reader.allocator, fields[0].value.blob, .{}) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidStatement,
        };
        defer document.deinit();
        const row = document.value;
        if (!std.mem.eql(u8, reader.id, row.runId)) return error.InvalidStatement;
        const owner = row.snapshot.owner orelse return;
        reader.accepted = row.snapshot.status == .running and row.claim == null and row.rewindAuditId == null and
            reader.owner.eql(.{ .host_id = owner.host_id, .nonce = owner.nonce, .pid = owner.pid });
    }
};
