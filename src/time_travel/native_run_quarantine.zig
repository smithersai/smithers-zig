//! Rewind quarantine on the native RunStore's revision-fenced SQL row.
const std = @import("std");
const crypto = @import("../crypto.zig");
const db = @import("../database.zig");
const runs = @import("../run_store.zig");
const backend = @import("../engine_store_sql.zig");
const rewind = @import("rewind_store.zig");

pub const NativeRunQuarantine = struct {
    store: *const backend.SqlStore,
    digest: crypto.Digest,

    pub fn service(quarantine: *const NativeRunQuarantine) rewind.RunQuarantine {
        return .{ .context = quarantine, .enter_fn = enter, .settle_fn = settle };
    }

    fn enter(context: ?*const anyopaque, tx: *db.Transaction, run_id: []const u8, audit_id: []const u8) db.DatabaseError!rewind.QuarantineResult {
        const quarantine: *const NativeRunQuarantine = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        var scratch: std.heap.ArenaAllocator = .init(tx.writer.allocator);
        defer scratch.deinit();
        const allocator = scratch.allocator();
        const address = try quarantine.key(tx, run_id);
        var current = (try quarantine.load(tx, allocator, &address, run_id)) orelse return error.InvalidStatement;
        if (current.row.rewindAuditId != null or current.row.claim != null or current.row.controlPaused) return .busy;
        current.row.rewindAuditId = audit_id;
        try quarantine.save(tx, allocator, &address, current);
        return .entered;
    }

    fn settle(context: ?*const anyopaque, tx: *db.Transaction, run_id: []const u8, audit_id: []const u8, settlement: rewind.Settlement) db.DatabaseError!void {
        const quarantine: *const NativeRunQuarantine = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        var scratch: std.heap.ArenaAllocator = .init(tx.writer.allocator);
        defer scratch.deinit();
        const allocator = scratch.allocator();
        const address = try quarantine.key(tx, run_id);
        var current = (try quarantine.load(tx, allocator, &address, run_id)) orelse return;
        const active = current.row.rewindAuditId orelse return;
        if (!std.mem.eql(u8, active, audit_id)) return;
        current.row.rewindAuditId = null;
        if (settlement == .completed) current.row.waiting = null;
        try quarantine.save(tx, allocator, &address, current);
    }

    fn key(quarantine: *const NativeRunQuarantine, tx: *db.Transaction, run_id: []const u8) db.DatabaseError![74]u8 {
        if (tx.writer != quarantine.store.writer) return error.InvalidTransaction;
        return runs.storageKey(quarantine.digest, run_id) catch |err| switch (err) {
            error.Canceled, error.OutOfMemory => |failure| failure,
            else => error.InvalidStatement,
        };
    }

    fn load(quarantine: *const NativeRunQuarantine, tx: *db.Transaction, allocator: std.mem.Allocator, address: []const u8, run_id: []const u8) db.DatabaseError!?Record {
        var reader: Reader = .{ .allocator = allocator, .run_id = run_id, .max_bytes = quarantine.store.max_bytes };
        _ = try tx.execute(switch (tx.writer.client.dialect) {
            .sqlite => "SELECT revision, payload FROM smithers_native_state WHERE id = ?1",
            .postgres => "SELECT revision, payload FROM smithers_native_state WHERE id = $1 FOR UPDATE",
        }, &.{.{ .text = address }}, .{ .context = &reader, .row = Reader.read });
        return reader.record;
    }

    fn save(quarantine: *const NativeRunQuarantine, tx: *db.Transaction, allocator: std.mem.Allocator, address: []const u8, record: Record) db.DatabaseError!void {
        const revision = std.math.add(i64, record.revision, 1) catch return error.Constraint;
        const payload = try std.json.Stringify.valueAlloc(allocator, record.row, .{});
        if (payload.len > quarantine.store.max_bytes) return error.Constraint;
        const count = try tx.execute(switch (tx.writer.client.dialect) {
            .sqlite => "UPDATE smithers_native_state SET revision = ?2, payload = ?3 WHERE id = ?1 AND revision = ?4",
            .postgres => "UPDATE smithers_native_state SET revision = $2, payload = $3 WHERE id = $1 AND revision = $4",
        }, &.{ .{ .text = address }, .{ .integer = revision }, .{ .blob = payload }, .{ .integer = record.revision } }, null);
        if (count != 1) return error.InvalidStatement;
    }
};

const Record = struct { revision: i64, row: runs.RunRow };

const Reader = struct {
    allocator: std.mem.Allocator,
    run_id: []const u8,
    max_bytes: usize,
    record: ?Record = null,

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const reader: *Reader = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (reader.record != null or fields.len != 2 or fields[0].value != .integer or fields[1].value != .blob) return error.InvalidStatement;
        const revision = fields[0].value.integer;
        const payload = fields[1].value.blob;
        if (revision < 1 or payload.len > reader.max_bytes) return error.InvalidStatement;
        const row = std.json.parseFromSliceLeaky(runs.RunRow, reader.allocator, payload, .{ .allocate = .alloc_always }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidStatement,
        };
        if (!std.mem.eql(u8, row.runId, reader.run_id)) return error.InvalidStatement;
        reader.record = .{ .revision = revision, .row = row };
    }
};
