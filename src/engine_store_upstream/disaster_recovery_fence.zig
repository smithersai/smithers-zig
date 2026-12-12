//! Invalidates all pre-backup owners under the restored writer transaction.
const std = @import("std");
const db = @import("../database.zig");
const crypto = @import("../crypto.zig");
const model = @import("disaster_recovery_model.zig");

const Allocator = std.mem.Allocator;
const Tx = db.Transaction;
const DatabaseError = db.DatabaseError;
const Error = model.Error;

pub const Summary = struct { clearedClaims: u64, suspendedRuns: u64 };

pub fn fence(allocator: Allocator, writer: *db.DurableWriter, random: crypto.host.SecureRandom, manifest: model.BackupManifest) Error!Summary {
    try model.validate(manifest);
    var run: Operation = .{ .allocator = allocator, .expected = manifest.database.migrations, .random = random };
    writer.write(.{ .context = &run, .run = Operation.apply }) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |specific| return specific,
        error.InvalidStatement => return run.refusal orelse error.Sql,
        else => return error.Sql,
    };
    return run.result;
}

pub const Ladder = struct {
    arena: Allocator,
    rows: std.ArrayList(model.AppliedMigration) = .empty,

    pub fn load(tx: *Tx, arena: Allocator) DatabaseError![]const model.AppliedMigration {
        var ladder: Ladder = .{ .arena = arena };
        _ = try tx.execute("SELECT migration_id,name FROM flows_migrations ORDER BY migration_id ASC", &.{}, .{
            .context = &ladder,
            .row = append,
        });
        return ladder.rows.items;
    }

    fn append(context: ?*anyopaque, fields: []const db.Field) DatabaseError!void {
        const ladder: *Ladder = @ptrCast(@alignCast(context orelse return error.Schema));
        if (fields.len != 2 or fields[0].value != .integer or fields[1].value != .text) return error.Schema;
        try ladder.rows.append(ladder.arena, .{
            .migrationId = @floatFromInt(fields[0].value.integer),
            .name = try ladder.arena.dupe(u8, fields[1].value.text),
        });
    }

    fn find(actual: []const model.AppliedMigration, id: f64) ?[]const u8 {
        if (!std.math.isFinite(id)) return null;
        var low: usize = 0;
        var high = actual.len;
        while (low < high) {
            const mid = low + (high - low) / 2;
            if (actual[mid].migrationId < id) {
                low = mid + 1;
            } else {
                high = mid;
            }
        }
        return if (low < actual.len and actual[low].migrationId == id) actual[low].name else null;
    }
};

const Operation = struct {
    allocator: Allocator,
    expected: []const model.AppliedMigration,
    random: crypto.host.SecureRandom,
    refusal: ?Error = null,
    result: Summary = .{ .clearedClaims = 0, .suspendedRuns = 0 },

    fn apply(context: ?*anyopaque, tx: *Tx) DatabaseError!void {
        const operation: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        var memory: std.heap.ArenaAllocator = .init(operation.allocator);
        defer memory.deinit();
        operation.refusal = null;
        const applied = try Ladder.load(tx, memory.allocator());
        for (operation.expected) |migration| {
            const present = Ladder.find(applied, migration.migrationId) orelse return operation.mismatch();
            if (!std.mem.eql(u8, present, migration.name)) return operation.mismatch();
        }

        const cleared = try tx.execute("UPDATE flows_runs SET claim_host_id=NULL,claim_pid=NULL,claim_nonce=NULL," ++
            "claimed_at_ms=NULL WHERE claim_host_id IS NOT NULL", &.{}, null);
        const suspended = try tx.execute("UPDATE flows_runs SET status='suspended',owner_host_id=NULL,owner_pid=NULL," ++
            "owner_nonce=NULL,heartbeat_at_ms=NULL,waiting_reason='released',waiting_wake_at_ms=NULL,waiting_token=NULL " ++
            "WHERE status='running'", &.{}, null);
        _ = try tx.execute("DELETE FROM flows_consensus_leases", &.{}, null);
        try operation.rotate(tx);
        operation.result = .{ .clearedClaims = cleared, .suspendedRuns = suspended };
    }

    fn mismatch(operation: *Operation) DatabaseError {
        operation.refusal = error.SchemaMismatch;
        return error.InvalidStatement;
    }

    fn rotate(operation: *Operation, tx: *Tx) DatabaseError!void {
        const Capture = struct {
            present: bool = false,

            fn row(context: ?*anyopaque, fields: []const db.Field) DatabaseError!void {
                const found: *@This() = @ptrCast(@alignCast(context orelse return error.Schema));
                if (found.present or fields.len != 1 or fields[0].value != .integer or fields[0].value.integer != 1) return error.Schema;
                found.present = true;
            }
        };
        var tables: Capture = .{};
        const query = switch (tx.writer.client.dialect) {
            .sqlite => "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='flows_run_source'",
            .postgres => "SELECT 1 FROM pg_tables WHERE schemaname=current_schema() AND tablename='flows_run_source'",
        };
        _ = try tx.execute(query, &.{}, .{ .context = &tables, .row = Capture.row });
        if (!tables.present) return;
        var entropy: [16]u8 = undefined;
        operation.random.fill(tx.writer.io, &entropy) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.EntropyUnavailable => return error.DatabaseIo,
        };
        const source = std.fmt.bytesToHex(entropy, .lower);
        const update = switch (tx.writer.client.dialect) {
            .sqlite => "UPDATE flows_run_source SET source=?1 WHERE singleton=1 AND source<>?1",
            .postgres => "UPDATE flows_run_source SET source=$1 WHERE singleton=1 AND source<>$1",
        };
        if (try tx.execute(update, &.{.{ .text = &source }}, null) != 1) return error.Schema;
    }
};
