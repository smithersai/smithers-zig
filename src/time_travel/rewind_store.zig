//! Persistent rewind audit and compensation receipt records.
const std = @import("std");
const db = @import("../database.zig");
const bounded = @import("../bounded_json.zig");
const travel = @import("../time_travel.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Error = travel.TimeTravelError;

pub const AuditStatus = enum { in_progress, completed, failed };

pub const Audit = struct {
    id: []const u8,
    run_id: []const u8,
    frame: travel.Frame,
    status: AuditStatus,
    rate_limit: ?Json = null,
    detail: ?Json = null,
};

/// Present JSON null replaces the old value. An absent field preserves it.
pub const AuditPatch = struct {
    status: ?AuditStatus = null,
    rate_limit: ?Json = null,
    detail: ?Json = null,
};

pub const Receipt = struct {
    id: []const u8,
    audit_id: []const u8,
    effect_id: []const u8,
    receipt: Json,
};

pub const Audits = struct {
    arena: std.heap.ArenaAllocator,
    items: []const Audit,

    pub fn deinit(audits: *Audits) void {
        audits.arena.deinit();
        audits.* = undefined;
    }
};

pub const QuarantineResult = enum { absent, entered, busy };
pub const Settlement = enum { completed, failed };

/// The scheduler's wait-state change must share the audit's write transaction.
pub const RunQuarantine = struct {
    context: ?*const anyopaque,
    enter_fn: *const fn (?*const anyopaque, *db.Transaction, []const u8, []const u8) db.DatabaseError!QuarantineResult,
    settle_fn: *const fn (?*const anyopaque, *db.Transaction, []const u8, []const u8, Settlement) db.DatabaseError!void,
};

pub const SqlRewindStore = struct {
    writer: *db.DurableWriter,
    quarantine: RunQuarantine,

    pub fn initialize(store: SqlRewindStore) Error!void {
        store.writer.write(.{ .context = null, .run = createTables }) catch |err| return fromDatabase(err);
    }

    pub fn writeAudit(store: SqlRewindStore, audit: Audit) Error!void {
        return store.writeAuditIn(null, audit);
    }

    pub fn writeAuditIn(store: SqlRewindStore, tx: ?*db.Transaction, audit: Audit) Error!void {
        if (!identifier(audit.id) or !identifier(audit.run_id) or !identifier(audit.frame.lineage_id) or
            audit.frame.seq > travel.max_safe_integer) return error.Invalid;
        var scratch: std.heap.ArenaAllocator = .init(store.writer.allocator);
        defer scratch.deinit();
        const allocator = scratch.allocator();
        var operation: WriteAudit = .{
            .audit = audit,
            .rate = try optionalJson(allocator, audit.rate_limit),
            .detail = try optionalJson(allocator, audit.detail),
            .quarantine = store.quarantine,
        };
        store.write(tx, .{ .context = &operation, .run = WriteAudit.execute }) catch |err| {
            return if (err == error.Constraint and operation.contended) error.Busy else fromDatabase(err);
        };
    }

    pub fn updateAudit(store: SqlRewindStore, id: []const u8, patch: AuditPatch) Error!void {
        return store.updateAuditIn(null, id, patch);
    }

    pub fn updateAuditIn(store: SqlRewindStore, tx: ?*db.Transaction, id: []const u8, patch: AuditPatch) Error!void {
        if (!identifier(id)) return error.Invalid;
        var scratch: std.heap.ArenaAllocator = .init(store.writer.allocator);
        defer scratch.deinit();
        const allocator = scratch.allocator();
        var operation: UpdateAudit = .{
            .id = id,
            .allocator = allocator,
            .status = patch.status,
            .rate = try optionalJson(allocator, patch.rate_limit),
            .detail = try optionalJson(allocator, patch.detail),
            .quarantine = store.quarantine,
        };
        store.write(tx, .{ .context = &operation, .run = UpdateAudit.execute }) catch |err| {
            return if (err == error.Constraint and operation.contended) error.Busy else fromDatabase(err);
        };
        if (operation.missing) return error.NotFound;
    }

    pub fn pendingAudits(store: SqlRewindStore, allocator: Allocator) Error!Audits {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        var reader: AuditRows = .{ .allocator = arena.allocator() };
        store.writer.query(
            "SELECT id, run_id, lineage_id, seq, status, rate_limit_json, detail_json FROM flows_time_travel_audits " ++
                "WHERE status = 'in_progress' ORDER BY id",
            &.{},
            .{ .context = &reader, .row = AuditRows.read },
        ) catch |err| return fromDatabase(err);
        return .{ .arena = arena, .items = reader.items.items };
    }

    pub fn recordReceipt(store: SqlRewindStore, receipt: Receipt) Error!void {
        return store.recordReceiptIn(null, receipt);
    }

    pub fn recordReceiptIn(store: SqlRewindStore, tx: ?*db.Transaction, receipt: Receipt) Error!void {
        if (!identifier(receipt.id) or !identifier(receipt.audit_id) or !identifier(receipt.effect_id)) return error.Invalid;
        var scratch: std.heap.ArenaAllocator = .init(store.writer.allocator);
        defer scratch.deinit();
        var operation: WriteReceipt = .{ .receipt = receipt, .json = try encode(scratch.allocator(), receipt.receipt) };
        store.write(tx, .{ .context = &operation, .run = WriteReceipt.execute }) catch |err| return fromDatabase(err);
    }

    fn write(store: SqlRewindStore, tx: ?*db.Transaction, body: db.Body) db.DatabaseError!void {
        if (tx) |transaction| {
            if (transaction.writer != store.writer) return error.InvalidTransaction;
            return transaction.savepoint(body);
        }
        return store.writer.write(body);
    }
};

const WriteAudit = struct {
    audit: Audit,
    rate: db.Value,
    detail: db.Value,
    quarantine: RunQuarantine,
    contended: bool = false,

    fn execute(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const operation: *WriteAudit = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        operation.contended = false;
        const audit = operation.audit;
        _ = try tx.execute(sql(
            "INSERT INTO flows_time_travel_audits (id, run_id, lineage_id, seq, status, rate_limit_json, detail_json) " ++
                "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            tx.writer.client.dialect,
        ), &.{ .{ .text = audit.id }, .{ .text = audit.run_id }, .{ .text = audit.frame.lineage_id }, .{ .integer = @intCast(audit.frame.seq) }, .{ .text = @tagName(audit.status) }, operation.rate, operation.detail }, null);
        if (audit.status != .in_progress) return;
        const port = operation.quarantine;
        if (try port.enter_fn(port.context, tx, audit.run_id, audit.id) == .busy) {
            operation.contended = true;
            return error.Constraint;
        }
    }
};

const UpdateAudit = struct {
    id: []const u8,
    allocator: Allocator,
    status: ?AuditStatus,
    rate: db.Value,
    detail: db.Value,
    quarantine: RunQuarantine,
    missing: bool = false,
    contended: bool = false,

    fn execute(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const operation: *UpdateAudit = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        operation.contended = false;
        const dialect = tx.writer.client.dialect;
        var current: AuditIdentity = .{ .allocator = operation.allocator };
        defer if (current.run_id) |id| operation.allocator.free(id);
        const args = [_]db.Value{.{ .text = operation.id }};
        _ = try tx.execute(switch (dialect) {
            .sqlite => "SELECT run_id, status FROM flows_time_travel_audits WHERE id = ?1",
            .postgres => "SELECT run_id, status FROM flows_time_travel_audits WHERE id = $1 FOR UPDATE",
        }, &args, .{ .context = &current, .row = AuditIdentity.read });
        operation.missing = current.run_id == null;
        const run_id = current.run_id orelse return;
        const status = operation.status orelse current.status;
        _ = try tx.execute(sql(
            "UPDATE flows_time_travel_audits SET status = ?2, rate_limit_json = COALESCE(?3, rate_limit_json), " ++
                "detail_json = COALESCE(?4, detail_json) WHERE id = ?1",
            dialect,
        ), &(args ++ [_]db.Value{ .{ .text = @tagName(status) }, operation.rate, operation.detail }), null);
        const port = operation.quarantine;
        const settlement: Settlement = switch (status) {
            .completed => .completed,
            .failed => .failed,
            .in_progress => {
                if (current.status != .in_progress and try port.enter_fn(port.context, tx, run_id, operation.id) == .busy) {
                    operation.contended = true;
                    return error.Constraint;
                }
                return;
            },
        };
        try port.settle_fn(port.context, tx, run_id, operation.id, settlement);
    }
};

const WriteReceipt = struct {
    receipt: Receipt,
    json: []const u8,

    fn execute(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const operation: *const WriteReceipt = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const receipt = operation.receipt;
        _ = try tx.execute(sql(
            "INSERT INTO flows_time_travel_receipts (id, audit_id, effect_id, receipt_json) VALUES (?1, ?2, ?3, ?4)",
            tx.writer.client.dialect,
        ), &.{ .{ .text = receipt.id }, .{ .text = receipt.audit_id }, .{ .text = receipt.effect_id }, .{ .text = operation.json } }, null);
    }
};

const AuditIdentity = struct {
    allocator: Allocator,
    run_id: ?[]const u8 = null,
    status: AuditStatus = .in_progress,

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const identity: *AuditIdentity = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fields.len != 2 or identity.run_id != null) return error.InvalidStatement;
        identity.status = try statusValue(fields[1].value);
        identity.run_id = try identity.allocator.dupe(u8, try idValue(fields[0].value));
    }
};

const AuditRows = struct {
    allocator: Allocator,
    items: std.ArrayList(Audit) = .empty,

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const reader: *AuditRows = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fields.len != 7 or fields[3].value != .integer) return error.InvalidStatement;
        const seq = fields[3].value.integer;
        if (seq < 0 or seq > travel.max_safe_integer) return error.InvalidStatement;
        const allocator = reader.allocator;
        try reader.items.append(allocator, .{
            .id = try allocator.dupe(u8, try idValue(fields[0].value)),
            .run_id = try allocator.dupe(u8, try idValue(fields[1].value)),
            .frame = .{ .lineage_id = try allocator.dupe(u8, try idValue(fields[2].value)), .seq = @intCast(seq) },
            .status = try statusValue(fields[4].value),
            .rate_limit = try decode(allocator, fields[5].value),
            .detail = try decode(allocator, fields[6].value),
        });
    }
};

const max_json_bytes = 32 * 1024 * 1024;

fn encode(allocator: Allocator, value: Json) Error![]u8 {
    var admitted = try bounded.admit(allocator, value, .{
        .max_bytes = max_json_bytes,
        .max_depth = 128,
        .max_nodes = 100_000,
        .max_members = 100_000,
    }, .{});
    defer admitted.deinit();
    if (admitted == .refused) return error.Invalid;
    return std.json.Stringify.valueAlloc(allocator, admitted.ok.value, .{});
}

fn optionalJson(allocator: Allocator, value: ?Json) Error!db.Value {
    return .{ .text = try encode(allocator, value orelse return .null) };
}

fn decode(allocator: Allocator, value: db.Value) db.DatabaseError!?Json {
    const text = switch (value) {
        .null => return null,
        .text => |valid| valid,
        else => return error.InvalidStatement,
    };
    if (text.len > max_json_bytes) return error.InvalidStatement;
    return std.json.parseFromSliceLeaky(Json, allocator, text, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidStatement,
    };
}

fn idValue(value: db.Value) db.DatabaseError![]const u8 {
    if (value != .text or !identifier(value.text)) return error.InvalidStatement;
    return value.text;
}

fn statusValue(value: db.Value) db.DatabaseError!AuditStatus {
    if (value != .text) return error.InvalidStatement;
    return std.meta.stringToEnum(AuditStatus, value.text) orelse error.InvalidStatement;
}

fn identifier(value: []const u8) bool {
    return value.len != 0 and value.len <= 4096 and std.mem.indexOfScalar(u8, value, 0) == null and std.unicode.utf8ValidateSlice(value);
}

fn fromDatabase(err: db.DatabaseError) Error {
    return switch (err) {
        error.OutOfMemory, error.Canceled, error.Busy => |failure| failure,
        error.InvalidTransaction => error.Invalid,
        else => error.Unknown,
    };
}

pub fn sql(comptime statement: []const u8, dialect: db.Dialect) []const u8 {
    const postgres = comptime blk: {
        var result: [statement.len]u8 = statement[0..statement.len].*;
        for (result[0 .. result.len - 1], 0..) |*char, i| {
            if (char.* == '?' and std.ascii.isDigit(result[i + 1])) char.* = '$';
        }
        break :blk result;
    };
    return switch (dialect) {
        .sqlite => statement,
        .postgres => &postgres,
    };
}

fn createTables(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    _ = try tx.execute(
        "CREATE TABLE IF NOT EXISTS flows_time_travel_audits (id TEXT PRIMARY KEY NOT NULL CHECK (length(id) > 0), " ++
            "run_id TEXT NOT NULL CHECK (length(run_id) > 0), lineage_id TEXT NOT NULL CHECK (length(lineage_id) > 0), " ++
            "seq BIGINT NOT NULL CHECK (seq BETWEEN 0 AND 9007199254740991), " ++
            "status TEXT NOT NULL CHECK (status IN ('in_progress', 'completed', 'failed')), rate_limit_json TEXT, detail_json TEXT)",
        &.{},
        null,
    );
    _ = try tx.execute("CREATE INDEX IF NOT EXISTS flows_time_travel_audits_status_idx ON flows_time_travel_audits (status)", &.{}, null);
    _ = try tx.execute(
        "CREATE TABLE IF NOT EXISTS flows_time_travel_receipts (id TEXT PRIMARY KEY NOT NULL CHECK (length(id) > 0), " ++
            "audit_id TEXT NOT NULL CHECK (length(audit_id) > 0), effect_id TEXT NOT NULL CHECK (length(effect_id) > 0), receipt_json TEXT NOT NULL)",
        &.{},
        null,
    );
    _ = try tx.execute("CREATE INDEX IF NOT EXISTS flows_time_travel_receipts_audit_idx ON flows_time_travel_receipts (audit_id)", &.{}, null);
}

test {
    _ = @import("rewind_conformance.zig");
}
