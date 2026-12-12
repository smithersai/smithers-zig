//! Append-only source observations under the pinned run and environment fence.
const std = @import("std");
const crypto = @import("../crypto.zig");
const db = @import("../database.zig");
const run = @import("../run_store_upstream/model.zig");
const snapshot_wire = @import("plan_input_snapshot.zig");
pub const projection = @import("plan_input_projection.zig");

const Allocator = std.mem.Allocator;
const Tx = db.Transaction;
const Value = db.Value;
const DbError = db.DatabaseError;
const max_generation = (1 << 53) - 1;
const OperationError = DbError || PlanInputError;

pub const Address = struct {
    run_id: []const u8,
    plan_id: []const u8,
    base_digest: []const u8,
    environment_digest: []const u8,
    generation: u64,
};

pub const Snapshot = snapshot_wire.Snapshot;
pub const Node = snapshot_wire.Node;
pub const Read = snapshot_wire.Read;
pub const Pin = snapshot_wire.Pin;
pub const maximum_snapshot_characters = snapshot_wire.maximum_characters;

pub const PlanInputError = error{
    InvalidInput,
    CorruptState,
    IncompatibleState,
    FenceLost,
    TransactionOpen,
    PersistenceFailed,
};
pub const Error = PlanInputError || Allocator.Error || std.Io.Cancelable;
pub const error_tag = "@smthrs/engine-store/PlanInputError";

pub const Observation = struct {
    arena: std.heap.ArenaAllocator,
    snapshot: Snapshot,

    pub fn deinit(observation: *Observation) void {
        observation.arena.deinit();
        observation.* = undefined;
    }
};

pub const Store = struct {
    writer: *db.DurableWriter,
    digest: crypto.Digest,

    /// Reads committed data under the run lock. An explicit enclosing
    /// transaction cannot admit execution from its speculative rows.
    pub fn get(store: Store, allocator: Allocator, outer: ?*Tx, address: Address, owner: run.OwnerId) Error!?Observation {
        if (outer != null) return error.TransactionOpen;
        return store.access(allocator, null, address, owner, null);
    }

    pub fn record(store: Store, allocator: Allocator, address: Address, owner: run.OwnerId, snapshot: Snapshot) Error!Observation {
        return (try store.access(allocator, null, address, owner, snapshot)) orelse error.PersistenceFailed;
    }

    /// The observation becomes usable only after the caller commits.
    pub fn recordInTransaction(store: Store, allocator: Allocator, tx: *Tx, address: Address, owner: run.OwnerId, snapshot: Snapshot) Error!Observation {
        return (try store.access(allocator, tx, address, owner, snapshot)) orelse error.PersistenceFailed;
    }

    fn access(store: Store, allocator: Allocator, outer: ?*Tx, address: Address, owner: run.OwnerId, proposed: ?Snapshot) Error!?Observation {
        if (!validAddress(address) or !run.validOwner(owner)) return error.InvalidInput;
        if (outer) |tx| if (tx.writer != store.writer) return error.PersistenceFailed;
        var input_arena: std.heap.ArenaAllocator = .init(allocator);
        defer input_arena.deinit();
        var staged: ?Staged = null;
        if (proposed) |snapshot| {
            const encoded = snapshot_wire.encode(input_arena.allocator(), snapshot, address.generation) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidSnapshot => return error.InvalidInput,
            };
            staged = .{ .bytes = encoded, .checksum = store.digest.digest(encoded) catch return error.PersistenceFailed };
        }
        var operation: Operation = .{
            .arena = .init(allocator),
            .address = address,
            .owner = owner,
            .digest = store.digest,
            .proposed = staged,
        };
        defer operation.arena.deinit();
        const body: db.Body = .{ .context = &operation, .run = Operation.apply };
        const access_result = if (outer) |tx| tx.savepoint(body) else store.writer.write(body);
        access_result catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidStatement => return operation.refusal orelse error.PersistenceFailed,
            else => return error.PersistenceFailed,
        };
        const result = operation.result orelse return null;
        const observation: Observation = .{ .arena = operation.arena, .snapshot = result };
        operation.arena = .init(allocator);
        return observation;
    }
};

fn validAddress(address: Address) bool {
    if (address.generation > max_generation) return false;
    for ([_][]const u8{ address.run_id, address.plan_id, address.base_digest, address.environment_digest }) |text| {
        if (!snapshot_wire.nonEmpty(text) or std.mem.indexOfScalar(u8, text, 0) != null) return false;
    }
    return true;
}

const Staged = struct { bytes: []const u8, checksum: [64]u8 };

const Operation = struct {
    arena: std.heap.ArenaAllocator,
    address: Address,
    owner: run.OwnerId,
    digest: crypto.Digest,
    proposed: ?Staged,
    result: ?Snapshot = null,
    refusal: ?PlanInputError = null,

    fn apply(context: ?*anyopaque, tx: *Tx) DbError!void {
        const operation: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        _ = operation.arena.reset(.retain_capacity);
        operation.result = null;
        operation.refusal = null;
        operation.result = operation.readOrWrite(tx) catch |err| switch (err) {
            error.InvalidInput, error.CorruptState, error.IncompatibleState, error.FenceLost, error.TransactionOpen, error.PersistenceFailed => |failure| {
                operation.refusal = failure;
                return error.InvalidStatement;
            },
            else => |failure| return failure,
        };
    }

    fn readOrWrite(operation: *Operation, tx: *Tx) OperationError!?Snapshot {
        const status = Queries.init(tx.writer.client.dialect);
        const local = operation.arena.allocator();
        const address = operation.address;
        const owner = operation.owner;
        const scope: Value = .{ .text = address.run_id };
        if (!try lockRunningOwner(tx, address.run_id, owner)) return error.FenceLost;
        var flag: Found = .{};
        _ = try tx.execute(status.legacy, &.{scope}, flag.sink());
        if (flag.present) return error.IncompatibleState;

        var head: Head = .{ .allocator = local };
        _ = try read(tx, status.head, &.{scope}, .{ .context = &head, .row = Head.capture });
        const plan_id: Value = .{ .text = address.plan_id };
        const generation: Value = .{ .integer = @intCast(address.generation) };
        if (head.value) |current| {
            if (!same(current.plan, address.plan_id) or !same(current.base, address.base_digest) or
                !same(current.environment orelse return error.IncompatibleState, address.environment_digest))
                return error.IncompatibleState;
            var counts: Counts = .{};
            _ = try read(tx, status.counts, &.{ scope, plan_id }, .{ .context = &counts, .row = Counts.capture });
            const last: i64 = @intCast(current.generation);
            if (counts.count != last + 1 or counts.first != 0 or
                counts.last != last or address.generation > current.generation + 1)
                return error.CorruptState;
            if (address.generation <= current.generation) {
                var row: RawSnapshot = .{ .allocator = local };
                _ = try read(tx, status.snapshot, &.{ scope, plan_id, generation, .{ .integer = snapshot_wire.maximum_bytes } }, .{ .context = &row, .row = RawSnapshot.capture });
                const stored = row.value orelse return error.CorruptState;
                snapshot_wire.checkSize(stored.bytes) catch return error.CorruptState;
                const hash = operation.digest.digest(stored.bytes) catch return error.PersistenceFailed;
                if (!same(&hash, stored.checksum)) return error.CorruptState;
                return try parse(local, stored.bytes, address.generation);
            }
            if (operation.proposed == null) return null;
            if (try tx.execute(status.advance, &.{ scope, plan_id, generation }, null) != 1) return error.PersistenceFailed;
        } else {
            flag = .{};
            _ = try tx.execute(status.orphan, &.{ scope, plan_id }, flag.sink());
            if (address.generation != 0 or flag.present) return error.CorruptState;
            if (operation.proposed == null) return null;
            const params: []const Value = &.{ scope, plan_id, .{ .text = address.base_digest }, .{ .text = address.environment_digest } };
            if (try tx.execute(status.initial, params, null) != 1) return error.PersistenceFailed;
        }
        const staged = operation.proposed orelse return error.PersistenceFailed;
        const params: []const Value = &.{ scope, plan_id, generation, .{ .text = staged.bytes }, .{ .text = &staged.checksum } };
        if (try tx.execute(status.insert, params, null) != 1) return error.PersistenceFailed;
        return try parse(local, staged.bytes, address.generation);
    }
};

/// Input and merge writes fence the same exact running owner.
pub fn lockRunningOwner(tx: *Tx, run_id: []const u8, owner: run.OwnerId) DbError!bool {
    const query = Queries.init(tx.writer.client.dialect).owner;
    var found: Found = .{};
    _ = try tx.execute(query, &.{
        .{ .text = run_id }, .{ .text = owner.host_id }, .{ .integer = @intCast(owner.pid) }, .{ .text = owner.nonce },
    }, found.sink());
    return found.present;
}

fn parse(arena: Allocator, bytes: []const u8, generation: u64) Error!Snapshot {
    return snapshot_wire.decode(arena, bytes, generation) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidSnapshot => error.CorruptState,
    };
}

fn read(tx: *Tx, statement: []const u8, args: []const Value, sink: db.RowSink) OperationError!u64 {
    return tx.execute(statement, args, sink) catch |err| switch (err) {
        error.Schema => error.CorruptState,
        else => |reason| reason,
    };
}

fn same(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}

const Found = struct {
    present: bool = false,

    fn sink(found: *Found) db.RowSink {
        return .{ .context = found, .row = capture };
    }

    fn capture(context: ?*anyopaque, fields: []const db.Field) DbError!void {
        const found: *Found = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (found.present or fields.len != 1 or fields[0].value != .integer or fields[0].value.integer != 1)
            return error.Schema;
        found.present = true;
    }
};

const Head = struct {
    allocator: Allocator,
    value: ?struct { plan: []const u8, base: []const u8, environment: ?[]const u8, generation: u64 } = null,

    fn capture(context: ?*anyopaque, fields: []const db.Field) DbError!void {
        const head: *Head = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (head.value != null or fields.len != 4 or fields[0].value != .text or
            fields[1].value != .text or fields[3].value != .integer)
            return error.Schema;
        const plan_id = fields[0].value.text;
        const base = fields[1].value.text;
        const environment: ?[]const u8 = switch (fields[2].value) {
            .null => null,
            .text => |text| env: {
                if (!snapshot_wire.nonEmpty(text)) return error.Schema;
                break :env try head.allocator.dupe(u8, text);
            },
            else => return error.Schema,
        };
        const generation = fields[3].value.integer;
        if (!snapshot_wire.nonEmpty(plan_id) or !snapshot_wire.nonEmpty(base) or
            generation < 0 or generation > max_generation) return error.Schema;
        head.value = .{
            .plan = try head.allocator.dupe(u8, plan_id),
            .base = try head.allocator.dupe(u8, base),
            .environment = environment,
            .generation = @intCast(generation),
        };
    }
};

const Counts = struct {
    captured: bool = false,
    count: i64 = -1,
    first: i64 = -1,
    last: i64 = -1,

    fn capture(context: ?*anyopaque, fields: []const db.Field) DbError!void {
        const counts: *Counts = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (counts.captured or fields.len != 3 or fields[0].value != .integer or
            fields[1].value != .integer or fields[2].value != .integer) return error.Schema;
        counts.* = .{ .captured = true, .count = fields[0].value.integer, .first = fields[1].value.integer, .last = fields[2].value.integer };
    }
};

const RawSnapshot = struct {
    allocator: Allocator,
    value: ?struct { bytes: []const u8, checksum: []const u8 } = null,

    fn capture(context: ?*anyopaque, fields: []const db.Field) DbError!void {
        const snapshot: *RawSnapshot = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (snapshot.value != null or fields.len != 2 or fields[0].value != .text or fields[1].value != .text or
            fields[0].value.text.len > snapshot_wire.maximum_bytes or fields[1].value.text.len != 64)
            return error.Schema;
        snapshot.value = .{
            .bytes = try snapshot.allocator.dupe(u8, fields[0].value.text),
            .checksum = try snapshot.allocator.dupe(u8, fields[1].value.text),
        };
    }
};

const Queries = struct {
    owner: []const u8,
    legacy: []const u8,
    head: []const u8,
    counts: []const u8,
    snapshot: []const u8,
    orphan: []const u8,
    initial: []const u8,
    advance: []const u8,
    insert: []const u8,

    fn init(dialect: db.Dialect) Queries {
        return switch (dialect) {
            .sqlite => sqlite,
            .postgres => postgres,
        };
    }

    const sqlite: Queries = .{
        .owner = "SELECT 1 FROM flows_runs WHERE run_id=?1 AND status='running' AND cancel_requested_at_ms IS NULL" ++
            " AND CAST(run_id AS BLOB)=CAST(?1 AS BLOB) AND owner_pid=?3" ++
            " AND CAST(owner_host_id AS BLOB)=CAST(?2 AS BLOB) AND CAST(owner_nonce AS BLOB)=CAST(?4 AS BLOB)",
        .legacy = "SELECT 1 FROM flows_plan_input_legacy_runs WHERE run_id=?1",
        .head = "SELECT plan_id,base_digest,environment_digest,generation FROM flows_plan_input_heads WHERE run_id=?1",
        .counts = "SELECT count(*),coalesce(min(generation),-1),coalesce(max(generation),-1) FROM flows_plan_input_generations WHERE run_id=?1 AND plan_id=?2",
        .snapshot = "SELECT CASE WHEN length(CAST(snapshot_json AS BLOB))<=?4 THEN snapshot_json END,checksum" ++
            " FROM flows_plan_input_generations WHERE run_id=?1 AND plan_id=?2 AND generation=?3",
        .orphan = "SELECT 1 FROM flows_plan_input_generations WHERE run_id=?1 AND plan_id=?2 LIMIT 1",
        .initial = "INSERT INTO flows_plan_input_heads (run_id,plan_id,base_digest,environment_digest,merge_state_version,generation) VALUES (?1,?2,?3,?4,1,0)",
        .advance = "UPDATE flows_plan_input_heads SET generation=?3 WHERE run_id=?1 AND plan_id=?2",
        .insert = "INSERT INTO flows_plan_input_generations (run_id,plan_id,generation,snapshot_json,checksum) VALUES (?1,?2,?3,?4,?5)",
    };
    const postgres: Queries = .{
        .owner = "SELECT 1 FROM flows_runs WHERE run_id=$1 AND status='running' AND cancel_requested_at_ms IS NULL" ++
            " AND pg_catalog.convert_to(run_id,'UTF8')=pg_catalog.convert_to($1,'UTF8') AND owner_pid=$3" ++
            " AND pg_catalog.convert_to(owner_host_id,'UTF8')=pg_catalog.convert_to($2,'UTF8')" ++
            " AND pg_catalog.convert_to(owner_nonce,'UTF8')=pg_catalog.convert_to($4,'UTF8') FOR UPDATE",
        .legacy = "SELECT 1 FROM flows_plan_input_legacy_runs WHERE run_id=$1",
        .head = "SELECT plan_id,base_digest,environment_digest,generation::bigint FROM flows_plan_input_heads WHERE run_id=$1",
        .counts = "SELECT count(*),coalesce(min(generation),-1)::bigint,coalesce(max(generation),-1)::bigint FROM flows_plan_input_generations WHERE run_id=$1 AND plan_id=$2",
        .snapshot = "SELECT CASE WHEN octet_length(snapshot_json)<=$4 THEN snapshot_json END,checksum" ++
            " FROM flows_plan_input_generations WHERE run_id=$1 AND plan_id=$2 AND generation=$3",
        .orphan = "SELECT 1 FROM flows_plan_input_generations WHERE run_id=$1 AND plan_id=$2 LIMIT 1",
        .initial = "INSERT INTO flows_plan_input_heads (run_id,plan_id,base_digest,environment_digest,merge_state_version,generation) VALUES ($1,$2,$3,$4,1,0)",
        .advance = "UPDATE flows_plan_input_heads SET generation=$3 WHERE run_id=$1 AND plan_id=$2",
        .insert = "INSERT INTO flows_plan_input_generations (run_id,plan_id,generation,snapshot_json,checksum) VALUES ($1,$2,$3,$4,$5)",
    };
};

test {
    _ = projection;
    _ = snapshot_wire;
}
