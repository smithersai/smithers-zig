//! Durable, owner-fenced stop-merge decisions for native plan runs.
const std = @import("std");
const crypto = @import("../crypto.zig");
const db = @import("../database.zig");
const run = @import("../run_store_upstream/model.zig");
const inputs = @import("plan_inputs.zig");
const wire = @import("plan_merge_wire.zig");

const Allocator = std.mem.Allocator;
const Value = db.Value;
const Tx = db.Transaction;
const DbError = db.DatabaseError;
const OperationError = DbError || PlanMergeError;

pub const Identity = wire.Identity;
pub const Intent = wire.Intent;
pub const Completion = wire.Completion;
pub const Decision = wire.Decision;
pub const maximum_decision_characters = wire.maximum_characters;
pub const error_tag = "@smthrs/engine-store/PlanMergeError";

pub const PlanMergeError = error{
    InvalidInput,
    CorruptState,
    IncompatibleState,
    FenceLost,
    TransactionOpen,
    TransactionRequired,
    PersistenceFailed,
};
pub const Error = PlanMergeError || Allocator.Error || std.Io.Cancelable;

pub fn Owned(comptime T: type) type {
    return struct {
        arena: std.heap.ArenaAllocator,
        value: T,

        pub fn deinit(result: *@This()) void {
            result.arena.deinit();
            result.* = undefined;
        }
    };
}

pub const Store = struct {
    writer: *db.DurableWriter,
    digest: crypto.Digest,

    /// Recovery can only observe committed decisions.
    pub fn list(store: Store, allocator: Allocator, tx: ?*Tx, identity: Identity, owner: run.OwnerId) Error!Owned([]const Decision) {
        if (tx != null) return error.TransactionOpen;
        return store.access(allocator, null, identity, owner, .list);
    }

    /// Records the first intent. Replays return the previously admitted cohort.
    pub fn intend(store: Store, allocator: Allocator, tx: ?*Tx, identity: Identity, owner: run.OwnerId, value: Intent) Error!Owned(Intent) {
        var decisions = try store.access(allocator, tx, identity, owner, .{ .intend = value });
        errdefer decisions.deinit();
        if (decisions.value.len != 1) return error.PersistenceFailed;
        return .{ .arena = decisions.arena, .value = decisions.value[0].intent };
    }

    /// The caller joins plan and input generation writes using this transaction.
    pub fn complete(store: Store, allocator: Allocator, tx: ?*Tx, identity: Identity, owner: run.OwnerId, node_id: []const u8, value: Completion) Error!Owned(Completion) {
        const outer = tx orelse return error.TransactionRequired;
        if (!wire.isSqlText(node_id)) return error.InvalidInput;
        var decisions = try store.access(allocator, outer, identity, owner, .{ .complete = .{ .node_id = node_id, .value = value } });
        errdefer decisions.deinit();
        if (decisions.value.len != 1) return error.PersistenceFailed;
        const completion = decisions.value[0].completion orelse return error.PersistenceFailed;
        return .{ .arena = decisions.arena, .value = completion };
    }

    fn access(store: Store, allocator: Allocator, outer: ?*Tx, identity: Identity, owner: run.OwnerId, action: Action) Error!Owned([]const Decision) {
        if (!identity.valid() or !run.validOwner(owner)) return error.InvalidInput;
        if (outer) |tx| if (tx.writer != store.writer) return error.PersistenceFailed;
        var staged: std.heap.ArenaAllocator = .init(allocator);
        defer staged.deinit();
        const bytes: ?[]const u8 = switch (action) {
            .list => null,
            .intend => |value| try encode(staged.allocator(), value),
            .complete => |complete_request| try encode(staged.allocator(), complete_request.value),
        };
        var operation: Operation = .{
            .arena = .init(allocator),
            .identity = identity,
            .owner = owner,
            .digest = store.digest,
            .action = action,
            .staged = if (bytes) |json| .{ .json = json, .checksum = store.digest.digest(json) catch return error.PersistenceFailed } else null,
        };
        errdefer operation.arena.deinit();
        const body: db.Body = .{ .context = &operation, .run = Operation.apply };
        const result = if (outer) |tx| tx.savepoint(body) else store.writer.write(body);
        result catch |err| switch (err) {
            error.Canceled, error.OutOfMemory => |specific| return specific,
            error.InvalidStatement => return operation.refusal orelse error.PersistenceFailed,
            else => return error.PersistenceFailed,
        };
        return .{ .arena = operation.arena, .value = operation.decisions };
    }
};

const Action = union(enum) {
    list,
    intend: Intent,
    complete: struct { node_id: []const u8, value: Completion },
};

const Operation = struct {
    arena: std.heap.ArenaAllocator,
    identity: Identity,
    owner: run.OwnerId,
    digest: crypto.Digest,
    action: Action,
    staged: ?struct { json: []const u8, checksum: [64]u8 },
    decisions: []const Decision = &.{},
    refusal: ?PlanMergeError = null,

    fn apply(ctx: ?*anyopaque, tx: *Tx) DbError!void {
        const operation: *Operation = @ptrCast(@alignCast(ctx orelse return error.InvalidStatement));
        _ = operation.arena.reset(.retain_capacity);
        operation.refusal = null;
        operation.decisions = &.{};
        operation.transact(tx) catch |err| switch (err) {
            error.InvalidInput, error.CorruptState, error.IncompatibleState, error.FenceLost, error.TransactionOpen, error.TransactionRequired, error.PersistenceFailed => |specific| {
                operation.refusal = specific;
                return error.InvalidStatement;
            },
            else => |specific| return specific,
        };
    }

    fn transact(operation: *Operation, tx: *Tx) OperationError!void {
        if (!try inputs.lockRunningOwner(tx, operation.identity.run_id, operation.owner)) return error.FenceLost;
        const queries = Queries.init(tx.writer.client.dialect);
        const run_id: Value = .{ .text = operation.identity.run_id };
        var head = Head{ .identity = operation.identity };
        _ = try read(tx, queries.head, &.{run_id}, .{ .context = &head, .row = Head.row });
        if (head.present) {
            if (!head.compatible) return error.IncompatibleState;
        } else {
            if (operation.action != .list or try exists(tx, queries.orphan, &.{run_id})) return error.CorruptState;
            return;
        }

        var rows: Rows = .{ .arena = operation.arena.allocator(), .digest = operation.digest };
        const node: Value = switch (operation.action) {
            .list => .null,
            .intend => |intent| .{ .text = intent.nodeId },
            .complete => |completion| .{ .text = completion.node_id },
        };
        if (node == .null) {
            _ = try read(tx, queries.list, &.{run_id}, rows.sink());
            operation.decisions = rows.values.items;
            return;
        }

        const staged = operation.staged orelse return error.PersistenceFailed;
        _ = try read(tx, queries.get, &.{ run_id, node }, rows.sink());
        if (rows.values.items.len > 1) return error.CorruptState;
        operation.decisions = rows.values.items;
        switch (operation.action) {
            .list => return error.PersistenceFailed,
            .intend => {
                if (operation.decisions.len == 1) return;
                if (try exists(tx, queries.full, &.{ run_id, .{ .integer = wire.maximum_nodes } })) return error.InvalidInput;
                if (try tx.execute(queries.intend, &.{ run_id, node, .{ .text = staged.json }, .{ .text = &staged.checksum } }, null) != 1) {
                    return error.PersistenceFailed;
                }
                const intent = try decode(Intent, rows.arena, staged.json, error.InvalidInput);
                try rows.values.append(rows.arena, .{ .intent = intent });
                operation.decisions = rows.values.items;
            },
            .complete => |request| {
                if (operation.decisions.len == 0) return error.CorruptState;
                const decision = &rows.values.items[0];
                if (decision.completion) |existing| {
                    if (!existing.eql(request.value)) return error.IncompatibleState;
                    return;
                }
                const value = request.value;
                if (!try wire.subset(rows.arena, value.winners, decision.intent.peers)) return error.InvalidInput;
                const generation: Value = .{ .integer = value.generation };
                const merge: Value = .{ .text = value.mergeId };
                if (!try exists(tx, queries.appended, &.{
                    .{ .text = operation.identity.plan_id }, .{ .text = value.planDigest }, generation, run_id,
                    merge,                                   .{ .text = value.mergeKey },
                })) return error.CorruptState;
                if (try tx.execute(queries.complete, &.{
                    run_id, node, generation, merge, .{ .text = staged.json }, .{ .text = &staged.checksum },
                }, null) != 1) return error.PersistenceFailed;
                decision.completion = try decode(Completion, rows.arena, staged.json, error.InvalidInput);
            },
        }
    }
};

fn encode(arena: Allocator, value: anytype) Error![]u8 {
    return wire.encode(arena, value) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidDecision => error.InvalidInput,
    };
}

fn decode(comptime T: type, arena: Allocator, json: []const u8, invalid: PlanMergeError) Error!T {
    return wire.decode(T, arena, json) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidDecision => invalid,
    };
}

const Head = struct {
    identity: Identity,
    present: bool = false,
    compatible: bool = false,

    fn row(ctx: ?*anyopaque, fields: []const db.Field) DbError!void {
        const head: *Head = @ptrCast(@alignCast(ctx orelse return error.Schema));
        if (head.present or fields.len != 4) return error.Schema;
        head.present = true;
        for (fields[0..3]) |field| if (field.value != .text) return;
        if (fields[3].value != .integer or fields[3].value.integer != 1) return;
        const expected = head.identity;
        head.compatible = wire.same(fields[0].value.text, expected.plan_id) and wire.same(fields[1].value.text, expected.base_digest) and
            wire.same(fields[2].value.text, expected.environment_digest);
    }
};

const Rows = struct {
    arena: Allocator,
    digest: crypto.Digest,
    values: std.ArrayList(Decision) = .empty,

    fn sink(rows: *Rows) db.RowSink {
        return .{ .context = rows, .row = row };
    }

    fn row(ctx: ?*anyopaque, fields: []const db.Field) DbError!void {
        const rows: *Rows = @ptrCast(@alignCast(ctx orelse return error.Schema));
        if (fields.len != 8 or rows.values.items.len == wire.maximum_nodes or fields[0].value != .text) return error.Schema;
        const intent = try rows.stored(Intent, fields[1].value, fields[2].value);
        if (!wire.same(intent.nodeId, fields[0].value.text)) return error.Schema;
        var value: Decision = .{ .intent = intent };
        if (fields[3].value != .null) {
            if (fields[3].value != .text or fields[4].value != .integer or fields[5].value != .text) return error.Schema;
            const completion = try rows.stored(Completion, fields[6].value, fields[7].value);
            if (!wire.same(fields[3].value.text, intent.nodeId) or completion.generation != fields[4].value.integer or
                !wire.same(completion.mergeId, fields[5].value.text) or
                !try wire.subset(rows.arena, completion.winners, intent.peers)) return error.Schema;
            value.completion = completion;
        }
        try rows.values.append(rows.arena, value);
    }

    fn stored(rows: *Rows, comptime T: type, raw: Value, checksum: Value) DbError!T {
        if (raw != .text or checksum != .text or checksum.text.len != 64) return error.Schema;
        wire.checkSize(raw.text) catch return error.Schema;
        const digest = rows.digest.digest(raw.text) catch return error.DatabaseIo;
        if (!wire.same(&digest, checksum.text)) return error.Schema;
        return wire.decode(T, rows.arena, raw.text) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.InvalidDecision => error.Schema,
        };
    }
};

fn read(tx: *Tx, statement: []const u8, args: []const Value, sink: db.RowSink) OperationError!u64 {
    return tx.execute(statement, args, sink) catch |err| switch (err) {
        error.Schema => error.CorruptState,
        else => |specific| specific,
    };
}

fn exists(tx: *Tx, statement: []const u8, args: []const Value) OperationError!bool {
    const Flag = struct {
        fn row(ctx: ?*anyopaque, fields: []const db.Field) DbError!void {
            const found: *bool = @ptrCast(@alignCast(ctx orelse return error.Schema));
            if (found.* or fields.len != 1 or fields[0].value != .integer or fields[0].value.integer != 1) return error.Schema;
            found.* = true;
        }
    };
    var found = false;
    _ = try read(tx, statement, args, .{ .context = &found, .row = Flag.row });
    return found;
}

const Queries = struct {
    head: []const u8,
    orphan: []const u8,
    list: []const u8,
    get: []const u8,
    full: []const u8,
    intend: []const u8,
    complete: []const u8,
    appended: []const u8,

    fn init(dialect: db.Dialect) Queries {
        return switch (dialect) {
            .sqlite => comptime statements(.sqlite),
            .postgres => comptime statements(.postgres),
        };
    }

    fn statements(comptime dialect: db.Dialect) Queries {
        const mark = if (dialect == .sqlite) "?" else "$";
        const bytes = std.fmt.comptimePrint("{d}", .{wire.maximum_bytes});
        const count = std.fmt.comptimePrint("{d}", .{wire.maximum_nodes + 1});
        const for_run = " WHERE run_id=" ++ mark ++ "1";
        const from_intents = " FROM flows_plan_merge_intents";
        const intent_size = if (dialect == .sqlite) "length(CAST(i.intent_json AS BLOB))" else "octet_length(i.intent_json)";
        const completion_size = if (dialect == .sqlite) "length(CAST(c.completion_json AS BLOB))" else "octet_length(c.completion_json)";
        const generation = if (dialect == .sqlite) "c.generation" else "CASE WHEN c.generation<=9007199254740991 THEN c.generation::bigint END";
        const select = "SELECT i.stopped_node_id,CASE WHEN " ++ intent_size ++ "<=" ++ bytes ++ " THEN i.intent_json END,i.checksum," ++
            "c.stopped_node_id," ++ generation ++ ",c.merge_node_id,CASE WHEN " ++ completion_size ++ "<=" ++ bytes ++ " THEN c.completion_json END,c.checksum" ++
            from_intents ++ " i LEFT JOIN flows_plan_merge_completions c ON c.run_id=i.run_id AND c.stopped_node_id=i.stopped_node_id" ++
            " WHERE i.run_id=" ++ mark ++ "1";
        const order = " ORDER BY i.stopped_node_id LIMIT " ++ count;
        return .{
            .head = "SELECT plan_id,base_digest,environment_digest,merge_state_version FROM flows_plan_input_heads" ++ for_run,
            .orphan = "SELECT 1" ++ from_intents ++ for_run ++ " LIMIT 1",
            .list = select ++ order,
            .get = select ++ " AND i.stopped_node_id=" ++ mark ++ "2" ++ order,
            .full = "SELECT 1" ++ from_intents ++ for_run ++ " GROUP BY run_id HAVING count(*)>=" ++ mark ++ "2",
            .intend = "INSERT INTO flows_plan_merge_intents (run_id,stopped_node_id,intent_json,checksum) VALUES (" ++
                mark ++ "1," ++ mark ++ "2," ++ mark ++ "3," ++ mark ++ "4)",
            .complete = "INSERT INTO flows_plan_merge_completions (run_id,stopped_node_id,generation,merge_node_id,completion_json,checksum) VALUES (" ++
                mark ++ "1," ++ mark ++ "2," ++ mark ++ "3," ++ mark ++ "4," ++ mark ++ "5," ++ mark ++ "6)",
            .appended = "SELECT 1 FROM flows_plans p JOIN flows_plan_input_generations i ON i.plan_id=p.plan_id " ++
                "JOIN flows_plan_nodes n ON n.plan_id=p.plan_id AND n.generation=p.generation " ++
                "WHERE p.plan_id=" ++ mark ++ "1 AND p.digest=" ++ mark ++ "2 AND p.generation=" ++ mark ++ "3" ++
                " AND i.run_id=" ++ mark ++ "4 AND i.generation=" ++ mark ++ "3 AND n.node_id=" ++ mark ++ "5 AND n.key_digest=" ++ mark ++ "6 AND n.kind='merge'",
        };
    }
};

test {
    _ = wire;
}
