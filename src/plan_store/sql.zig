//! SQL-backed plan persistence compatible with the pinned Smithers ledger.
const std = @import("std");
const db = @import("../database.zig");
const crypto = @import("../crypto.zig");
const keys = @import("../keys.zig");
const plan = @import("../plan.zig");
const wire = @import("../plan/wire.zig");
const model = @import("model.zig");
const admission = @import("admission.zig");
const failures = @import("failure.zig");
const node_row = @import("node_row.zig");

const Allocator = std.mem.Allocator;
const Tx = db.Transaction;
const Error = model.PlanStoreError;
const Diagnostics = failures.Diagnostics;
const PlanStoreFailure = failures.PlanStoreFailure;

/// Keeps a transient conflict apart until the writer has had its retries.
const Attempt = Error || error{Busy};

/// Inside a caller's transaction only the caller can replay a transient
/// conflict. It arrives as PersistenceFailed with `error.Busy` as the recorded
/// cause, and the outer body returns that cause to run again.
pub const Store = struct {
    writer: *db.DurableWriter,
    digest: crypto.Digest,
    /// Receives the pinned error value when a call is refused.
    diagnostics: ?*Diagnostics = null,

    pub fn service(store: *const Store) model.Service {
        return .{ .context = store, .vtable = &vtable };
    }

    const vtable: model.Service.VTable = .{ .record = recordService, .append = appendService, .get = getService };

    fn recordService(ctx: *const anyopaque, allocator: Allocator, _: std.Io, value: plan.Plan, at: u64) Error!model.RecordResult {
        const store: *const Store = @ptrCast(@alignCast(ctx));
        return store.record(allocator, value, at);
    }

    fn appendService(ctx: *const anyopaque, allocator: Allocator, _: std.Io, value: plan.Plan) Error!void {
        const store: *const Store = @ptrCast(@alignCast(ctx));
        return store.append(allocator, value);
    }

    fn getService(ctx: *const anyopaque, allocator: Allocator, _: std.Io, id: []const u8) Error!?plan.Plan {
        const store: *const Store = @ptrCast(@alignCast(ctx));
        return store.get(allocator, id);
    }

    pub fn get(store: Store, allocator: Allocator, id: []const u8) Error!?plan.Plan {
        var diagnostics: Diagnostics = .{};
        defer diagnostics.report(store.diagnostics);
        return store.read(allocator, null, id, &diagnostics) catch |err| return settled(err);
    }

    pub fn getInTransaction(store: Store, allocator: Allocator, tx: *Tx, id: []const u8) Error!?plan.Plan {
        var diagnostics: Diagnostics = .{};
        defer diagnostics.report(store.diagnostics);
        try store.joins(tx, &diagnostics);
        return store.read(allocator, tx, id, &diagnostics) catch |err| return settled(err);
    }

    pub fn record(store: Store, allocator: Allocator, value: plan.Plan, created_at_ms: u64) Error!model.RecordResult {
        return store.writeRecord(allocator, null, value, created_at_ms) catch |err| return settled(err);
    }

    pub fn recordInTransaction(store: Store, allocator: Allocator, tx: *Tx, value: plan.Plan, created_at_ms: u64) Error!model.RecordResult {
        return store.writeRecord(allocator, tx, value, created_at_ms) catch |err| return settled(err);
    }

    pub fn append(store: Store, allocator: Allocator, value: plan.Plan) Error!void {
        return store.writeAppend(allocator, null, value) catch |err| return settled(err);
    }

    /// A caller can commit generation, input observations, and merge receipts together.
    pub fn appendInTransaction(store: Store, allocator: Allocator, tx: *Tx, value: plan.Plan) Error!void {
        return store.writeAppend(allocator, tx, value) catch |err| return settled(err);
    }

    fn joins(store: Store, tx: *Tx, diagnostics: *Diagnostics) Error!void {
        if (tx.writer != store.writer) return diagnostics.refuse(persistence(error.InvalidTransaction));
    }

    fn writeRecord(store: Store, allocator: Allocator, tx: ?*Tx, value: plan.Plan, created_at_ms: u64) Attempt!model.RecordResult {
        var diagnostics: Diagnostics = .{};
        defer diagnostics.report(store.diagnostics);
        if (tx) |outer| try store.joins(outer, &diagnostics);
        if (admission.record(value)) |broken| return diagnostics.refuse(broken);
        var verified = plan.verify(value, allocator, store.digest) catch |err| return diagnostics.unverified(err, .invalid_plan);
        defer verified.deinit();
        if (created_at_ms > model.max_timestamp) return diagnostics.refuse(persistence(error.Constraint));
        var operation: Write = .{
            .store = store,
            .allocator = allocator,
            .plan = verified,
            .plan_id = value.plan_id,
            .mode = .{ .record_at = @intCast(created_at_ms) },
            .diagnostics = &diagnostics,
        };
        try operation.run(tx);
        return operation.result;
    }

    fn writeAppend(store: Store, allocator: Allocator, tx: ?*Tx, value: plan.Plan) Attempt!void {
        var diagnostics: Diagnostics = .{};
        defer diagnostics.report(store.diagnostics);
        if (tx) |outer| try store.joins(outer, &diagnostics);
        if (admission.append(value)) |broken| return diagnostics.refuse(broken);
        var verified = plan.verify(value, allocator, store.digest) catch |err| return diagnostics.unverified(err, .invalid_plan);
        defer verified.deinit();
        const prefix = if (verified.generation == 0) null else prefix: {
            const digest = plan.prefixDigest(allocator, store.digest, verified) catch |err| {
                return if (err == error.OutOfMemory) error.OutOfMemory else diagnostics.refuse(persistence(err));
            };
            break :prefix digest.text();
        };
        var operation: Write = .{
            .store = store,
            .allocator = allocator,
            .plan = verified,
            .plan_id = value.plan_id,
            .mode = .{ .append_after = prefix },
            .diagnostics = &diagnostics,
        };
        try operation.run(tx);
    }

    fn read(store: Store, allocator: Allocator, tx: ?*Tx, id: []const u8, diagnostics: *Diagnostics) Attempt!?plan.Plan {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        var result: Read = .{ .allocator = arena.allocator(), .nodes = std.json.Array.init(arena.allocator()), .diagnostics = diagnostics };
        const sql = switch (store.writer.client.dialect) {
            .sqlite => readPlan(.sqlite),
            .postgres => readPlan(.postgres),
        };
        const args: []const db.Value = &.{.{ .text = id }};
        const sink: db.RowSink = .{ .context = &result, .row = Read.row };
        if (tx) |outer| {
            _ = outer.execute(sql, args, sink) catch |err| return fromDatabase(err, diagnostics);
        } else {
            store.writer.query(sql, args, sink) catch |err| return fromDatabase(err, diagnostics);
        }
        const envelope = result.envelope orelse return null;
        if (!std.mem.eql(u8, id, envelope.plan_id)) return diagnostics.refuse(.{ .code = .decode_failed, .message = .stored_integrity });
        const value = try wire.object(result.allocator, &.{
            .{ .name = "planId", .value = wire.str(envelope.plan_id) },
            .{ .name = "flow", .value = wire.str(envelope.flow) },
            .{ .name = "baseDigest", .value = wire.str(envelope.base_digest) },
            .{ .name = "digest", .value = wire.str(envelope.digest) },
            .{ .name = "generation", .value = .{ .integer = envelope.generation } },
            .{ .name = "nodes", .value = .{ .array = result.nodes } },
        });
        return plan.decodeValue(allocator, result.allocator, store.digest, value) catch |err| return diagnostics.unverified(err, .decode_failed);
    }
};

const Read = struct {
    allocator: Allocator,
    envelope: ?Envelope = null,
    nodes: std.json.Array,
    diagnostics: *Diagnostics,

    const Envelope = struct {
        plan_id: []const u8,
        flow: []const u8,
        base_digest: []const u8,
        digest: []const u8,
        generation: i64,
    };

    fn row(ctx: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const read: *Read = @ptrCast(@alignCast(ctx orelse return error.InvalidStatement));
        if (fields.len != 6) return read.corrupt(.plan_row);
        if (read.envelope == null) {
            for (fields[0..4]) |field| if (field.value != .text) return read.corrupt(.plan_row);
            if (fields[1].value.text.len == 0) return read.corrupt(.plan_row);
            for (fields[2..4]) |field| _ = keys.StoredKey.parse(field.value.text) catch return read.corrupt(.plan_row);
            // The PostgreSQL statement reads an oversized generation as null.
            if (fields[4].value == .null) return read.corrupt(.stored_integrity);
            if (fields[4].value != .integer) return read.corrupt(.plan_row);
            read.envelope = .{
                .plan_id = try read.allocator.dupe(u8, fields[0].value.text),
                .flow = try read.allocator.dupe(u8, fields[1].value.text),
                .base_digest = try read.allocator.dupe(u8, fields[2].value.text),
                .digest = try read.allocator.dupe(u8, fields[3].value.text),
                .generation = fields[4].value.integer,
            };
        }
        const node = fields[5].value;
        if (node == .null) return;
        if (read.nodes.items.len == model.max_nodes) return read.corrupt(.stored_integrity);
        if (node != .text) return read.corrupt(.node_row);
        const value = node_row.decode(read.allocator, node.text) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidRow => return read.corrupt(.node_row),
        };
        try read.nodes.append(value);
    }

    fn corrupt(read: *Read, message: PlanStoreFailure.Message) db.DatabaseError {
        return rejected(read.diagnostics, .{ .code = .decode_failed, .message = message });
    }
};

const Write = struct {
    store: Store,
    allocator: Allocator,
    plan: plan.Plan,
    /// The caller's spelling, which outlives the verified copy.
    plan_id: []const u8,
    mode: union(enum) {
        record_at: i64,
        /// Null for generation 0, which no stored head precedes.
        append_after: ?[keys.StoredKey.prefix.len + 64]u8,
    },
    diagnostics: *Diagnostics,
    result: model.RecordResult = .recorded,

    fn run(write: *Write, tx: ?*Tx) Attempt!void {
        const body: db.Body = .{ .context = write, .run = apply };
        const result = if (tx) |outer| outer.savepoint(body) else write.store.writer.write(body);
        result catch |err| return fromDatabase(err, write.diagnostics);
    }

    fn apply(ctx: ?*anyopaque, tx: *Tx) db.DatabaseError!void {
        const write: *Write = @ptrCast(@alignCast(ctx orelse return error.InvalidStatement));
        write.diagnostics.failure = null;
        write.result = .recorded;
        const value = write.plan;
        const base = value.base_digest.text();
        const digest = value.digest.text();
        var first: usize = 0;
        switch (write.mode) {
            .record_at => |at| {
                const args: []const db.Value = &.{
                    .{ .text = value.plan_id }, .{ .text = value.flow }, .{ .text = &base },
                    .{ .text = &digest },       .{ .integer = 0 },       .{ .integer = at },
                };
                const inserted = switch (tx.writer.client.dialect) {
                    .sqlite => try tx.execute(insertPlan(.sqlite), args, null),
                    .postgres => try tx.execute(insertPlan(.postgres), args, null),
                };
                if (inserted == 0) {
                    var current = (write.load(tx) catch |err| return rollback(err)) orelse
                        return rejected(write.diagnostics, .{ .code = .decode_failed, .message = .stored_integrity });
                    defer current.deinit();
                    write.result = if (std.mem.eql(u8, &current.base_digest.hash, &value.digest.hash))
                        .existing_same
                    else
                        .{ .conflict = .{ .digest = current.digest } };
                    return;
                }
            },
            .append_after => |*after| {
                first = plan.generationStart(value);
                const updated = if (after.*) |*prefix| advanced: {
                    const args: []const db.Value = &.{
                        .{ .text = &digest },                 .{ .integer = value.generation }, .{ .text = value.plan_id },
                        .{ .integer = value.generation - 1 }, .{ .text = value.flow },          .{ .text = &base },
                        .{ .text = prefix },
                    };
                    break :advanced switch (tx.writer.client.dialect) {
                        .sqlite => try tx.execute(advancePlan(.sqlite), args, null),
                        .postgres => try tx.execute(advancePlan(.postgres), args, null),
                    };
                } else 0;
                if (updated == 0) return write.unmatched(tx);
            },
        }
        switch (tx.writer.client.dialect) {
            .sqlite => try write.insertNodes(tx, .sqlite, first),
            .postgres => try write.insertNodes(tx, .postgres, first),
        }
    }

    /// Only the verifying read tells a corrupt head from one that moved on.
    fn unmatched(write: *Write, tx: *Tx) db.DatabaseError {
        const value = write.plan;
        const diverged = if (write.load(tx) catch |err| return rollback(err)) |found| compared: {
            var current = found;
            defer current.deinit();
            break :compared model.follows(current, value);
        } else false;
        return rejected(write.diagnostics, .{ .code = .constraint, .message = if (diverged)
            .{ .append_diverged = write.plan_id }
        else
            .{ .append_moved = .{ .plan_id = write.plan_id, .generation = value.generation } } });
    }

    fn load(write: *Write, tx: *Tx) Attempt!?plan.Plan {
        return write.store.read(write.allocator, tx, write.plan.plan_id, write.diagnostics);
    }

    fn insertNodes(write: *Write, tx: *Tx, comptime dialect: db.Dialect, first: usize) db.DatabaseError!void {
        const insert_node = comptime "INSERT INTO flows_plan_nodes (plan_id,node_id,generation,ordinal,kind,key_digest,node_json) VALUES (" ++
            param(dialect, "1") ++ "," ++ param(dialect, "2") ++ "," ++ param(dialect, "3") ++ "," ++ param(dialect, "4") ++ "," ++
            param(dialect, "5") ++ "," ++ param(dialect, "6") ++ "," ++ param(dialect, "7") ++ ")";
        const insert_edge = comptime "INSERT INTO flows_plan_edges (plan_id,from_node,to_node) VALUES (" ++
            param(dialect, "1") ++ "," ++ param(dialect, "2") ++ "," ++ param(dialect, "3") ++ ")";
        const id = write.plan.plan_id;
        for (write.plan.nodes[first..], first..) |node, ordinal| {
            const json = plan.encodeNode(write.allocator, node) catch |err| {
                return if (err == error.OutOfMemory) error.OutOfMemory else rejected(write.diagnostics, .{
                    .code = .invalid_plan,
                    .message = .integrity,
                    .cause = err,
                });
            };
            defer write.allocator.free(json);
            const key = node.key.text();
            _ = try tx.execute(insert_node, &.{
                .{ .text = id },                  .{ .text = node.id }, .{ .integer = node.generation }, .{ .integer = @intCast(ordinal) },
                .{ .text = @tagName(node.kind) }, .{ .text = &key },    .{ .text = json },
            }, null);
            for (node.depends_on) |dependency| {
                _ = try tx.execute(insert_edge, &.{
                    .{ .text = id }, .{ .text = dependency }, .{ .text = node.id },
                }, null);
            }
        }
    }
};

fn readPlan(comptime dialect: db.Dialect) []const u8 {
    // Guard the PostgreSQL cast so even an externally inserted oversized
    // NUMERIC is classified by the plan decoder.
    const generation = if (dialect == .sqlite) "p.generation" else "CASE WHEN p.generation <= " ++ std.fmt.comptimePrint("{d}", .{model.max_nodes}) ++
        " THEN CAST(p.generation AS BIGINT) END";
    return comptime "SELECT p.plan_id,p.flow,p.base_digest,p.digest," ++ generation ++ ",n.node_json FROM flows_plans p " ++
        "LEFT JOIN flows_plan_nodes n ON n.plan_id=p.plan_id WHERE p.plan_id=" ++ param(dialect, "1") ++ " ORDER BY n.ordinal";
}

fn insertPlan(comptime dialect: db.Dialect) []const u8 {
    return comptime "INSERT INTO flows_plans (plan_id,flow,base_digest,digest,generation,created_at_ms) VALUES (" ++
        param(dialect, "1") ++ "," ++ param(dialect, "2") ++ "," ++ param(dialect, "3") ++ "," ++
        param(dialect, "4") ++ "," ++ param(dialect, "5") ++ "," ++ param(dialect, "6") ++ ") ON CONFLICT (plan_id) DO NOTHING";
}

fn advancePlan(comptime dialect: db.Dialect) []const u8 {
    return comptime "UPDATE flows_plans SET digest=" ++ param(dialect, "1") ++ ",generation=" ++ param(dialect, "2") ++
        " WHERE plan_id=" ++ param(dialect, "3") ++ " AND generation=" ++ param(dialect, "4") ++ " AND flow=" ++ param(dialect, "5") ++
        " AND base_digest=" ++ param(dialect, "6") ++ " AND digest=" ++ param(dialect, "7");
}

fn param(comptime dialect: db.Dialect, comptime n: []const u8) []const u8 {
    return (if (dialect == .sqlite) "?" else "$") ++ n;
}

/// Rolls the write back with a refusal that `fromDatabase` returns afterwards.
fn rejected(diagnostics: *Diagnostics, failure: PlanStoreFailure) db.DatabaseError {
    diagnostics.failure = failure;
    return error.InvalidStatement;
}

/// Stops the body after a read that already left its refusal in the diagnostics.
fn rollback(err: Attempt) db.DatabaseError {
    return switch (err) {
        error.Canceled, error.OutOfMemory, error.Busy => |operational| operational,
        else => error.InvalidStatement,
    };
}

fn persistence(cause: anyerror) PlanStoreFailure {
    return .{ .code = if (cause == error.Constraint) .constraint else .persistence_failed, .message = .persistence, .cause = cause };
}

fn fromDatabase(err: db.DatabaseError, diagnostics: *Diagnostics) Attempt {
    switch (err) {
        error.OutOfMemory, error.Canceled => |operational| {
            diagnostics.failure = null;
            return operational;
        },
        error.InvalidStatement => if (diagnostics.failure) |known| return known.err(),
        else => {},
    }
    const failed = diagnostics.refuse(persistence(err));
    return if (err == error.Busy) error.Busy else failed;
}

fn settled(err: Attempt) Error {
    return switch (err) {
        error.Busy => error.PersistenceFailed,
        else => |known| known,
    };
}
