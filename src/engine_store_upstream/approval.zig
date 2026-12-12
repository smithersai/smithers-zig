//! Exact-open HumanTask completion over the pinned SQL EngineStore schema.
const std = @import("std");
const db = @import("../database.zig");
const deferred = @import("../durable_deferred.zig");
const human_task = @import("../human_task.zig");
const journal = @import("../journal.zig");
const waits = @import("waits.zig");

const Allocator = std.mem.Allocator;
const Tx = db.Transaction;
const Io = std.Io;

pub const Error = waits.Error;
pub const Outcome = union(enum) { completed: waits.Completion, existing: waits.Completion, not_waiting };

pub const Request = struct {
    address: waits.DeferredAddress,
    token: []const u8,
    reason: []const u8 = "approval",
    exit_json: []const u8,
    metadata_json: ?[]const u8 = null,
};

pub const Store = struct {
    waits: waits.Store,

    pub fn inTransaction(store: Store, tx: *Tx) Error!Store {
        return .{ .waits = try store.waits.inTransaction(tx) };
    }

    /// The exact parked state, deferred receipt, and journal fact settle together.
    /// An admitted answer requires the injected durable event sink.
    pub fn deferredDoneIfWaiting(store: Store, allocator: Allocator, request: Request) Error!waits.Owned(Outcome) {
        try store.waits.writer.io.checkCancel();
        if (!try matchesToken(allocator, store.waits.limits, request)) return notWaiting(allocator);
        var operation: Operation = .{ .store = store, .allocator = allocator, .request = request };
        defer operation.clearCompletion();
        const body: db.Body = .{ .context = &operation, .run = Operation.apply };
        const result = if (store.waits.scope) |tx| tx.savepoint(body) else store.waits.writer.write(body);
        result catch |err| {
            if (err == error.InvalidStatement) if (operation.refusal) |cause| return cause;
            return err;
        };
        const owned = operation.completion orelse return notWaiting(allocator);
        operation.completion = null;
        return .{ .arena = owned.arena, .value = switch (owned.value.complete_deferred) {
            .completed => |receipt| .{ .completed = receipt },
            .existing => |receipt| .{ .existing = receipt },
            .not_found => .not_waiting,
        } };
    }

    /// The port borrows this store for the lifetime of a HumanTask answer call.
    pub fn answerPort(store: *const Store) human_task.AnswerPort {
        return .{ .context = @constCast(store), .complete_if_waiting = completeAnswer };
    }

    fn completeAnswer(context: ?*anyopaque, allocator: Allocator, io: Io, completion: human_task.Completion) human_task.AnswerPort.Error!human_task.AnswerPort.Status {
        const store: *const Store = @ptrCast(@alignCast(context orelse return error.InvalidRunState));
        try io.checkCancel();
        var admitted = try human_task.schema.admitAnswer(allocator, completion.value);
        defer admitted.deinit();
        if (admitted != .ok) return error.InvalidRunState;
        var output: Io.Writer.Allocating = .init(allocator);
        defer output.deinit();
        output.writer.writeAll("{\"_id\":\"Exit\",\"_tag\":\"Success\",\"value\":") catch return error.OutOfMemory;
        human_task.schema.writeAdmitted(&output.writer, admitted.ok.value) catch |err| switch (err) {
            error.OutOfMemory, error.WriteFailed => return error.OutOfMemory,
            else => return error.InvalidRunState,
        };
        output.writer.writeByte('}') catch return error.OutOfMemory;
        var result = store.deferredDoneIfWaiting(allocator, .{
            .address = .{
                .flow_name = completion.address.flow_name,
                .execution_id = completion.address.execution_id,
                .deferred_name = completion.address.deferred_name,
            },
            .reason = completion.reason,
            .token = completion.token,
            .exit_json = output.written(),
        }) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |cause| return cause,
            error.RollbackFailed, error.PublicationFailed => return error.CommitUncertain,
            error.InvalidWait, error.InvalidTransaction, error.DecodeFailed, error.EngineStateFault => return error.InvalidRunState,
            else => return error.StoreUnavailable,
        };
        defer result.deinit();
        return switch (result.value) {
            .completed => .completed,
            .existing => .existing,
            .not_waiting => .not_waiting,
        };
    }
};

fn notWaiting(allocator: Allocator) waits.Owned(Outcome) {
    return .{ .arena = .init(allocator), .value = .not_waiting };
}

fn matchesToken(allocator: Allocator, limits: waits.Limits, request: Request) Allocator.Error!bool {
    const address = request.address;
    if (!std.mem.eql(u8, request.reason, "approval") or human_task.answerAttempt(address.deferred_name) == null or
        journal.isCompanionRunId(address.execution_id)) return false;
    for ([_][]const u8{ address.flow_name, address.execution_id, address.deferred_name }) |part| {
        if (part.len == 0 or part.len > limits.max_address_bytes or !std.unicode.utf8ValidateSlice(part) or
            std.mem.indexOfScalar(u8, part, 0) != null) return false;
    }
    var parsed = deferred.TokenParsed.parse(allocator, request.token) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return false,
    };
    defer parsed.deinit();
    return std.mem.eql(u8, address.flow_name, parsed.address.flow_name) and
        std.mem.eql(u8, address.execution_id, parsed.address.execution_id) and
        std.mem.eql(u8, address.deferred_name, parsed.address.deferred_name);
}

const Operation = struct {
    store: Store,
    allocator: Allocator,
    request: Request,
    completion: ?waits.Owned(waits.Outcome) = null,
    refusal: ?Error = null,

    fn clearCompletion(op: *Operation) void {
        if (op.completion) |*receipt| receipt.deinit();
        op.completion = null;
    }

    fn apply(context: ?*anyopaque, tx: *Tx) db.DatabaseError!void {
        const op: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        op.clearCompletion();
        op.refusal = null;
        op.write(tx) catch |err| switch (err) {
            error.OutOfMemory,
            error.Canceled,
            error.Busy,
            error.Constraint,
            error.DatabaseIo,
            error.Schema,
            error.UnsupportedBackend,
            error.UnknownDatabaseFailure,
            error.RollbackFailed,
            error.PublicationFailed,
            error.InvalidStatement,
            error.InvalidTransaction,
            => |cause| return cause,
            else => |cause| {
                op.refusal = cause;
                return error.InvalidStatement;
            },
        };
    }

    fn write(op: *Operation, tx: *Tx) Error!void {
        const store = try op.store.waits.inTransaction(tx);
        const address = op.request.address;
        const statement = switch (tx.writer.client.dialect) {
            .sqlite => waiting_sqlite,
            .postgres => waiting_postgres,
        };
        var matched = false;
        _ = try tx.execute(statement, &.{
            .{ .text = address.execution_id }, .{ .text = address.flow_name },
            .{ .text = op.request.reason },    .{ .text = op.request.token },
        }, .{ .context = &matched, .row = accept });
        if (!matched) return;
        if (store.events == null) return error.InvalidWait;
        const stamp = store.clock.now_ms(store.clock.context, tx.writer.io) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |cause| return cause,
            else => return error.InvalidWait,
        };
        op.completion = try store.apply(op.allocator, .{ .complete_deferred = .{
            .address = address,
            .exit_json = op.request.exit_json,
            .metadata_json = op.request.metadata_json,
            .completed_at_ms = stamp,
        } });
    }

    fn accept(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const matched: *bool = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (matched.* or fields.len != 1 or fields[0].value != .integer or fields[0].value.integer != 1) return error.Schema;
        matched.* = true;
    }
};

// Use byte equality even on databases with case or accent insensitive collations.
const waiting_sqlite =
    "SELECT 1 FROM flows_runs WHERE run_id=?1 AND status='suspended'" ++
    " AND CAST(status AS BLOB)=CAST('suspended' AS BLOB)" ++
    " AND CAST(run_id AS BLOB)=CAST(?1 AS BLOB) AND json_type(state_json,'$.flowName')='text'" ++
    " AND CAST(execution_flow AS BLOB)=CAST(?2 AS BLOB) AND CAST(waiting_reason AS BLOB)=CAST(?3 AS BLOB)" ++
    " AND CAST(waiting_token AS BLOB)=CAST(?4 AS BLOB)";
const waiting_postgres =
    "SELECT 1 FROM flows_runs WHERE run_id=$1 AND status='suspended'" ++
    " AND pg_catalog.convert_to(status,'UTF8')=pg_catalog.convert_to('suspended','UTF8')" ++
    " AND pg_catalog.convert_to(run_id,'UTF8')=pg_catalog.convert_to($1,'UTF8')" ++
    " AND jsonb_typeof(state_json::jsonb -> 'flowName')='string'" ++
    " AND pg_catalog.convert_to(execution_flow,'UTF8')=pg_catalog.convert_to($2,'UTF8')" ++
    " AND pg_catalog.convert_to(waiting_reason,'UTF8')=pg_catalog.convert_to($3,'UTF8')" ++
    " AND pg_catalog.convert_to(waiting_token,'UTF8')=pg_catalog.convert_to($4,'UTF8') FOR UPDATE";
