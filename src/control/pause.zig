//! Durable Control pause for a run between native engine steps.
const std = @import("std");
const database = @import("../database.zig");
const journal = @import("../journal.zig");
const json = @import("../rpc/json.zig");
const runs = @import("../run_store.zig");
const cooperative = @import("cooperative_pause.zig");
const MutationIdentity = @import("mutation_identity.zig").Identity;
const protocol = @import("protocol.zig");
const sql = @import("mutation_sql.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const SqlError = database.DatabaseError;

pub const Input = @import("cancel.zig").Request;
pub const Error = Allocator.Error || Io.Cancelable;
pub const Result = union(enum) { receipt: json.Json, fail: protocol.ControlError };

pub const Port = struct {
    context: *const anyopaque,
    request: *const fn (*const anyopaque, Allocator, Io, protocol.Access, Input) Error!Result,
};

pub const SqliteService = struct {
    history: *journal.SqliteStore,
    store: runs.RunStore,
    redactor: journal.Redactor,

    pub fn service(value: *const SqliteService) Port {
        return .{ .context = value, .request = request };
    }

    fn request(context: *const anyopaque, arena: Allocator, io: Io, access: protocol.Access, input: Input) Error!Result {
        const value: *const SqliteService = @ptrCast(@alignCast(context));
        try io.checkCancel();
        const actor = access.principal.actor;
        if (!actor.valid()) return .{ .fail = .{ .Unauthorized = {} } };
        if (!identifier(input.run_id) or !identifier(input.key)) return .{ .fail = .{ .InvalidInput = "pause: expected a bounded run id and key" } };
        if (input.reason) |reason| if (reason.len > 256 * 1024 or !std.unicode.utf8ValidateSlice(reason))
            return .{ .fail = .{ .InvalidInput = "pause.reason: expected a bounded well-formed string" } };
        if (std.mem.startsWith(u8, input.run_id, "plan:")) return .{ .fail = .{ .RunNotFound = input.run_id } };
        const writer = value.history.writer;
        if (writer.client.dialect != .sqlite or writer.client.read_only) return .{ .fail = .{ .Unavailable = "pause" } };
        const stamp = value.store.clock.now_ms(value.store.clock.context, io);
        if (stamp < 0 or stamp > protocol.max_safe_integer) return persistence();
        const intent = project(arena, .{ .runId = input.run_id, .idempotencyKey = input.key, .reason = input.reason }) catch |err| return hostError(err);
        const identity = MutationIdentity.make(arena, value.store.digest, "pause", actor, input.key, intent) catch |err| return hostError(err);
        var op: Operation = .{ .arena = arena, .io = io, .service = value, .access = access, .input = input, .identity = identity, .stamp = stamp };
        writer.write(.{ .context = &op, .run = Operation.run }) catch |err| return hostError(err);
        return op.result orelse persistence();
    }
};

const Operation = struct {
    arena: Allocator,
    io: Io,
    service: *const SqliteService,
    access: protocol.Access,
    input: Input,
    identity: MutationIdentity,
    stamp: i64,
    result: ?Result = null,

    fn run(context: ?*anyopaque, tx: *database.Transaction) SqlError!void {
        const op: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        op.result = null;
        const id = op.input.run_id;
        var observed = (try sql.scopedRun(tx, op.arena, op.io, op.service.store, op.access, id)) orelse {
            op.result = .{ .fail = .{ .RunNotFound = id } };
            return;
        };
        defer observed.deinit();
        const row = observed.row();
        if (runs.terminal(row.snapshot.status)) {
            op.result = .{ .receipt = try project(op.arena, .{ ._tag = "Terminal", .runId = id, .status = row.snapshot.status }) };
            return;
        }
        if (try sql.readTextRow(2, tx, op.arena, "SELECT fingerprint,receipt_json FROM control_mutations WHERE mutation_key=?1", op.identity.key)) |prior| {
            try op.replay(prior);
            return;
        }
        if (row.snapshot.status == .suspended) {
            const issue = try std.fmt.allocPrint(op.arena, "pause: run {s} is parked, and only a running run can be paused", .{id});
            op.result = .{ .fail = .{ .InvalidInput = issue } };
            return;
        }
        if (row.launch == null or row.snapshot.owner != null or row.claim != null or row.cancelRequestedAtMs != null or row.rewindAuditId != null) {
            op.result = .{ .fail = .{ .ClaimLost = id } };
            return;
        }
        const result = try cooperative.set(tx, op.arena, op.io, op.service.store, &observed, true, op.stamp);
        switch (result) {
            .unsupported => op.result = .{ .fail = .{ .Unavailable = "pause native boundary" } },
            .raced => op.result = .{ .fail = .{ .ClaimLost = id } },
            .changed => |flow| try op.record(tx, row, flow),
        }
    }

    fn replay(op: *Operation, previous: [2][]const u8) SqlError!void {
        if (!std.mem.eql(u8, previous[0], op.identity.fingerprint)) {
            const message = try std.fmt.allocPrint(op.arena, "idempotency key {s} was used for another mutation", .{op.identity.key});
            op.result = .{ .receipt = try project(op.arena, .{ ._tag = "Conflict", .message = message }) };
            return;
        }
        const stored = json.object(try sql.decode(op.arena, previous[1])) catch return error.Schema;
        const tag = json.field(stored, "_tag") catch return error.Schema;
        const id = json.field(stored, "runId") catch return error.Schema;
        const key = json.field(stored, "receiptId") catch return error.Schema;
        if ((!std.mem.eql(u8, tag, "Accepted") and !std.mem.eql(u8, tag, "AlreadyApplied")) or
            !std.mem.eql(u8, id, op.input.run_id) or !std.mem.eql(u8, key, op.input.key)) return error.Schema;
        op.result = .{ .receipt = try project(op.arena, .{ ._tag = "AlreadyApplied", .runId = id, .receiptId = key }) };
    }

    fn record(op: *Operation, tx: *database.Transaction, row: *const runs.RunRow, flow: []const u8) SqlError!void {
        const arena = op.arena;
        const actor = op.access.principal.actor;
        const id = op.input.run_id;
        try op.emit(tx, "control.run.paused", try project(arena, .{
            .runId = id,
            .principal = .{ .id = actor.id, .kind = actor.kind, .stampedAt = op.stamp },
            .reason = op.input.reason,
        }));
        const launch = row.launch orelse return error.Schema;
        const pin = launch.review;
        try op.emit(tx, "control.run.parked", try project(arena, .{
            .runId = id,
            .status = "parked",
            .factVersion = @as(u8, 1),
            .run = .{
                .runId = id,
                .flowId = flow,
                .planId = if (pin) |value| value.planId else null,
                .planDigest = if (pin) |value| value.planDigest else null,
                .executionDigest = if (pin) |value| value.executionDigest else null,
                .launchedBy = launch.actor,
                .status = "parked",
                .waitingReason = runs.RunStore.control_pause_reason,
                .createdAt = row.createdAtMs,
                .updatedAt = @max(row.createdAtMs, op.stamp),
            },
        }));
        const receipt = try project(arena, .{ ._tag = "Accepted", .runId = id, .receiptId = op.input.key });
        const count = try tx.execute("INSERT INTO control_mutations(mutation_key,fingerprint,receipt_json) VALUES(?1,?2,?3)", &.{
            .{ .text = op.identity.key },
            .{ .text = op.identity.fingerprint },
            .{ .text = try std.json.Stringify.valueAlloc(arena, receipt, .{}) },
        }, null);
        if (count != 1) return error.Constraint;
        op.result = .{ .receipt = receipt };
    }

    fn emit(op: *const Operation, tx: *database.Transaction, event_type: []const u8, payload: json.Json) SqlError!void {
        const history: journal.Journal = .{ .io = op.io, .store = op.service.history.service(), .digest = op.service.store.digest, .redactor = op.service.redactor };
        const event = history.prepare(op.arena, .{
            .run_id = op.input.run_id,
            .source_id = "control",
            .event_type = event_type,
            .payload = payload,
        }) catch |err| return sql.sqlError(err);
        _ = op.service.history.appendInTransaction(tx, event, .unfenced, history.fingerprint()) catch |err| return sql.sqlError(err);
    }
};

fn identifier(value: []const u8) bool {
    const length = json.utf16Length(value) orelse return false;
    return length != 0 and length <= 1024 and std.mem.indexOfScalar(u8, value, 0) == null;
}

fn project(arena: Allocator, value: anytype) SqlError!json.Json {
    return protocol.objectFrom(arena, value) catch |err| return sql.sqlError(err);
}

fn persistence() Result {
    return .{ .fail = .{ .PersistenceError = "pause" } };
}

fn hostError(err: anyerror) Error!Result {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => persistence(),
    };
}
