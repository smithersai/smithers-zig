//! Authenticated admission into the native turn-boundary notification queue.
const std = @import("std");
const database = @import("../database.zig");
const engine_store = @import("../engine_store_sql.zig");
const journal = @import("../journal.zig");
const json = @import("../rpc/json.zig");
const notifications = @import("../notifications.zig");
const runs = @import("../run_store.zig");
const MutationIdentity = @import("mutation_identity.zig").Identity;
const sql = @import("mutation_sql.zig");
const protocol = @import("protocol.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const SqlError = database.DatabaseError;

pub const Error = Allocator.Error || Io.Cancelable;
pub const Result = union(enum) { receipt: json.Json, fail: protocol.ControlError };
pub const enqueued_event = "control.steer.enqueued";

pub const Input = struct {
    run_id: []const u8,
    message_run_id: []const u8,
    message_id: []const u8,
    created_at: json.Json,
    item: notifications.SteerPayload,
    explicit_kind: bool,
    key: []const u8,
    version: ?u64,

    pub fn decode(arena: Allocator, body: json.Json) (Allocator.Error || error{InvalidPayload})!Input {
        const request = try json.object(body);
        const message = try json.object(try json.require(request, "message"));
        const source = try json.object(try json.require(message, "principal"));
        _ = try json.field(source, "id");
        _ = try json.field(source, "kind");
        try number(try json.require(source, "stampedAt"));
        const time = try json.require(message, "createdAt");
        try number(time);
        const run_id = try json.field(request, "runId");
        const target = try json.field(message, "runId");
        const key = try json.field(request, "idempotencyKey");
        const id = try json.field(message, "messageId");
        if (!identifier(run_id) or !identifier(target) or !identifier(key) or !identifier(id)) return error.InvalidPayload;
        const version = if (request.contains("version")) try json.natur(request, "version") else null;
        const item = try notifications.SteerPayload.decode(arena, notifications.Notification.humanSteer(run_id, id, "", .{ .object = message }, null));
        return .{
            .run_id = run_id,
            .message_run_id = target,
            .message_id = id,
            .created_at = time,
            .item = item orelse return error.InvalidPayload,
            .explicit_kind = message.contains("kind"),
            .key = key,
            .version = version,
        };
    }
};

pub const Port = struct {
    context: *const anyopaque,
    admit: *const fn (*const anyopaque, Allocator, Io, protocol.Access, Input) Error!Result,
};

pub const Handoff = struct {
    context: ?*anyopaque,
    /// A scoped host may nudge a parked driver after the admission commits.
    wake: *const fn (?*anyopaque, Io, []const u8, []const u8) (Io.Cancelable || error{WakeFailed})!void,
};

pub const SqliteService = struct {
    store: runs.RunStore,
    history: *journal.SqliteStore,
    redactor: journal.Redactor,
    capacity: usize = notifications.default_capacity,
    handoff: ?Handoff = null,

    pub fn service(value: *const SqliteService) Port {
        return .{ .context = value, .admit = begin };
    }

    fn begin(context: *const anyopaque, arena: Allocator, io: Io, access: protocol.Access, input: Input) Error!Result {
        const value: *const SqliteService = @ptrCast(@alignCast(context));
        try io.checkCancel();
        if (!access.principal.actor.valid()) return .{ .fail = .{ .Unauthorized = {} } };
        if (!identifier(input.run_id) or !identifier(input.message_run_id) or !identifier(input.key) or !identifier(input.message_id))
            return .{ .fail = .{ .InvalidInput = "steer: expected bounded run, message and idempotency keys" } };
        if (std.mem.startsWith(u8, input.run_id, "plan:")) return .{ .fail = .{ .RunNotFound = input.run_id } };
        const writer = value.history.writer;
        if (writer.client.dialect != .sqlite or writer.client.read_only) return .{ .fail = .{ .Unavailable = "steer" } };
        const payload = input.item.encode(arena) catch |err| return switch (err) {
            error.NotificationInvalid => .{ .fail = .{ .InvalidInput = "steer: invalid notification payload" } },
            else => hostError(err),
        };
        var message = try payload.object.clone(arena);
        if (!input.explicit_kind and input.item == .message) _ = message.orderedRemove("kind");
        try message.put(arena, "messageId", .{ .string = input.message_id });
        try message.put(arena, "runId", .{ .string = input.message_run_id });
        try message.put(arena, "createdAt", input.created_at);
        const intent = protocol.objectFrom(arena, .{
            .runId = input.run_id,
            .idempotencyKey = input.key,
            .version = input.version,
            .message = @as(json.Json, .{ .object = message }),
        }) catch |err| return hostError(err);
        const identity = MutationIdentity.make(arena, value.store.digest, "steer", access.principal.actor, input.key, intent) catch |err| return hostError(err);
        var op: Operation = .{
            .arena = arena,
            .io = io,
            .service = value,
            .input = input,
            .access = access,
            .payload = payload,
            .identity = identity,
        };
        writer.write(.{ .context = &op, .run = Operation.run }) catch |err| {
            if (err != error.RollbackFailed) if (op.refusal) |fault| return .{ .fail = fault };
            return hostError(err);
        };
        if (op.wake) if (value.handoff) |port| {
            port.wake(port.context, io, input.run_id, input.message_id) catch |err| return hostError(err);
        };
        return op.result orelse persistence();
    }
};

const Operation = struct {
    arena: Allocator,
    io: Io,
    service: *const SqliteService,
    input: Input,
    access: protocol.Access,
    payload: json.Json,
    identity: MutationIdentity,
    result: ?Result = null,
    refusal: ?protocol.ControlError = null,
    wake: bool = false,

    fn run(context: ?*anyopaque, tx: *database.Transaction) SqlError!void {
        const op: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        op.result = null;
        op.refusal = null;
        op.wake = false;
        const backing: engine_store.TransactionStore = .{ .transaction = tx };
        const arena = op.arena;
        var store = op.service.store;
        store.backend = backing.service();
        store.allocator = arena;
        store.io = op.io;
        const input = op.input;
        var observed = store.get(input.run_id) catch |err| switch (err) {
            error.NotFoundRow => {
                op.result = .{ .fail = .{ .RunNotFound = input.run_id } };
                return;
            },
            else => return sql.sqlError(err),
        };
        defer observed.deinit();
        const row = observed.row();
        const actor = op.access.principal.actor;
        const launcher: protocol.Launcher = .{ .id = actor.id, .kind = actor.kind };
        const attributed = if (row.launch) |identity| identity.actor else null;
        if (!op.access.sees_all_runs and !launcher.admits(attributed)) {
            op.result = .{ .fail = .{ .RunNotFound = input.run_id } };
            return;
        }
        if (!std.mem.eql(u8, input.run_id, input.message_run_id)) {
            const outer = try std.json.Stringify.valueAlloc(arena, input.run_id, .{});
            const inner = try std.json.Stringify.valueAlloc(arena, input.message_run_id, .{});
            const issue = try std.fmt.allocPrint(arena, "message.runId: must be {s}, received {s}", .{ outer, inner });
            op.result = .{ .fail = .{ .InvalidInput = issue } };
            return;
        }
        switch (row.snapshot.status) {
            .completed, .failed, .cancelled => {
                op.result = .{ .receipt = try project(arena, .{ ._tag = "Terminal", .runId = input.run_id, .status = row.snapshot.status }) };
                return;
            },
            else => {},
        }
        if (try sql.readTextRow(2, tx, arena, "SELECT fingerprint,receipt_json FROM control_mutations WHERE mutation_key=?1", op.identity.key)) |prior| {
            try op.replay(prior);
            return;
        }
        try op.enqueue(tx);
    }

    fn replay(op: *Operation, prior: [2][]const u8) SqlError!void {
        const arena = op.arena;
        if (!std.mem.eql(u8, prior[0], op.identity.fingerprint)) {
            const message = try std.fmt.allocPrint(arena, "idempotency key {s} was used for another mutation", .{op.identity.key});
            op.result = .{ .receipt = try project(arena, .{ ._tag = "Conflict", .message = message }) };
            return;
        }
        const receipt = json.object(try sql.decode(arena, prior[1])) catch return error.Schema;
        const tag = json.field(receipt, "_tag") catch return error.Schema;
        if (!std.mem.eql(u8, tag, "Accepted") and !std.mem.eql(u8, tag, "AlreadyApplied")) return error.Schema;
        const id = json.field(receipt, "runId") catch return error.Schema;
        const key = json.field(receipt, "receiptId") catch return error.Schema;
        if (!std.mem.eql(u8, key, op.input.key) or !std.mem.eql(u8, id, op.input.run_id)) return error.Schema;
        const consumed = receipt.get("inputConsumed");
        if (consumed != null and consumed.? != .bool) return error.Schema;
        op.result = .{ .receipt = try project(arena, .{
            ._tag = "AlreadyApplied",
            .runId = id,
            .receiptId = key,
            .inputConsumed = if (consumed) |value| value.bool else null,
            .inputBody = json.optional(receipt, "inputBody") catch return error.Schema,
        }) };
    }

    fn enqueue(op: *Operation, tx: *database.Transaction) SqlError!void {
        const arena = op.arena;
        const input = op.input;
        const backing: notifications.SqliteJournalStore = .{
            .writer = tx.writer,
            .redactor = op.service.redactor,
            .clock = op.service.store.clock,
        };
        const local: notifications.SqliteJournalStore.InTransaction = .{ .journal_store = &backing, .transaction = tx };
        const queue: notifications.DurableQueue = .{ .backend = local.backend(), .digest = op.service.store.digest, .capacity = op.service.capacity };
        const actor = op.access.principal.actor;
        const attribution = try std.fmt.allocPrint(arena, "{s}:{s}", .{ actor.kind, actor.id });
        const notice = notifications.Notification.humanSteer(input.run_id, input.message_id, attribution, op.payload, null);
        var detail: notifications.Diagnostic = .{};
        var accepted = queue.service().admitWithDetail(arena, input.run_id, notice, input.version, &detail) catch |err| switch (err) {
            error.NotificationUnavailable, error.NotificationClosed, error.NotificationFull, error.NotificationIdReused, error.NotificationInvalid, error.NotificationRefused => |failure| {
                op.refusal = op.notificationError(notifications.errorCode(failure), detail.path);
                return error.Constraint;
            },
            else => return sql.sqlError(err),
        };
        defer accepted.deinit();
        if (accepted.decision == .@"rejected-full") {
            op.refusal = op.notificationError(.notification_full, null);
            return error.Constraint;
        }
        const prior = input.version != null and (accepted.consumed or accepted.duplicate);
        if (!prior) try op.emit(tx);
        const with_edit = input.version != null and input.item == .message;
        const body = if (with_edit) body: {
            const text = if (accepted.consumed_notification) |held|
                if (held.payload == .object) json.optional(held.payload.object, "body") catch return error.Schema else null
            else
                null;
            break :body text orelse input.item.message;
        } else null;
        const receipt = try project(arena, .{
            ._tag = "Accepted",
            .runId = input.run_id,
            .receiptId = input.key,
            .inputConsumed = if (with_edit) accepted.consumed else null,
            .inputBody = body,
        });
        const count = try tx.execute(
            "INSERT INTO control_mutations(mutation_key,fingerprint,receipt_json) VALUES(?1,?2,?3)",
            &.{
                .{ .text = op.identity.key },
                .{ .text = op.identity.fingerprint },
                .{ .text = try std.json.Stringify.valueAlloc(arena, receipt, .{}) },
            },
            null,
        );
        if (count != 1) return error.Constraint;
        op.result = .{ .receipt = receipt };
        op.wake = !prior;
    }

    fn emit(op: *Operation, tx: *database.Transaction) SqlError!void {
        const io = op.io;
        const store = op.service;
        const history: journal.Journal = .{ .io = io, .store = store.history.service(), .digest = store.store.digest, .redactor = store.redactor };
        const input = op.input;
        const payload = try project(op.arena, .{
            .runId = input.run_id,
            .messageId = input.message_id,
            .kind = json.field(op.payload.object, "kind") catch return error.Schema,
            .createdAt = input.created_at,
        });
        const entry = history.prepare(op.arena, .{
            .run_id = input.run_id,
            .source_id = "control",
            .event_type = enqueued_event,
            .payload = payload,
        }) catch |err| return sql.sqlError(err);
        _ = store.history.appendInTransaction(tx, entry, .unfenced, history.fingerprint()) catch |err| return sql.sqlError(err);
    }

    fn notificationError(op: *const Operation, code: notifications.NotificationErrorCode, path: ?[]const u8) protocol.ControlError {
        return .{ .NotificationError = .{
            .code = code,
            .notificationId = op.input.message_id,
            .path = path,
            .message = if (code == .notification_full)
                "Steering queue is full; retry after pending notifications are delivered"
            else
                "The notification queue refused the steer",
        } };
    }
};

fn number(value: json.Json) error{InvalidPayload}!void {
    switch (value) {
        .integer => {},
        .float => |n| if (!std.math.isFinite(n)) return error.InvalidPayload,
        else => return error.InvalidPayload,
    }
}

fn identifier(value: []const u8) bool {
    const length = json.utf16Length(value) orelse return false;
    return length != 0 and length <= 1024 and std.mem.indexOfScalar(u8, value, 0) == null;
}

fn project(arena: Allocator, value: anytype) SqlError!json.Json {
    return protocol.objectFrom(arena, value) catch |err| return sql.sqlError(err);
}

fn persistence() Result {
    return .{ .fail = .{ .PersistenceError = "control.steer.notification" } };
}

fn hostError(err: anyerror) Error!Result {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => persistence(),
    };
}
