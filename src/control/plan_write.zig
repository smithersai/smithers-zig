//! Plans over an injected declaration registry and one durable Control transaction.
const std = @import("std");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const database = @import("../database.zig");
const graph = @import("../plan.zig");
const journal = @import("../journal.zig");
const json = @import("../rpc/json.zig");
const cards = @import("plan_card.zig");
const plans = @import("plan_list.zig");
const protocol = @import("protocol.zig");
const sql = @import("mutation_sql.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const SqlError = database.DatabaseError;
const max_bytes = sql.max_bytes;

pub const Error = Allocator.Error || Io.Cancelable;
pub const Result = union(enum) { card: json.Json, fail: protocol.ControlError };

pub const Input = struct {
    flow: []const u8,
    payload: json.Json,
    key: ?[]const u8,
    budget: ?json.Object,

    pub fn decode(arena: Allocator, value: json.Json) (Allocator.Error || error{InvalidPayload})!Input {
        const fields = try json.object(value);
        const flow = try json.field(fields, "flowId");
        const key = try json.optional(fields, "idempotencyKey");
        if (!identifier(flow) or (key != null and !identifier(key.?))) return error.InvalidPayload;
        const budget = if (fields.get("budget")) |source| try plans.budgetProjection(arena, source) else null;
        return .{ .flow = flow, .key = key, .payload = try json.require(fields, "input"), .budget = budget };
    }
};

pub const Port = struct {
    context: *const anyopaque,
    plan: *const fn (*const anyopaque, Allocator, Io, Input) Error!Result,
};

pub const Registry = struct {
    context: ?*const anyopaque,
    resolve: *const fn (?*const anyopaque, Allocator, Io, []const u8) (Error || error{RegistryUnavailable})!?Declaration,
};

pub const BuildError = Error || error{ InvalidInput, PlanningFailed };

pub const Declaration = struct {
    context: ?*anyopaque,
    envelope: json.Json,
    deploy_class: bool = false,
    execution_digest: ?[]const u8 = null,
    /// These callbacks run during planning. They may inspect injected immutable
    /// sources and receipts. They must not execute actions or reenter the writer.
    decode: ?*const fn (?*anyopaque, Allocator, Io, json.Json) BuildError!json.Json = null,
    compile: ?*const fn (?*anyopaque, Allocator, Io, crypto.Digest, []const u8, json.Json) BuildError!Handoff = null,
};

pub const Handoff = struct {
    /// The planner transfers ownership of this verified declaration.
    plan: graph.Plan,
    statuses: ?json.Object = null,
    graph_view: ?json.Json = null,
};

pub const SqliteService = struct {
    history: *journal.SqliteStore,
    registry: Registry,
    digest: crypto.Digest,
    redactor: journal.Redactor,

    pub fn service(store: *const SqliteService) Port {
        return .{ .context = store, .plan = create };
    }

    fn create(context: *const anyopaque, arena: Allocator, io: Io, input: Input) Error!Result {
        const store: *const SqliteService = @ptrCast(@alignCast(context));
        try io.checkCancel();
        const writer = store.history.writer;
        if (writer.client.dialect != .sqlite or writer.client.read_only) return .{ .fail = .{ .Unavailable = "plan" } };
        if (!identifier(input.flow) or (input.key != null and !identifier(input.key.?)))
            return .{ .fail = .{ .InvalidInput = "plan: expected a bounded flow id and idempotency key" } };
        const definition = store.registry.resolve(store.registry.context, arena, io, input.flow) catch |err| return hostError(err);
        const flow = definition orelse return .{ .fail = .{ .FlowNotFound = input.flow } };
        const intent = protocol.objectFrom(arena, .{
            .flowId = input.flow,
            .input = input.payload,
            .budget = if (input.budget) |budget| @as(json.Json, .{ .object = budget }) else null,
        }) catch |err| return hostError(err);
        const fingerprint = canonical.serialize(arena, intent) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .{ .fail = .{ .InvalidInput = "plan: input could not be represented as canonical JSON" } },
        };
        if (fingerprint.len > max_bytes) return .{ .fail = .{ .InvalidInput = "plan: input exceeds the planning limit" } };
        var operation: Operation = .{
            .store = store,
            .arena = arena,
            .io = io,
            .input = input,
            .flow = flow,
            .fingerprint = fingerprint,
        };
        writer.write(.{ .context = &operation, .run = Operation.run }) catch |err| return hostError(err);
        return operation.result orelse persistence();
    }
};

const Operation = struct {
    store: *const SqliteService,
    arena: Allocator,
    io: Io,
    input: Input,
    flow: Declaration,
    fingerprint: []const u8,
    result: ?Result = null,

    fn run(context: ?*anyopaque, tx: *database.Transaction) SqlError!void {
        const op: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        op.result = null;
        if (op.input.key) |key| if (try op.replay(tx, key)) return;
        const arena = op.arena;
        const decoded = if (op.flow.decode) |decode|
            decode(op.flow.context, arena, op.io, op.input.payload) catch |err| switch (err) {
                error.InvalidInput => {
                    op.result = .{ .fail = .{ .InvalidInput = "plan: input does not match the registered flow" } };
                    return;
                },
                else => return sql.sqlError(err),
            }
        else
            op.input.payload;
        const envelope = cards.withBudget(arena, op.flow.envelope, op.input.budget) catch |err| return sql.sqlError(err);
        const serial = try sql.nextSequence(tx, "plan");
        const id = try std.fmt.allocPrint(arena, "plan-{d}", .{serial});
        var draft: ?Handoff = if (op.flow.compile) |compile|
            compile(op.flow.context, arena, op.io, op.store.digest, id, decoded) catch |err| return sql.sqlError(err)
        else
            null;
        defer if (draft) |*built| built.plan.deinit();
        const verified: ?json.Json = if (draft) |built| checked: {
            var current = graph.verify(built.plan, arena, op.store.digest) catch |err| return sql.sqlError(err);
            defer current.deinit();
            if (current.generation != 0) return error.Schema;
            const bytes = current.encode(arena) catch |err| return sql.sqlError(err);
            break :checked try sql.decode(arena, bytes);
        } else null;
        const card = cards.make(arena, op.store.digest, .{
            .id = id,
            .flow = op.input.flow,
            .payload = decoded,
            .envelope = envelope,
            .deploy = op.flow.deploy_class,
            .execution_digest = op.flow.execution_digest,
            .compiled = verified,
            .statuses = if (draft) |built| built.statuses else null,
            .graph = if (draft) |built| built.graph_view else null,
            .key = op.input.key,
        }) catch |err| return sql.sqlError(err);
        _ = plans.cardProjection(arena, card, id) catch |err| return sql.sqlError(err);
        try op.persist(tx, id, card, decoded);
        try op.emit(tx, id, card.object);
        op.result = .{ .card = card };
    }

    fn persist(op: *Operation, tx: *database.Transaction, id: []const u8, card: json.Json, payload: json.Json) SqlError!void {
        const arena = op.arena;
        const approval = json.object(json.require(card.object, "approval") catch return error.Schema) catch return error.Schema;
        const target = json.require(approval, "target") catch return error.Schema;
        const card_bytes = try std.json.Stringify.valueAlloc(arena, card, .{});
        const input_bytes = try std.json.Stringify.valueAlloc(arena, payload, .{});
        if (card_bytes.len > max_bytes or input_bytes.len > max_bytes) return error.Schema;
        if (op.input.key) |key| {
            const inserted = try tx.execute("INSERT INTO control_plan_keys (idempotency_key,fingerprint,plan_id) VALUES (?1,?2,?3)", &.{
                .{ .text = key },
                .{ .text = op.fingerprint },
                .{ .text = id },
            }, null);
            if (inserted != 1) return error.Constraint;
        }
        const stored = try tx.execute("INSERT INTO control_plans (plan_id,card_json,decoded_input_json,decision) VALUES(?1,?2,?3,'pending')", &.{
            .{ .text = id },
            .{ .text = card_bytes },
            .{ .text = input_bytes },
        }, null);
        if (stored != 1) return error.Constraint;
        const token = try tx.execute(
            "INSERT INTO control_tokens(target_tag,run_id,target_id,token_id,target_json,resolved) VALUES('Plan','',?1,?1,?2,0)",
            &.{ .{ .text = id }, .{ .text = try std.json.Stringify.valueAlloc(arena, target, .{}) } },
            null,
        );
        if (token != 1) return error.Constraint;
    }

    fn replay(op: *Operation, tx: *database.Transaction, key: []const u8) SqlError!bool {
        const arena = op.arena;
        const prior = try sql.readTextRow(2, tx, arena, "SELECT fingerprint,plan_id FROM control_plan_keys WHERE idempotency_key=?1", key) orelse return false;
        if (!std.mem.eql(u8, prior[0], op.fingerprint)) {
            const issue = try std.fmt.allocPrint(arena, "idempotency key {s} was used for another plan", .{key});
            op.result = .{ .fail = .{ .InvalidInput = issue } };
            return true;
        }
        const id = prior[1];
        const stored = try sql.readTextRow(1, tx, arena, "SELECT card_json FROM control_plans WHERE plan_id=?1", id) orelse return error.Schema;
        const card = plans.cardProjection(arena, try sql.decode(arena, stored[0]), id) catch |err| return sql.sqlError(err);
        if (!std.mem.eql(u8, json.field(card, "flowId") catch return error.Schema, op.input.flow)) return error.Schema;
        try op.emit(tx, id, card);
        op.result = .{ .card = .{ .object = card } };
        return true;
    }

    fn emit(op: *Operation, tx: *database.Transaction, id: []const u8, card: json.Object) SqlError!void {
        const arena = op.arena;
        const partition = try std.fmt.allocPrint(arena, "plan:{s}", .{id});
        const existing = try sql.readTextRow(1, tx, arena, "SELECT event_type FROM flows_journal_events WHERE run_id=?1 AND source_id='control' AND event_type='control.plan.created' LIMIT 1", partition);
        if (existing != null) return;
        const history: journal.Journal = .{ .io = op.io, .store = op.store.history.service(), .digest = op.store.digest, .redactor = op.store.redactor };
        const payload = protocol.objectFrom(arena, .{
            .planId = id,
            .flowId = op.input.flow,
            .digest = json.field(card, "digest") catch return error.Schema,
        }) catch |err| return sql.sqlError(err);
        const event = history.prepare(arena, .{
            .run_id = partition,
            .source_id = "control",
            .event_type = "control.plan.created",
            .payload = payload,
        }) catch |err| return sql.sqlError(err);
        _ = op.store.history.appendInTransaction(tx, event, .unfenced, history.fingerprint()) catch |err| return sql.sqlError(err);
    }
};

fn identifier(value: []const u8) bool {
    const length = json.utf16Length(value) orelse return false;
    return length != 0 and length <= 1024 and std.mem.indexOfScalar(u8, value, 0) == null;
}

fn persistence() Result {
    return .{ .fail = .{ .PersistenceError = "plan" } };
}

fn hostError(err: anyerror) Error!Result {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => persistence(),
    };
}
