//! Transactional Plan approval decisions over the migrated Control schema.
const std = @import("std");
const database = @import("../database.zig");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const journal = @import("../journal.zig");
const run_store = @import("../run_store.zig");
const json = @import("../rpc/json.zig");
const authority = @import("approval_authority.zig");
const plans = @import("plan_list.zig");
const protocol = @import("protocol.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const SqlError = database.DatabaseError;
const Value = database.Value;

pub const Result = union(enum) { receipt: json.Json, fail: protocol.ControlError };
pub const Error = Allocator.Error || Io.Cancelable || error{InvalidPayload};

pub const Input = struct {
    request: authority.Request,
    key: []const u8,
    target: json.Json,
    normalized: json.Json,

    pub fn decode(arena: Allocator, value: json.Json, principal: protocol.Principal, decision: authority.Decision) Error!Input {
        const object = try plans.approval(arena, value);
        const key = try json.field(object, "idempotencyKey");
        if (!identifier(key, 1024)) return error.InvalidPayload;
        const target = try json.require(object, "target");
        const fields = try json.object(target);
        const tag = try json.field(fields, "_tag");
        const digest = try json.field(fields, "digest");
        const envelope = try json.require(fields, "envelope");
        const address: authority.Target = if (std.mem.eql(u8, tag, "Plan")) plan: {
            const id = try json.field(fields, "planId");
            if (!identifier(id, 1019)) return error.InvalidPayload;
            break :plan .{ .Plan = .{ .plan_id = id, .digest = digest, .envelope = envelope } };
        } else node: {
            const run = try json.field(fields, "runId");
            const request = try json.field(fields, "requestId");
            if (!identifier(run, 1024) or !identifier(request, 1024)) return error.InvalidPayload;
            break :node .{ .Node = .{ .run_id = run, .request_id = request, .digest = digest, .envelope = envelope } };
        };
        return .{
            .request = .{
                .principal = principal,
                .target = address,
                .decision = decision,
                .scope = std.meta.stringToEnum(authority.Scope, try json.field(object, "scope")) orelse return error.InvalidPayload,
            },
            .key = key,
            .target = target,
            .normalized = .{ .object = object },
        };
    }
};

pub const Port = struct {
    context: *const anyopaque,
    decide: *const fn (*const anyopaque, Allocator, Io, Input) Error!Result,
};

pub const SqliteService = struct {
    history: *journal.SqliteStore,
    policy: authority.Service,
    clock: run_store.Clock,
    digest: crypto.Digest,
    redactor: journal.Redactor,

    pub fn service(store: *const SqliteService) Port {
        return .{ .context = store, .decide = decide };
    }

    fn decide(context: *const anyopaque, arena: Allocator, io: Io, input: Input) Error!Result {
        const store: *const SqliteService = @ptrCast(@alignCast(context));
        try io.checkCancel();
        if (input.request.target != .Plan) return .{ .fail = .{ .Unavailable = "node approval" } };
        const writer = store.history.writer;
        if (writer.client.dialect != .sqlite or writer.client.read_only)
            return .{ .fail = .{ .Unavailable = "plan approval" } };
        var scratch: std.heap.ArenaAllocator = .init(writer.allocator);
        defer scratch.deinit();
        const temp = scratch.allocator();
        var request = input.request;
        request.principal.stamped_at = store.clock.now_ms(store.clock.context, io);
        if (request.principal.stamped_at < 0 or request.principal.stamped_at > protocol.max_safe_integer)
            return persistence();
        const actor = request.principal.actor;
        if (!actor.valid()) return .{ .fail = .{ .Unauthorized = {} } };
        const stable_actor = protocol.objectFrom(temp, actor) catch |err| return hostOrPersistence(err);
        const actor_json = canonical.serialize(temp, stable_actor) catch |err| return hostOrPersistence(err);
        const actor_hash = store.digest.digest(actor_json) catch return persistence();
        const operation = @tagName(request.decision);
        const key = try std.fmt.allocPrint(temp, "{s}:actor:{s}:{s}", .{ operation, &actor_hash, input.key });
        const intent = protocol.objectFrom(temp, .{ .operation = operation, .actor = stable_actor, .intent = input.normalized }) catch |err| return hostOrPersistence(err);
        const encoded = canonical.serialize(temp, intent) catch |err| return hostOrPersistence(err);
        const hash = store.digest.digest(encoded) catch return persistence();
        const fingerprint = try std.fmt.allocPrint(temp, "control-mutation:v2:{s}", .{&hash});
        var change: Operation = .{
            .arena = arena,
            .io = io,
            .store = store,
            .input = input,
            .request = request,
            .key = key,
            .fingerprint = fingerprint,
        };
        writer.write(.{ .context = &change, .run = Operation.run }) catch |err| return hostOrPersistence(err);
        return change.result orelse persistence();
    }
};

const Operation = struct {
    arena: Allocator,
    io: Io,
    store: *const SqliteService,
    input: Input,
    request: authority.Request,
    key: []const u8,
    fingerprint: []const u8,
    result: ?Result = null,

    fn run(context: ?*anyopaque, tx: *database.Transaction) SqlError!void {
        const change: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        change.result = null;
        const id = change.request.target.Plan.plan_id;
        var flow: Flow = .{ .tx = tx, .plan = id };
        const lookup: authority.FlowLookup = .{ .context = &flow, .flow = Flow.find };
        if (!try change.authorize(tx, lookup)) return;
        const arena = change.arena;
        var prior: Prior = .{ .arena = arena };
        _ = try tx.execute("SELECT fingerprint, receipt_json FROM control_mutations WHERE mutation_key=?1", &.{.{ .text = change.key }}, .{
            .context = &prior,
            .row = Prior.read,
        });
        if (prior.fingerprint) |fingerprint| {
            if (!std.mem.eql(u8, fingerprint, change.fingerprint)) {
                const message = try std.fmt.allocPrint(arena, "idempotency key {s} was used for another mutation", .{change.key});
                change.result = .{ .receipt = try project(arena, .{ ._tag = "Conflict", .message = message }) };
                return;
            }
            const stored = try decode(arena, prior.receipt orelse return error.Schema);
            const fields = json.object(stored) catch return error.Schema;
            const tag = json.field(fields, "_tag") catch return error.Schema;
            if (!std.mem.eql(u8, tag, "Accepted") and !std.mem.eql(u8, tag, "AlreadyApplied"))
                return error.Schema;
            _ = json.field(fields, "receiptId") catch return error.Schema;
            change.result = .{ .receipt = try project(arena, .{ ._tag = "AlreadyApplied", .receiptId = change.input.key }) };
            return;
        }

        var token: Token = .{ .arena = arena };
        _ = try tx.execute(
            "SELECT token_id, target_json, resolved, decision_json FROM control_tokens WHERE target_tag='Plan' AND run_id='' AND target_id=?1",
            &.{.{ .text = id }},
            .{ .context = &token, .row = Token.read },
        );
        const stored = token.target orelse {
            change.result = .{ .fail = .{ .PlanNotFound = id } };
            return;
        };
        const decoded = plans.approvalTarget(arena, try decode(arena, stored)) catch |err| return sqlError(err);
        if (!std.mem.eql(u8, json.field(decoded, "_tag") catch return error.Schema, "Plan") or
            !std.mem.eql(u8, json.field(decoded, "planId") catch return error.Schema, id) or
            !std.mem.eql(u8, token.id orelse return error.Schema, id)) return error.Schema;
        const requested = change.request.target.Plan;
        const expected_digest = json.field(decoded, "digest") catch return error.Schema;
        if (!std.mem.eql(u8, expected_digest, requested.digest)) {
            change.result = .{ .fail = .{ .PlanDigestMismatch = .{ .planId = id, .expected = expected_digest, .actual = requested.digest } } };
            return;
        }
        const expected = canonical.serialize(arena, json.require(decoded, "envelope") catch return error.Schema) catch |err| return sqlError(err);
        const actual = canonical.serialize(arena, requested.envelope) catch |err| return sqlError(err);
        if (!std.mem.eql(u8, expected, actual)) {
            change.result = .{ .fail = .{ .EnvelopeMismatch = .{ .planId = id, .expected = expected, .actual = actual } } };
            return;
        }
        if (token.resolved) {
            const answer = try decode(arena, token.decision orelse return error.Schema);
            const fields = json.object(answer) catch return error.Schema;
            const tag = json.field(fields, "_tag") catch return error.Schema;
            if (!std.mem.eql(u8, tag, "Approved") and !std.mem.eql(u8, tag, "Denied")) return error.Schema;
            change.result = .{ .fail = .{ .AlreadyResolved = id } };
            return;
        }
        if (token.decision != null) return error.Schema;
        if (!try change.authorize(tx, lookup)) return;
        try change.resolve(tx, id);
    }

    fn authorize(change: *Operation, tx: *database.Transaction, lookup: authority.FlowLookup) SqlError!bool {
        const policy = change.store.policy;
        policy.authorize(policy.context, change.arena, change.io, change.request, lookup) catch |err| switch (err) {
            error.Unauthorized => {
                const known = lookup.flow(lookup.context, change.arena, change.io) catch |failure| return sqlError(failure);
                const target = if (known != null)
                    try project(change.arena, .{ .planId = change.request.target.Plan.plan_id })
                else
                    try project(change.arena, .{ .unknown = true });
                try change.emit(tx, "audit:approval", "control.approval.refused", try project(change.arena, .{
                    .decision = change.request.decision,
                    .principal = try change.principal(),
                    .scope = change.request.scope,
                    .target = target,
                }));
                change.result = .{ .fail = .{ .Unauthorized = {} } };
                return false;
            },
            else => return sqlError(err),
        };
        return true;
    }

    fn principal(change: *const Operation) SqlError!json.Json {
        const stamped = change.request.principal;
        return project(change.arena, .{ .id = stamped.actor.id, .kind = stamped.actor.kind, .stampedAt = stamped.stamped_at });
    }

    fn resolve(change: *Operation, tx: *database.Transaction, id: []const u8) SqlError!void {
        const arena = change.arena;
        const stamp = try change.principal();
        const approved = change.request.decision == .approved;
        const answer = try project(arena, .{
            ._tag = if (approved) "Approved" else "Denied",
            .decisionPrincipal = stamp,
            .decidedAt = change.request.principal.stamped_at,
            .scope = if (approved) change.request.scope else null,
        });
        const changed = try tx.execute(
            "UPDATE control_tokens SET resolved=1, decision_principal_json=?2, decision_json=?3 " ++
                "WHERE target_tag='Plan' AND run_id='' AND target_id=?1 AND resolved=0",
            &.{
                .{ .text = id },
                .{ .text = try std.json.Stringify.valueAlloc(arena, stamp, .{}) },
                .{ .text = try std.json.Stringify.valueAlloc(arena, answer, .{}) },
            },
            null,
        );
        if (changed != 1) return error.Constraint;
        const plans_changed = try tx.execute("UPDATE control_plans SET decision=?2 WHERE plan_id=?1 AND decision='pending'", &.{
            .{ .text = id },
            .{ .text = @tagName(change.request.decision) },
        }, null);
        if (plans_changed != 1) return error.Constraint;
        const partition = try std.fmt.allocPrint(arena, "plan:{s}", .{id});
        try change.emit(tx, partition, if (approved) "control.approval.approved" else "control.approval.denied", try project(arena, .{
            .factVersion = @as(u8, 1),
            .tokenId = id,
            .approvalTarget = change.input.target,
            .target = "Plan",
            .scope = change.request.scope,
            .envelope = change.request.target.Plan.envelope,
            .principal = stamp,
        }));
        const receipt = try project(arena, .{ ._tag = "Accepted", .receiptId = change.input.key });
        const count = try tx.execute(
            "INSERT INTO control_mutations VALUES (?1,?2,?3)",
            &.{
                .{ .text = change.key },
                .{ .text = change.fingerprint },
                .{ .text = try std.json.Stringify.valueAlloc(arena, receipt, .{}) },
            },
            null,
        );
        if (count != 1) return error.Constraint;
        change.result = .{ .receipt = receipt };
    }

    fn emit(change: *const Operation, tx: *database.Transaction, partition: []const u8, event: []const u8, payload: json.Json) SqlError!void {
        const writer: journal.Journal = .{
            .io = change.io,
            .store = change.store.history.service(),
            .digest = change.store.digest,
            .redactor = change.store.redactor,
        };
        const prepared = writer.prepare(change.arena, .{
            .run_id = partition,
            .source_id = "control",
            .event_type = event,
            .payload = payload,
        }) catch |err| return sqlError(err);
        _ = change.store.history.appendInTransaction(tx, prepared, .unfenced, writer.fingerprint()) catch |err| return sqlError(err);
    }
};

const Flow = struct {
    tx: *database.Transaction,
    plan: []const u8,

    fn find(context: ?*anyopaque, arena: Allocator, io: Io) authority.Error!?[]const u8 {
        try io.checkCancel();
        const flow: *Flow = @ptrCast(@alignCast(context orelse return error.PersistenceError));
        const Row = struct {
            arena: Allocator,
            name: ?[]const u8 = null,

            fn read(ctx: ?*anyopaque, fields: []const database.Field) SqlError!void {
                const state: *@This() = @ptrCast(@alignCast(ctx orelse return error.Schema));
                if (state.name != null or fields.len != 1) return error.Schema;
                state.name = try state.arena.dupe(u8, try string(fields[0].value));
            }
        };
        var row: Row = .{ .arena = arena };
        _ = flow.tx.execute("SELECT json_extract(card_json,'$.flowId') FROM control_plans WHERE plan_id=?1", &.{.{ .text = flow.plan }}, .{
            .context = &row,
            .row = Row.read,
        }) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.Canceled => error.Canceled,
            else => error.PersistenceError,
        };
        return row.name;
    }
};

const Token = struct {
    arena: Allocator,
    id: ?[]const u8 = null,
    target: ?[]const u8 = null,
    decision: ?[]const u8 = null,
    resolved: bool = false,

    fn read(context: ?*anyopaque, fields: []const database.Field) SqlError!void {
        const token: *Token = @ptrCast(@alignCast(context orelse return error.Schema));
        if (fields.len != 4 or token.id != null or fields[2].value != .integer) return error.Schema;
        const status = fields[2].value.integer;
        if (status != 0 and status != 1) return error.Schema;
        token.id = try token.arena.dupe(u8, try string(fields[0].value));
        token.target = try token.arena.dupe(u8, try string(fields[1].value));
        token.resolved = status == 1;
        token.decision = if (fields[3].value == .null) null else try token.arena.dupe(u8, try string(fields[3].value));
    }
};

const Prior = struct {
    arena: Allocator,
    fingerprint: ?[]const u8 = null,
    receipt: ?[]const u8 = null,

    fn read(context: ?*anyopaque, fields: []const database.Field) SqlError!void {
        const prior: *Prior = @ptrCast(@alignCast(context orelse return error.Schema));
        if (fields.len != 2 or prior.fingerprint != null) return error.Schema;
        prior.fingerprint = try prior.arena.dupe(u8, try string(fields[0].value));
        prior.receipt = try prior.arena.dupe(u8, try string(fields[1].value));
    }
};

fn string(value: Value) SqlError![]const u8 {
    if (value != .text or value.text.len == 0 or value.text.len > 256 * 1024 or !std.unicode.utf8ValidateSlice(value.text)) return error.Schema;
    return value.text;
}

fn identifier(value: []const u8, limit: usize) bool {
    const count = json.utf16Length(value) orelse return false;
    return count != 0 and count <= limit and std.mem.indexOfScalar(u8, value, 0) == null;
}

fn decode(arena: Allocator, source: []const u8) SqlError!json.Json {
    json.preflight(arena, source, .{ .max_frame = 256 * 1024, .max_depth = 64, .max_tokens = 60_000 }) catch |err| return sqlError(err);
    return std.json.parseFromSliceLeaky(json.Json, arena, source, .{}) catch |err| return sqlError(err);
}

fn project(arena: Allocator, value: anytype) SqlError!json.Json {
    return protocol.objectFrom(arena, value) catch |err| return sqlError(err);
}

fn sqlError(err: anyerror) SqlError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => error.Schema,
    };
}

fn hostOrPersistence(err: anyerror) Error!Result {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => persistence(),
    };
}

fn persistence() Result {
    return .{ .fail = .{ .PersistenceError = "record an approval decision" } };
}
