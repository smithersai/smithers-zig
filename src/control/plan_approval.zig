//! Transactional approval decisions over the migrated Control schema.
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
const MutationIdentity = @import("mutation_identity.zig").Identity;
const resume_run = @import("resume.zig");
const sql = @import("mutation_sql.zig");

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

pub const Node = struct {
    store: run_store.RunStore,
    pins: resume_run.Pins,
    context: ?*anyopaque = null,
    /// The host binds the request and digest to the exact persisted wait attempt.
    matches: *const fn (?*anyopaque, Allocator, Io, run_store.Waiting, authority.NodeTarget) authority.Error!bool,
    executor: ?resume_run.Executor = null,
};

pub const SqliteService = struct {
    history: *journal.SqliteStore,
    policy: authority.Service,
    clock: run_store.Clock,
    digest: crypto.Digest,
    redactor: journal.Redactor,
    node: ?Node = null,

    pub fn service(store: *const SqliteService) Port {
        return .{ .context = store, .decide = decide };
    }

    pub const Registration = union(enum) { pending, resolved: json.Json, fail: protocol.ControlError };

    /// Publishes a submit-ready approval fact in the same transaction as its
    /// token. The request's identity is derived from the exact parked attempt.
    pub fn registerNodeRequest(store: *const SqliteService, tx: *database.Transaction, arena: Allocator, io: Io, target: authority.NodeTarget, question: []const u8) SqlError!Registration {
        if (!identifier(question, 64 * 1024)) return error.InvalidStatement;
        const result = try store.registerNode(tx, arena, io, target);
        if (result != .pending) return result;
        const identity = try std.json.Stringify.valueAlloc(arena, .{ target.run_id, target.request_id, target.digest }, .{});
        const key = store.digest.digest(identity) catch |err| return sqlError(err);
        const envelope = plans.envelope(arena, target.envelope) catch |err| return sqlError(err);
        const payload = try project(arena, .{
            .factVersion = @as(u8, 1),
            .runId = target.run_id,
            .requestId = target.request_id,
            .question = question,
            .payload = .{
                .target = .{ ._tag = "Node", .runId = target.run_id, .requestId = target.request_id, .digest = target.digest, .envelope = @as(json.Json, .{ .object = envelope }) },
                .scope = "once",
                .idempotencyKey = &key,
            },
        });
        const history: journal.Journal = .{
            .io = io,
            .store = store.history.service(),
            .digest = store.digest,
            .redactor = store.redactor,
        };
        const prepared = history.prepare(arena, .{
            .run_id = target.run_id,
            .source_id = "control",
            .event_type = "control.approval.requested",
            .payload = payload,
        }) catch |err| return sqlError(err);
        _ = store.history.appendInTransaction(tx, prepared, .unfenced, history.fingerprint()) catch |err| return sqlError(err);
        return .pending;
    }

    pub fn nodeDecision(store: *const SqliteService, tx: *database.Transaction, arena: Allocator, target: authority.NodeTarget) SqlError!?authority.Decision {
        if (tx.writer != store.history.writer or store.node == null) return error.InvalidTransaction;
        const requested: authority.Target = .{ .Node = target };
        const address = Address.of(requested);
        const token = try Token.load(arena, tx, address);
        if (token.target == null) return null;
        if (try token.mismatch(arena, address, requested) != null) return error.Constraint;
        const answer = (try token.answer(arena)) orelse return null;
        const tag = json.field(answer.object, "_tag") catch return error.Schema;
        return if (std.mem.eql(u8, tag, "Approved")) .approved else .denied;
    }

    /// Registers an approval from a trusted executor after its parked wait is
    /// visible in this transaction. Retries preserve the stored decision.
    pub fn registerNode(store: *const SqliteService, tx: *database.Transaction, arena: Allocator, io: Io, submitted: authority.NodeTarget) SqlError!Registration {
        const node = store.node orelse return .{ .fail = .{ .Unavailable = "node approval" } };
        if (tx.writer != store.history.writer or tx.writer.client.dialect != .sqlite) return error.InvalidTransaction;
        if (!identifier(submitted.run_id, 1024) or !identifier(submitted.request_id, 1024) or !identifier(submitted.digest, 4096))
            return .{ .fail = .{ .InvalidInput = "node approval: expected a bounded target" } };
        try io.checkCancel();
        const envelope = plans.envelope(arena, submitted.envelope) catch |err| switch (err) {
            error.InvalidPayload => return .{ .fail = .{ .InvalidInput = "node approval: invalid envelope" } },
            error.OutOfMemory => return error.OutOfMemory,
        };
        var target = submitted;
        target.envelope = .{ .object = envelope };
        const address = Address.of(.{ .Node = target });
        var current = (try sql.runInTransaction(tx, arena, io, node.store, target.run_id)) orelse return .{ .fail = address.missing() };
        defer current.deinit();
        const prior = try Token.load(arena, tx, address);
        if (prior.target != null) {
            const registration = try registered(prior, arena, address, target);
            if (registration != .pending) return registration;
        }
        const waiting = pendingApproval(current.row());
        if (waiting == null or !(node.matches(node.context, arena, io, waiting.?, target) catch |err| return sqlError(err)))
            return .{ .fail = .{ .NoMatchingWait = .{ .runId = target.run_id, .waitName = target.request_id } } };
        if (prior.target != null) return .pending;
        const bytes = try std.json.Stringify.valueAlloc(arena, .{
            ._tag = "Node",
            .runId = target.run_id,
            .requestId = target.request_id,
            .digest = target.digest,
            .envelope = target.envelope,
        }, .{});
        if (bytes.len > 256 * 1024) return error.InvalidStatement;
        const added = try tx.execute(
            "INSERT INTO control_tokens(target_tag,run_id,target_id,token_id,target_json,resolved) " ++
                "VALUES('Node',?1,?2,?2,?3,0) ON CONFLICT(target_tag,run_id,target_id) DO NOTHING",
            &.{ .{ .text = target.run_id }, .{ .text = target.request_id }, .{ .text = bytes } },
            null,
        );
        if (added > 1) return error.Constraint;
        return registered(try Token.load(arena, tx, address), arena, address, target);
    }

    fn registered(token: Token, arena: Allocator, address: Address, target: authority.NodeTarget) SqlError!Registration {
        if (try token.mismatch(arena, address, .{ .Node = target })) |fault| return .{ .fail = fault };
        if (try token.answer(arena)) |answer| return .{ .resolved = answer };
        return .pending;
    }

    fn decide(context: *const anyopaque, arena: Allocator, io: Io, input: Input) Error!Result {
        const store: *const SqliteService = @ptrCast(@alignCast(context));
        try io.checkCancel();
        if (input.request.target == .Node and store.node == null) return .{ .fail = .{ .Unavailable = "node approval" } };
        const writer = store.history.writer;
        if (writer.client.dialect != .sqlite or writer.client.read_only)
            return .{ .fail = .{ .Unavailable = "approval" } };
        var scratch: std.heap.ArenaAllocator = .init(writer.allocator);
        defer scratch.deinit();
        const temp = scratch.allocator();
        var request = input.request;
        request.principal.stamped_at = store.clock.now_ms(store.clock.context, io);
        if (request.principal.stamped_at < 0 or request.principal.stamped_at > protocol.max_safe_integer)
            return persistence();
        const actor = request.principal.actor;
        if (!actor.valid()) return .{ .fail = .{ .Unauthorized = {} } };
        const identity = MutationIdentity.make(temp, store.digest, @tagName(request.decision), actor, input.key, input.normalized) catch |err| return hostOrPersistence(err);
        var change: Operation = .{
            .arena = arena,
            .io = io,
            .store = store,
            .input = input,
            .request = request,
            .key = identity.key,
            .fingerprint = identity.fingerprint,
        };
        writer.write(.{ .context = &change, .run = Operation.apply }) catch |err| return hostOrPersistence(err);
        if (change.delegation) |sequence| {
            const node = store.node orelse return persistence();
            if (node.executor) |executor| {
                const inbox: resume_run.Inbox = .{ .writer = writer };
                _ = inbox.offer(arena, io, executor, request.target.Node.run_id, sequence) catch |err| switch (err) {
                    error.PersistenceError => return .{ .fail = .{ .PersistenceError = "take up a resume delegation" } },
                    else => |host| return host,
                };
            }
        }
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
    delegation: ?u64 = null,

    fn apply(context: ?*anyopaque, tx: *database.Transaction) SqlError!void {
        const change: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        change.result = null;
        change.delegation = null;
        const address = Address.of(change.request.target);
        var flow: Flow = .{ .tx = tx, .address = address, .node = change.store.node };
        const lookup: authority.FlowLookup = .{ .context = &flow, .flow = Flow.find };
        if (!try change.authorize(tx, lookup, address)) return;

        const arena = change.arena;
        var observed: ?run_store.Read = null;
        defer if (observed) |*current| current.deinit();
        if (address.run) |run| {
            const node = change.store.node orelse return error.Schema;
            observed = try sql.runInTransaction(tx, arena, change.io, node.store, run);
            const current = if (observed) |*row| row.row() else {
                change.result = .{ .fail = address.missing() };
                return;
            };
            if (run_store.terminal(current.snapshot.status)) {
                change.result = .{ .receipt = try project(arena, .{ ._tag = "Terminal", .runId = run, .status = current.snapshot.status }) };
                return;
            }
        }
        if (try sql.readTextRow(2, tx, arena, "SELECT fingerprint, receipt_json FROM control_mutations WHERE mutation_key=?1", change.key)) |prior| {
            try change.replay(address, prior);
            return;
        }
        if (observed) |*current| {
            if (!try change.checkPin(current.row())) return;
        }
        const token = try Token.load(arena, tx, address);
        if (token.target == null) {
            change.result = .{ .fail = address.missing() };
            return;
        }
        if (try token.mismatch(arena, address, change.request.target)) |fault| {
            change.result = .{ .fail = fault };
            return;
        }
        if (try token.answer(arena) != null) {
            change.result = .{ .fail = .{ .AlreadyResolved = address.id } };
            return;
        }
        if (observed) |*current| {
            const node = change.store.node orelse return error.Schema;
            const target = change.request.target.Node;
            const waiting = pendingApproval(current.row());
            if (waiting == null or !(node.matches(node.context, arena, change.io, waiting.?, target) catch |err| return sqlError(err))) {
                change.result = .{ .fail = .{ .NoMatchingWait = .{ .runId = target.run_id, .waitName = target.request_id } } };
                return;
            }
        }
        if (!try change.authorize(tx, lookup, address)) return;
        try change.resolve(tx, address);
    }

    fn replay(change: *Operation, address: Address, prior: [2][]const u8) SqlError!void {
        const arena = change.arena;
        if (!std.mem.eql(u8, prior[0], change.fingerprint)) {
            const message = try std.fmt.allocPrint(arena, "idempotency key {s} was used for another mutation", .{change.key});
            change.result = .{ .receipt = try project(arena, .{ ._tag = "Conflict", .message = message }) };
            return;
        }
        const fields = json.object(try decode(arena, prior[1])) catch return error.Schema;
        const tag = json.field(fields, "_tag") catch return error.Schema;
        if (!std.mem.eql(u8, tag, "Accepted") and !std.mem.eql(u8, tag, "AlreadyApplied")) return error.Schema;
        const key = json.field(fields, "receiptId") catch return error.Schema;
        const run = json.optional(fields, "runId") catch return error.Schema;
        if (!std.mem.eql(u8, key, change.input.key) or !sameOptional(run, address.run)) return error.Schema;
        change.result = .{ .receipt = try project(arena, .{ ._tag = "AlreadyApplied", .receiptId = key, .runId = run }) };
    }

    fn checkPin(change: *Operation, row: *const run_store.RunRow) SqlError!bool {
        const node = change.store.node orelse return error.Schema;
        const arena = change.arena;
        const flow = try sql.flowName(arena, row);
        const launch = row.launch orelse {
            change.result = .{ .fail = .{ .ClaimLost = try arena.dupe(u8, row.runId) } };
            return false;
        };
        const recorded = if (launch.review) |review| review.executionDigest else null;
        const pin = recorded orelse {
            change.result = .{ .fail = .{ .ClaimLost = try arena.dupe(u8, row.runId) } };
            return false;
        };
        const pins = node.pins;
        const current = pins.current(pins.context, arena, change.io, flow) catch |err| return sqlError(err);
        if (current != null and std.mem.eql(u8, current.?, pin)) return true;
        change.result = .{ .fail = .{ .CodeDrift = .{
            .runId = change.request.target.Node.run_id,
            .flowId = flow,
            .recorded = try arena.dupe(u8, pin),
            .current = if (current) |value| try arena.dupe(u8, value) else null,
        } } };
        return false;
    }

    fn authorize(change: *Operation, tx: *database.Transaction, lookup: authority.FlowLookup, address: Address) SqlError!bool {
        const policy = change.store.policy;
        policy.authorize(policy.context, change.arena, change.io, change.request, lookup) catch |err| switch (err) {
            error.Unauthorized => {
                const known = lookup.flow(lookup.context, change.arena, change.io) catch |failure| return sqlError(failure);
                const target = if (known == null)
                    try project(change.arena, .{ .unknown = true })
                else if (address.run) |run|
                    try project(change.arena, .{ .runId = run })
                else
                    try project(change.arena, .{ .planId = address.id });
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

    fn resolve(change: *Operation, tx: *database.Transaction, address: Address) SqlError!void {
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
            "UPDATE control_tokens SET resolved=1, decision_principal_json=?4, decision_json=?5 " ++
                "WHERE target_tag=?1 AND run_id=?2 AND target_id=?3 AND resolved=0",
            &.{
                .{ .text = address.tag() },
                .{ .text = address.run orelse "" },
                .{ .text = address.id },
                .{ .text = try std.json.Stringify.valueAlloc(arena, stamp, .{}) },
                .{ .text = try std.json.Stringify.valueAlloc(arena, answer, .{}) },
            },
            null,
        );
        if (changed != 1) return error.Constraint;
        if (address.run == null) {
            const plans_changed = try tx.execute("UPDATE control_plans SET decision=?2 WHERE plan_id=?1 AND decision='pending'", &.{
                .{ .text = address.id },
                .{ .text = @tagName(change.request.decision) },
            }, null);
            if (plans_changed != 1) return error.Constraint;
        }
        const partition = address.run orelse try std.fmt.allocPrint(arena, "plan:{s}", .{address.id});
        try change.emit(tx, partition, if (approved) "control.approval.approved" else "control.approval.denied", try project(arena, .{
            .factVersion = @as(u8, 1),
            .tokenId = address.id,
            .approvalTarget = change.input.target,
            .target = address.tag(),
            .scope = change.request.scope,
            .envelope = targetEnvelope(change.request.target),
            .principal = stamp,
        }));
        if (address.run) |run| {
            const sequence = try sql.nextSequence(tx, "resume");
            try sql.recordResume(tx, run, sequence, change.request.principal.stamped_at, null);
            try change.emit(tx, run, "control.run.resumed", try project(arena, .{ .runId = run, .delegationSequence = sequence }));
            change.delegation = sequence;
        }
        const receipt = try project(arena, .{ ._tag = "Accepted", .receiptId = change.input.key, .runId = address.run });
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
    address: Address,
    node: ?Node,

    fn find(context: ?*anyopaque, arena: Allocator, io: Io) authority.Error!?[]const u8 {
        try io.checkCancel();
        const flow: *Flow = @ptrCast(@alignCast(context orelse return error.PersistenceError));
        if (flow.address.run) |run| {
            const node = flow.node orelse return error.PersistenceError;
            var observed = (sql.runInTransaction(flow.tx, arena, io, node.store, run) catch |err| return authorityError(err)) orelse return null;
            defer observed.deinit();
            return sql.flowName(arena, observed.row()) catch |err| return authorityError(err);
        }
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
        _ = flow.tx.execute("SELECT json_extract(card_json,'$.flowId') FROM control_plans WHERE plan_id=?1", &.{.{ .text = flow.address.id }}, .{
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

    fn load(arena: Allocator, tx: *database.Transaction, address: Address) SqlError!Token {
        var token: Token = .{ .arena = arena };
        _ = try tx.execute(
            "SELECT token_id, target_json, resolved, decision_json FROM control_tokens WHERE target_tag=?1 AND run_id=?2 AND target_id=?3",
            &.{ .{ .text = address.tag() }, .{ .text = address.run orelse "" }, .{ .text = address.id } },
            .{ .context = &token, .row = Token.read },
        );
        return token;
    }

    fn mismatch(token: Token, arena: Allocator, address: Address, requested: authority.Target) SqlError!?protocol.ControlError {
        const stored = token.target orelse return error.Schema;
        const decoded = plans.approvalTarget(arena, try decode(arena, stored)) catch |err| return sqlError(err);
        const field = if (address.run == null) "planId" else "requestId";
        const recorded_run = json.optional(decoded, "runId") catch return error.Schema;
        if (!std.mem.eql(u8, json.field(decoded, "_tag") catch return error.Schema, address.tag()) or
            !std.mem.eql(u8, json.field(decoded, field) catch return error.Schema, address.id) or
            !std.mem.eql(u8, token.id orelse return error.Schema, address.id) or
            !sameOptional(recorded_run, address.run)) return error.Schema;
        const expected_digest = json.field(decoded, "digest") catch return error.Schema;
        const digest = targetDigest(requested);
        if (!std.mem.eql(u8, expected_digest, digest))
            return .{ .PlanDigestMismatch = .{ .planId = address.id, .expected = expected_digest, .actual = digest } };
        const expected = canonical.serialize(arena, json.require(decoded, "envelope") catch return error.Schema) catch |err| return sqlError(err);
        const actual = canonical.serialize(arena, targetEnvelope(requested)) catch |err| return sqlError(err);
        if (!std.mem.eql(u8, expected, actual))
            return .{ .EnvelopeMismatch = .{ .planId = address.id, .expected = expected, .actual = actual } };
        return null;
    }

    fn answer(token: Token, arena: Allocator) SqlError!?json.Json {
        if (!token.resolved) {
            if (token.decision != null) return error.Schema;
            return null;
        }
        const value = try decode(arena, token.decision orelse return error.Schema);
        const fields = json.object(value) catch return error.Schema;
        const tag = json.field(fields, "_tag") catch return error.Schema;
        if (!std.mem.eql(u8, tag, "Approved") and !std.mem.eql(u8, tag, "Denied")) return error.Schema;
        return value;
    }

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

const Address = struct {
    id: []const u8,
    run: ?[]const u8 = null,

    fn of(target: authority.Target) Address {
        return switch (target) {
            .Plan => |plan| .{ .id = plan.plan_id },
            .Node => |node| .{ .id = node.request_id, .run = node.run_id },
        };
    }

    fn tag(address: Address) []const u8 {
        return if (address.run == null) "Plan" else "Node";
    }

    fn missing(address: Address) protocol.ControlError {
        return if (address.run) |run| .{ .RunNotFound = run } else .{ .PlanNotFound = address.id };
    }
};

fn pendingApproval(row: *const run_store.RunRow) ?run_store.Waiting {
    if (row.snapshot.status != .suspended or row.cancelRequestedAtMs != null or row.rewindAuditId != null or row.controlPaused) return null;
    const waiting = row.waiting orelse return null;
    if (!std.mem.eql(u8, waiting.reason, "approval")) return null;
    return waiting;
}

fn targetDigest(target: authority.Target) []const u8 {
    return switch (target) {
        inline else => |value| value.digest,
    };
}

fn targetEnvelope(target: authority.Target) json.Json {
    return switch (target) {
        inline else => |value| value.envelope,
    };
}

fn sameOptional(left: ?[]const u8, right: ?[]const u8) bool {
    if (left) |value| return std.mem.eql(u8, value, right orelse return false);
    return right == null;
}

fn authorityError(err: anyerror) authority.Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => error.PersistenceError,
    };
}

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
