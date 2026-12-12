//! Admits approved plans to a native run store at the Control transaction boundary.
const std = @import("std");
const database = @import("../database.zig");
const engine_store = @import("../engine_store_sql.zig");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const capability = @import("../capability.zig");
const native = @import("../claimed_runtime.zig");
const engine = @import("../engine.zig");
const journal = @import("../journal.zig");
const graph = @import("../plan.zig");
const runs = @import("../run_store.zig");
const json = @import("../rpc/json.zig");
const protocol = @import("protocol.zig");
const plans = @import("plan_list.zig");
const cards = @import("plan_card.zig");
const sql = @import("mutation_sql.zig");
const MutationIdentity = @import("mutation_identity.zig").Identity;

const Allocator = std.mem.Allocator;
const Io = std.Io;
const SqlError = database.DatabaseError;

pub const Error = Allocator.Error || Io.Cancelable;
pub const Result = union(enum) { receipt: json.Json, fail: protocol.ControlError };

pub const Input = struct {
    plan_id: []const u8,
    digest: []const u8,
    key: []const u8,
    envelope: json.Json,

    pub fn decode(arena: Allocator, fields: json.Object) (Allocator.Error || error{InvalidPayload})!Input {
        const id = try json.field(fields, "planId");
        const key = try json.field(fields, "idempotencyKey");
        if (!identifier(id) or !identifier(key)) return error.InvalidPayload;
        return .{
            .plan_id = id,
            .digest = try json.field(fields, "digest"),
            .key = key,
            .envelope = .{ .object = try plans.envelope(arena, try json.require(fields, "envelope")) },
        };
    }
};

pub const Port = struct {
    context: *const anyopaque,
    launch: *const fn (*const anyopaque, Allocator, Io, protocol.Principal, Input) Error!Result,
};

pub const RetryInput = struct {
    run_id: []const u8,
    step: ?[]const u8,
    key: []const u8,

    pub fn decode(fields: json.Object) error{InvalidPayload}!RetryInput {
        return .{
            .run_id = try json.field(fields, "runId"),
            .step = try json.optional(fields, "step"),
            .key = try json.field(fields, "idempotencyKey"),
        };
    }
};

pub const RetryPort = struct {
    context: *const anyopaque,
    retry: *const fn (*const anyopaque, Allocator, Io, protocol.Access, RetryInput) Error!Result,
};

const RetryRequest = struct { access: protocol.Access, input: RetryInput };
const Request = union(enum) { plan: Input, retry: RetryRequest };

pub const Retry = struct {
    seed: engine.RetrySeed,
    ceiling: []const capability.CapabilitySet.Group,
};

pub const Review = struct {
    plan_id: []const u8,
    flow: []const u8,
    digest: []const u8,
    deploy_class: bool,
    execution_digest: ?[]const u8,
    envelope: json.Json,
    payload: json.Json,
    compiled: ?json.Json,
    retry: ?Retry = null,
};

pub const AdmissionError = Error || error{ Unauthorized, LaunchFailed, PersistenceError };
pub const ApprovalError = Error || error{ Unauthorized, PersistenceError };
pub const ApprovalCheck = struct {
    context: ?*anyopaque,
    /// A host checks the authenticated actor, executable source pin and
    /// approved policy, without performing the execution.
    authorize: *const fn (?*anyopaque, Allocator, Io, protocol.Principal, Review) ApprovalError!void,
};

pub const Admission = struct {
    context: *const anyopaque,
    /// A trusted host admits the reviewed plan within the borrowed SQL
    /// transaction. Successful admission creates this exact run and launcher.
    run: *const fn (*const anyopaque, *database.Transaction, Allocator, Io, []const u8, runs.Launch, Review) AdmissionError!void,
};

pub const Handoff = struct {
    context: ?*anyopaque,
    /// Called only after the run and receipt commit, including a retry after
    /// a lost response. The service uses the existing run's ownership fence.
    wake: *const fn (?*anyopaque, Allocator, Io, []const u8) AdmissionError!void,
};

pub const NativeAdmission = struct {
    runtime: native.ClaimedRuntime,

    pub fn service(provider: *const NativeAdmission) Admission {
        return .{ .context = provider, .run = admit };
    }

    fn admit(context: *const anyopaque, tx: *database.Transaction, allocator: Allocator, io: Io, id: []const u8, launch: runs.Launch, review: Review) AdmissionError!void {
        const provider: *const NativeAdmission = @ptrCast(@alignCast(context));
        var runtime = provider.runtime;
        var plan = try verifiedPlan(allocator, runtime.run_store.digest, review);
        defer plan.deinit();
        var scoped = try enforceEnvelope(allocator, review.envelope, runtime.authority);
        defer scoped.deinit();
        var inherited: ?capability.CapabilitySet = null;
        defer if (inherited) |*ceiling| ceiling.deinit();
        if (review.retry) |retry| inherited = scoped.attenuate(allocator, retry.ceiling) catch |err| return admissionError(err);
        runtime.authority = if (inherited) |*ceiling| ceiling else &scoped;
        const backing: engine_store.TransactionStore = .{ .transaction = tx };
        runtime.run_store.allocator = allocator;
        runtime.run_store.io = io;
        runtime.run_store.backend = backing.service();
        runtime.observer = .{ .context = null, .transition = duringAdmission };
        const admitted = if (review.retry) |retry|
            runtime.admitRetry(id, plan, review.payload, launch, retry.seed) catch |err| return admissionError(err)
        else
            runtime.admitLaunched(id, plan, review.payload, launch, null) catch |err| return admissionError(err);
        if (admitted != .pending) return error.LaunchFailed;
    }

    // The only publication during admission is the journal write on the borrowed transaction.
    fn duringAdmission(_: ?*anyopaque, _: []const u8, _: u64, _: engine.Status, _: usize) void {}
};

/// Rebuilds the reviewed graph and binds its approval digest to immutable intent.
pub fn verifiedPlan(allocator: Allocator, digest: crypto.Digest, review: Review) AdmissionError!graph.Plan {
    const persisted = review.compiled orelse return error.LaunchFailed;
    const encoded = canonical.serialize(allocator, persisted) catch |err| return admissionError(err);
    defer allocator.free(encoded);
    var plan = graph.decode(allocator, digest, encoded) catch |err| return admissionError(err);
    errdefer plan.deinit();
    if (!std.mem.eql(u8, plan.flow, review.flow) or !std.mem.eql(u8, plan.plan_id, review.plan_id))
        return error.LaunchFailed;
    const plan_digest = plan.digest.text();
    const card_digest = cards.reviewDigest(allocator, digest, .{
        .id = review.plan_id,
        .flow = review.flow,
        .payload = review.payload,
        .envelope = review.envelope,
        .deploy = review.deploy_class,
        .execution_digest = review.execution_digest,
    }, review.envelope, .{ .string = &plan_digest }) catch |err| return admissionError(err);
    if (!std.mem.eql(u8, review.digest, &card_digest)) return error.LaunchFailed;
    for (plan.nodes) |node| if (node.material.placement != null) return error.LaunchFailed;
    return plan;
}

fn approvedCapabilities(allocator: Allocator, approved: json.Json) AdmissionError!capability.CapabilitySet {
    const envelope = json.object(approved) catch return error.LaunchFailed;
    const budget = json.object(envelope.get("budget") orelse return error.LaunchFailed) catch return error.LaunchFailed;
    if (budget.count() != 0 or envelope.contains("host")) return error.LaunchFailed;
    for ([_][]const u8{ "flows", "hostImports" }) |name| {
        const value = envelope.get(name) orelse continue;
        if (value != .array or value.array.items.len != 0) return error.LaunchFailed;
    }
    const declared = envelope.get("capabilities") orelse return error.LaunchFailed;
    if (declared != .array) return error.LaunchFailed;
    const patterns = try allocator.alloc(capability.CapabilityPattern, declared.array.items.len);
    defer allocator.free(patterns);
    for (declared.array.items, patterns) |item, *pattern| {
        const value = json.string(item) catch return error.LaunchFailed;
        pattern.* = capability.parsePattern(value) catch return error.LaunchFailed;
    }
    return capability.CapabilitySet.fromPatterns(allocator, patterns) catch |err| return admissionError(err);
}

pub fn enforceEnvelope(allocator: Allocator, envelope: json.Json, host: ?*const capability.CapabilitySet) AdmissionError!capability.CapabilitySet {
    var approved = try approvedCapabilities(allocator, envelope);
    if (host) |ceiling| {
        defer approved.deinit();
        return capability.CapabilitySet.intersect(allocator, &approved, ceiling) catch |err| admissionError(err);
    }
    return approved;
}

pub const SqliteService = struct {
    history: *journal.SqliteStore,
    clock: runs.Clock,
    digest: crypto.Digest,
    redactor: journal.Redactor,
    approval: ApprovalCheck,
    admission: Admission,
    handoff: ?Handoff = null,

    pub fn service(store: *const SqliteService) Port {
        return .{ .context = store, .launch = begin };
    }

    pub fn retryService(store: *const SqliteService) RetryPort {
        return .{ .context = store, .retry = retry };
    }

    fn begin(context: *const anyopaque, arena: Allocator, io: Io, principal: protocol.Principal, input: Input) Error!Result {
        const store: *const SqliteService = @ptrCast(@alignCast(context));
        try io.checkCancel();
        if (!principal.actor.valid()) return .{ .fail = .{ .Unauthorized = {} } };
        if (!identifier(input.plan_id) or !identifier(input.key))
            return .{ .fail = .{ .InvalidInput = "run: expected a bounded plan and idempotency key" } };
        const intent = protocol.objectFrom(arena, .{
            ._tag = "Plan",
            .planId = input.plan_id,
            .digest = input.digest,
            .envelope = input.envelope,
            .idempotencyKey = input.key,
        }) catch |err| return hostError(err);
        return store.start(arena, io, principal, .{ .plan = input }, input.key, intent);
    }

    fn retry(context: *const anyopaque, arena: Allocator, io: Io, access: protocol.Access, input: RetryInput) Error!Result {
        const store: *const SqliteService = @ptrCast(@alignCast(context));
        try io.checkCancel();
        if (!access.principal.actor.valid()) return .{ .fail = .{ .Unauthorized = {} } };
        if (!identifier(input.run_id) or !identifier(input.key) or (input.step != null and !identifier(input.step.?)))
            return .{ .fail = .{ .InvalidInput = "retry: expected a bounded run, step and idempotency key" } };
        const intent = protocol.objectFrom(arena, .{
            ._tag = "Retry",
            .runId = input.run_id,
            .step = input.step,
            .idempotencyKey = input.key,
        }) catch |err| return hostError(err);
        return store.start(arena, io, access.principal, .{ .retry = .{ .access = access, .input = input } }, input.key, intent);
    }

    fn start(store: *const SqliteService, arena: Allocator, io: Io, principal: protocol.Principal, request: Request, key: []const u8, intent: json.Json) Error!Result {
        const writer = store.history.writer;
        if (writer.client.dialect != .sqlite or writer.client.read_only) return .{ .fail = .{ .Unavailable = "run" } };

        const timestamp = store.clock.now_ms(store.clock.context, io);
        if (timestamp < 0 or timestamp > protocol.max_safe_integer) return persistence();
        const identity = MutationIdentity.make(arena, store.digest, "run", principal.actor, key, intent) catch |err| return hostError(err);
        var launch: Operation = .{
            .arena = arena,
            .io = io,
            .store = store,
            .request = request,
            .key = key,
            .identity = identity,
            .principal = .{ .actor = principal.actor, .stamped_at = timestamp },
        };
        writer.write(.{ .context = &launch, .run = Operation.run }) catch |err| {
            if (err != error.RollbackFailed) if (launch.refusal) |reason| return .{ .fail = reason };
            return hostError(err);
        };
        const result = launch.result orelse return persistence();
        if (launch.wake_id) |id| if (store.handoff) |port| {
            port.wake(port.context, arena, io, id) catch |err| switch (err) {
                error.LaunchFailed => return .{ .fail = .{ .LaunchFailed = id } },
                error.Unauthorized => return .{ .fail = .{ .Unauthorized = {} } },
                else => return hostError(err),
            };
        };
        return result;
    }
};

fn admissionError(err: anyerror) AdmissionError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.PersistenceFailed, error.CommitUncertain, error.StoreUnavailable => error.PersistenceError,
        else => error.LaunchFailed,
    };
}

fn identifier(value: []const u8) bool {
    const length = json.utf16Length(value) orelse return false;
    return length != 0 and length <= 1024 and std.mem.indexOfScalar(u8, value, 0) == null;
}

fn persistence() Result {
    return .{ .fail = .{ .PersistenceError = "run" } };
}

fn hostError(err: anyerror) Error!Result {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => persistence(),
    };
}

const Operation = struct {
    arena: Allocator,
    io: Io,
    store: *const SqliteService,
    request: Request,
    key: []const u8,
    identity: MutationIdentity,
    principal: protocol.Principal,
    refusal: ?protocol.ControlError = null,
    result: ?Result = null,
    wake_id: ?[]const u8 = null,

    fn run(context: ?*anyopaque, tx: *database.Transaction) SqlError!void {
        const op: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        op.refusal = null;
        op.result = null;
        op.wake_id = null;
        const arena = op.arena;

        const input = switch (op.request) {
            .plan => |value| value,
            .retry => |requested| (try op.retryPlan(tx, requested)) orelse return,
        };
        const prior = try sql.readTextRow(2, tx, arena, "SELECT fingerprint, receipt_json FROM control_mutations WHERE mutation_key=?1", op.identity.key);
        if (prior) |row| {
            try op.replay(tx, input, row);
            return;
        }
        const row = try sql.readTextRow(3, tx, arena, "SELECT card_json, decoded_input_json, decision FROM control_plans WHERE plan_id=?1", input.plan_id) orelse {
            op.result = .{ .fail = .{ .PlanNotFound = input.plan_id } };
            return;
        };
        const card = plans.cardProjection(arena, try sql.decode(arena, row[0]), input.plan_id) catch |err| return sql.sqlError(err);
        const digest = json.field(card, "digest") catch return error.Schema;
        if (!std.mem.eql(u8, input.digest, digest)) {
            op.result = .{ .fail = .{ .PlanDigestMismatch = .{ .planId = input.plan_id, .expected = digest, .actual = input.digest } } };
            return;
        }
        const expected = json.require(card, "envelope") catch return error.Schema;
        const expected_bytes = canonical.serialize(arena, expected) catch |err| return sql.sqlError(err);
        const actual_bytes = canonical.serialize(arena, input.envelope) catch |err| return sql.sqlError(err);
        if (!std.mem.eql(u8, expected_bytes, actual_bytes)) {
            op.result = .{ .fail = .{ .EnvelopeMismatch = .{ .planId = input.plan_id, .expected = expected_bytes, .actual = actual_bytes } } };
            return;
        }
        const status = std.meta.stringToEnum(enum { pending, approved, denied }, row[2]) orelse return error.Schema;
        switch (status) {
            .pending => {
                op.result = .{ .receipt = try project(arena, .{
                    ._tag = "Parked",
                    .receiptId = input.key,
                    .planId = input.plan_id,
                    .status = "waiting-approval",
                }) };
                return;
            },
            .denied => {
                op.result = .{ .fail = .{ .PlanDenied = input.plan_id } };
                return;
            },
            .approved => {},
        }
        var review: Review = .{
            .plan_id = input.plan_id,
            .flow = json.field(card, "flowId") catch return error.Schema,
            .digest = json.field(card, "digest") catch return error.Schema,
            .deploy_class = (card.get("deployClass") orelse return error.Schema).bool,
            .execution_digest = json.optional(card, "executionDigest") catch return error.Schema,
            .envelope = expected,
            .payload = try sql.decode(arena, row[1]),
            .compiled = card.get("plan"),
        };
        if (op.request == .retry) {
            review.retry = (try op.seedRetry(tx, review)) orelse return;
        }
        const approval = op.store.approval;
        approval.authorize(approval.context, arena, op.io, op.principal, review) catch |err| return op.reject(err, review.plan_id);
        try op.admit(tx, review);
    }

    fn retryPlan(op: *Operation, tx: *database.Transaction, requested: RetryRequest) SqlError!?Input {
        const id = requested.input.run_id;
        const backing: engine_store.TransactionStore = .{ .transaction = tx };
        var source = (try sql.scopedRun(tx, op.arena, op.io, op.reader(&backing), requested.access, id)) orelse {
            op.result = .{ .fail = .{ .RunNotFound = id } };
            return null;
        };
        defer source.deinit();
        if (!runs.terminal(source.row().snapshot.status)) {
            op.result = .{ .fail = .{ .InvalidInput = "retry: only a settled run can be retried" } };
            return null;
        }
        const identity = source.row().launch orelse return op.unplanned();
        const pin = identity.review orelse return op.unplanned();
        const row = (try sql.readTextRow(2, tx, op.arena, "SELECT card_json, decision FROM control_plans WHERE plan_id=?1", pin.planId)) orelse {
            op.result = .{ .fail = .{ .PlanNotFound = try op.arena.dupe(u8, pin.planId) } };
            return null;
        };
        if (!std.mem.eql(u8, row[1], "approved")) return error.Schema;
        const card = plans.cardProjection(op.arena, try sql.decode(op.arena, row[0]), pin.planId) catch |err| return sql.sqlError(err);
        const digest = json.field(card, "digest") catch return error.Schema;
        const executable = json.optional(card, "executionDigest") catch return error.Schema;
        if (!pin.eql(.{ .planId = pin.planId, .planDigest = digest, .executionDigest = executable }))
            return op.reject(error.LaunchFailed, id);
        return .{
            .plan_id = try op.arena.dupe(u8, pin.planId),
            .digest = digest,
            .key = requested.input.key,
            .envelope = json.require(card, "envelope") catch return error.Schema,
        };
    }

    fn unplanned(op: *Operation) ?Input {
        op.result = .{ .fail = .{ .InvalidInput = "retry: run was not started from a plan" } };
        return null;
    }

    fn seedRetry(op: *Operation, tx: *database.Transaction, review: Review) SqlError!?Retry {
        const requested = op.request.retry.input;
        var source = try op.nativeRun(tx, requested.run_id);
        defer source.deinit();
        const state = try op.readState(source.row());
        var plan = verifiedPlan(op.arena, op.store.digest, review) catch |err| return op.reject(err, requested.run_id);
        defer plan.deinit();
        const encoded = canonical.serialize(op.arena, review.payload) catch |err| return sql.sqlError(err);
        const payload_digest = op.store.digest.digest(encoded) catch |err| return sql.sqlError(err);
        if (!std.mem.eql(u8, &plan.digest.text(), state.planDigest) or !std.mem.eql(u8, plan.flow, state.flowName) or
            !std.mem.eql(u8, &payload_digest, state.payloadDigest) or state.settled.len > plan.nodes.len)
            return op.reject(error.LaunchFailed, requested.run_id);
        state.verifyRetryPrefix(op.arena, op.store.digest, requested.run_id, plan) catch |err|
            return op.reject(admissionError(err), requested.run_id);
        const ceiling = state.capabilityCeilings orelse return op.reject(error.LaunchFailed, requested.run_id);
        const index = findRetryNode(plan.nodes, state, requested.step) catch |err| {
            op.result = .{ .fail = .{ .InvalidInput = switch (err) {
                error.NoFailedStep => "retry: run has no failed step; name the step to retry from",
                error.UnknownStep => "retry: run has no matching step that ran",
                error.AmbiguousStep => "retry: name a single node instead of a repeated action",
            } } };
            return null;
        };
        return .{ .seed = .{
            .origin = .{ .runId = requested.run_id, .step = try op.arena.dupe(u8, plan.nodes[index].id) },
            .settled = state.settled[0..index],
        }, .ceiling = ceiling };
    }

    fn admit(op: *Operation, tx: *database.Transaction, review: Review) SqlError!void {
        const serial = try sql.nextSequence(tx, "run");
        const arena = op.arena;
        const id = try std.fmt.allocPrint(arena, "run-{d}", .{serial});
        const identity: runs.Launch = .{
            .sequence = serial,
            .actor = op.principal.actor,
            .review = .{ .planId = review.plan_id, .planDigest = review.digest, .executionDigest = review.execution_digest },
        };
        const admission = op.store.admission;
        admission.run(admission.context, tx, arena, op.io, id, identity, review) catch |err| return op.reject(err, id);
        var admitted = try op.nativeRun(tx, id);
        defer admitted.deinit();
        const row = admitted.row();
        const launch = row.launch orelse return error.Schema;
        if (!launch.eql(identity) or row.snapshot.status != .pending or row.claim != null or row.cancelRequestedAtMs != null or
            row.createdAtMs < 0 or row.createdAtMs > protocol.max_safe_integer) return error.Schema;
        if (review.retry) |retry| {
            const state = try op.readState(row);
            const origin = state.retryOf orelse return error.Schema;
            const digest = state.retryDigest orelse return error.Schema;
            const actual: engine.RetrySeed = .{ .origin = origin, .settled = state.settled };
            const expected = retry.seed.fingerprint(arena, op.store.digest) catch |err| return sql.sqlError(err);
            const measured = actual.fingerprint(arena, op.store.digest) catch |err| return sql.sqlError(err);
            if (!std.mem.eql(u8, digest, &expected) or !std.mem.eql(u8, &measured, &expected)) return error.Schema;
            const saved = state.capabilityCeilings orelse return error.Schema;
            if (!(engine.admissionWithin(arena, saved, retry.ceiling) catch |err| return sql.sqlError(err))) return error.Schema;
        }
        try op.emitAccepted(tx, id, row, review);
        const receipt = try project(arena, .{ ._tag = "Accepted", .receiptId = op.key, .runId = id });
        const count = try tx.execute(
            "INSERT INTO control_mutations (mutation_key,fingerprint,receipt_json) VALUES (?1,?2,?3)",
            &.{
                .{ .text = op.identity.key },
                .{ .text = op.identity.fingerprint },
                .{ .text = try std.json.Stringify.valueAlloc(arena, receipt, .{}) },
            },
            null,
        );
        if (count != 1) return error.Constraint;
        op.result = .{ .receipt = receipt };
        op.wake_id = id;
    }

    fn replay(op: *Operation, tx: *database.Transaction, input: Input, prior: [2][]const u8) SqlError!void {
        const arena = op.arena;
        if (!std.mem.eql(u8, prior[0], op.identity.fingerprint)) {
            const message = try std.fmt.allocPrint(arena, "idempotency key {s} was used for another mutation", .{op.identity.key});
            op.result = .{ .receipt = try project(arena, .{ ._tag = "Conflict", .message = message }) };
            return;
        }
        const receipt = json.object(try sql.decode(arena, prior[1])) catch return error.Schema;
        const tag = json.field(receipt, "_tag") catch return error.Schema;
        if (!std.mem.eql(u8, tag, "Accepted") and !std.mem.eql(u8, tag, "AlreadyApplied")) return error.Schema;
        const key = json.field(receipt, "receiptId") catch return error.Schema;
        if (!std.mem.eql(u8, key, op.key)) return error.Schema;
        const id = json.field(receipt, "runId") catch return error.Schema;
        var admitted = try op.nativeRun(tx, id);
        defer admitted.deinit();
        const row = admitted.row();
        const identity = row.launch orelse return error.Schema;
        const pin = identity.review orelse return error.Schema;
        const expected: runs.Launch = .{
            .sequence = identity.sequence,
            .actor = op.principal.actor,
            .review = .{ .planId = input.plan_id, .planDigest = input.digest, .executionDigest = pin.executionDigest },
        };
        var buffer: [32]u8 = undefined;
        const address = std.fmt.bufPrint(&buffer, "run-{d}", .{identity.sequence}) catch return error.Schema;
        if (!identity.eql(expected) or !std.mem.eql(u8, address, id)) return error.Schema;
        if (op.request == .retry) {
            const retry = (try op.readState(row)).retryOf orelse return error.Schema;
            if (!std.mem.eql(u8, retry.runId, op.request.retry.input.run_id)) return error.Schema;
        }
        if (row.snapshot.status == .pending and row.cancelRequestedAtMs == null and op.store.handoff != null) {
            try op.authorizeReplay(tx, input, row, pin);
            op.wake_id = id;
        }
        op.result = .{ .receipt = try project(arena, .{ ._tag = "AlreadyApplied", .receiptId = key, .runId = id }) };
    }

    fn authorizeReplay(op: *Operation, tx: *database.Transaction, input: Input, run_row: *const runs.RunRow, pin: runs.LaunchReview) SqlError!void {
        const arena = op.arena;
        const id = run_row.runId;
        const row = try sql.readTextRow(3, tx, arena, "SELECT card_json, decoded_input_json, decision FROM control_plans WHERE plan_id=?1", pin.planId) orelse return error.Schema;
        if (!std.mem.eql(u8, row[2], "approved")) return error.Schema;
        const card = plans.cardProjection(arena, try sql.decode(arena, row[0]), pin.planId) catch |err| return sql.sqlError(err);
        const current = json.optional(card, "executionDigest") catch return error.Schema;
        const reviewed: runs.LaunchReview = .{
            .planId = pin.planId,
            .planDigest = json.field(card, "digest") catch return error.Schema,
            .executionDigest = current,
        };
        const envelope = json.require(card, "envelope") catch return error.Schema;
        const have = canonical.serialize(arena, envelope) catch |err| return sql.sqlError(err);
        const need = canonical.serialize(arena, input.envelope) catch |err| return sql.sqlError(err);
        if (!pin.eql(reviewed) or !std.mem.eql(u8, have, need)) return op.reject(error.LaunchFailed, id);
        var review: Review = .{
            .plan_id = pin.planId,
            .flow = json.field(card, "flowId") catch return error.Schema,
            .digest = json.field(card, "digest") catch return error.Schema,
            .deploy_class = (card.get("deployClass") orelse return error.Schema).bool,
            .execution_digest = current,
            .envelope = envelope,
            .payload = try sql.decode(arena, row[1]),
            .compiled = card.get("plan"),
        };
        if (op.request == .retry) {
            const retry = (try op.seedRetry(tx, review)) orelse return op.reject(error.LaunchFailed, id);
            const digest = retry.seed.fingerprint(arena, op.store.digest) catch |err| return sql.sqlError(err);
            const state = try op.readState(run_row);
            if (!std.mem.eql(u8, state.retryDigest orelse return error.Schema, &digest)) return error.Schema;
            review.retry = retry;
        }
        const approval = op.store.approval;
        approval.authorize(approval.context, arena, op.io, op.principal, review) catch |err| return op.reject(err, id);
    }

    fn reader(op: *Operation, backing: *const engine_store.TransactionStore) runs.RunStore {
        return .{
            .allocator = op.arena,
            .io = op.io,
            .backend = backing.service(),
            .digest = op.store.digest,
            .clock = op.store.clock,
        };
    }

    fn nativeRun(op: *Operation, tx: *database.Transaction, id: []const u8) SqlError!runs.Read {
        const backing: engine_store.TransactionStore = .{ .transaction = tx };
        return op.reader(&backing).get(id) catch |err| return sql.sqlError(err);
    }

    fn readState(op: *Operation, row: *const runs.RunRow) SqlError!engine.State {
        const state = std.json.parseFromSliceLeaky(engine.State, op.arena, row.stateJson, .{ .allocate = .alloc_always }) catch |err| return sql.sqlError(err);
        if (state.version != 1 or state.attempt == 0 or native.runStatus(state.status) != row.snapshot.status or
            ((state.retryOf != null) != (state.retryDigest != null))) return error.Schema;
        return state;
    }

    fn emitAccepted(op: *Operation, tx: *database.Transaction, id: []const u8, row: *const runs.RunRow, review: Review) SqlError!void {
        const history: journal.Journal = .{
            .io = op.io,
            .store = op.store.history.service(),
            .digest = op.store.digest,
            .redactor = op.store.redactor,
        };
        const trigger = if (review.payload == .object) review.payload.object.get("trigger") else null;
        const payload = try project(op.arena, .{
            .runId = id,
            .planId = review.plan_id,
            .digest = review.digest,
            .status = "accepted",
            .trigger = if (trigger != null and trigger.? == .object) trigger else null,
            .factVersion = @as(u8, 1),
            .baseline = "created",
            .retryOf = if (review.retry) |retry| retry.seed.origin else null,
            .run = .{
                .runId = id,
                .flowId = review.flow,
                .status = "accepted",
                .planId = review.plan_id,
                .planDigest = review.digest,
                .executionDigest = review.execution_digest,
                .launchedBy = op.principal.actor,
                .createdAt = row.createdAtMs,
                .updatedAt = row.createdAtMs,
            },
        });
        const prepared = history.prepare(op.arena, .{
            .run_id = id,
            .source_id = "control",
            .event_type = "control.run.accepted",
            .payload = payload,
        }) catch |err| return sql.sqlError(err);
        _ = op.store.history.appendInTransaction(tx, prepared, .unfenced, history.fingerprint()) catch |err| return sql.sqlError(err);
    }

    fn reject(op: *Operation, err: AdmissionError, address: []const u8) SqlError {
        switch (err) {
            error.Unauthorized => op.refusal = .{ .Unauthorized = {} },
            error.LaunchFailed => op.refusal = .{ .LaunchFailed = address },
            error.PersistenceError => op.refusal = .{ .PersistenceError = "run" },
            error.OutOfMemory => return error.OutOfMemory,
            error.Canceled => return error.Canceled,
        }
        return error.Constraint;
    }
};

fn findRetryNode(nodes: []const graph.PlanNode, state: engine.State, selector: ?[]const u8) error{ NoFailedStep, UnknownStep, AmbiguousStep }!usize {
    const failed_step = state.status == .failed and state.failure != null and state.firstAttemptAt != null and
        state.settled.len < nodes.len and nodes[state.settled.len].kind != .merge;
    if (selector == null) return if (failed_step) state.settled.len else error.NoFailedStep;

    const first = if (state.retryOf) |origin| found: {
        for (nodes, 0..) |node, index| if (std.mem.eql(u8, origin.step, node.id)) break :found index;
        return error.UnknownStep;
    } else 0;
    const end = state.settled.len + @intFromBool(failed_step);
    if (first > end) return error.UnknownStep;
    const name = selector.?;
    var matched: ?usize = null;
    for (nodes[first..end], first..) |node, index| {
        if (node.kind == .merge) continue;
        const action = if (node.material.body == .object) json.field(node.material.body.object, "action") catch node.id else node.id;
        if (!std.mem.eql(u8, name, node.id) and !std.mem.eql(u8, name, action)) continue;
        if (matched != null) return error.AmbiguousStep;
        matched = index;
    }
    return matched orelse error.UnknownStep;
}

fn project(arena: Allocator, value: anytype) SqlError!json.Json {
    return protocol.objectFrom(arena, value) catch |err| return sql.sqlError(err);
}
