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
const MutationIdentity = @import("mutation_identity.zig").Identity;

const Allocator = std.mem.Allocator;
const Io = std.Io;
const SqlError = database.DatabaseError;
const max_document = 4 * 1024 * 1024;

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

pub const Review = struct {
    plan_id: []const u8,
    flow: []const u8,
    execution_digest: ?[]const u8,
    envelope: json.Json,
    payload: json.Json,
    compiled: ?json.Json,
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
        const persisted = review.compiled orelse return error.LaunchFailed;
        const digest = provider.runtime.run_store.digest;
        const encoded = canonical.serialize(allocator, persisted) catch |err| return admissionError(err);
        defer allocator.free(encoded);
        var plan = graph.decode(allocator, digest, encoded) catch |err| return admissionError(err);
        defer plan.deinit();
        if (!std.mem.eql(u8, plan.flow, review.flow) or !std.mem.eql(u8, plan.plan_id, review.plan_id))
            return error.LaunchFailed;
        const envelope = json.object(review.envelope) catch return error.LaunchFailed;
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
        var approved = capability.CapabilitySet.fromPatterns(allocator, patterns) catch |err| return admissionError(err);
        defer approved.deinit();
        var runtime = provider.runtime;
        var ceiling = if (runtime.authority) |host|
            capability.CapabilitySet.intersect(allocator, &approved, host) catch |err| return admissionError(err)
        else
            null;
        defer if (ceiling) |*owned| owned.deinit();
        runtime.authority = if (ceiling) |*scoped| scoped else &approved;
        const backing: engine_store.TransactionStore = .{ .transaction = tx };
        runtime.run_store.allocator = allocator;
        runtime.run_store.io = io;
        runtime.run_store.backend = backing.service();
        runtime.observer = .{ .context = null, .transition = duringAdmission };
        const admitted = runtime.admitLaunched(id, plan, review.payload, launch, null) catch |err| return admissionError(err);
        if (admitted != .pending) return error.LaunchFailed;
    }

    // The only publication during admission is the journal write on the borrowed transaction.
    fn duringAdmission(_: ?*anyopaque, _: []const u8, _: u64, _: engine.Status, _: usize) void {}
};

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

    fn begin(context: *const anyopaque, arena: Allocator, io: Io, principal: protocol.Principal, input: Input) Error!Result {
        const store: *const SqliteService = @ptrCast(@alignCast(context));
        try io.checkCancel();
        if (!principal.actor.valid()) return .{ .fail = .{ .Unauthorized = {} } };
        if (!identifier(input.plan_id) or !identifier(input.key))
            return .{ .fail = .{ .InvalidInput = "run: expected a bounded plan and idempotency key" } };
        const writer = store.history.writer;
        if (writer.client.dialect != .sqlite or writer.client.read_only) return .{ .fail = .{ .Unavailable = "run" } };

        const timestamp = store.clock.now_ms(store.clock.context, io);
        if (timestamp < 0 or timestamp > protocol.max_safe_integer) return persistence();
        const intent = protocol.objectFrom(arena, .{
            ._tag = "Plan",
            .planId = input.plan_id,
            .digest = input.digest,
            .envelope = input.envelope,
            .idempotencyKey = input.key,
        }) catch |err| return hostError(err);
        const identity = MutationIdentity.make(arena, store.digest, "run", principal.actor, input.key, intent) catch |err| return hostError(err);
        var launch: Operation = .{
            .arena = arena,
            .io = io,
            .store = store,
            .input = input,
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
    input: Input,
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

        const prior = try readTextRow(2, tx, arena, "SELECT fingerprint, receipt_json FROM control_mutations WHERE mutation_key=?1", op.identity.key);
        if (prior) |row| {
            try op.replay(tx, row);
            return;
        }
        const row = try readTextRow(3, tx, arena, "SELECT card_json, decoded_input_json, decision FROM control_plans WHERE plan_id=?1", op.input.plan_id) orelse {
            op.result = .{ .fail = .{ .PlanNotFound = op.input.plan_id } };
            return;
        };
        const card = plans.cardProjection(arena, try decode(arena, row[0]), op.input.plan_id) catch |err| return sqlError(err);
        const digest = json.field(card, "digest") catch return error.Schema;
        if (!std.mem.eql(u8, op.input.digest, digest)) {
            op.result = .{ .fail = .{ .PlanDigestMismatch = .{ .planId = op.input.plan_id, .expected = digest, .actual = op.input.digest } } };
            return;
        }
        const expected = json.require(card, "envelope") catch return error.Schema;
        const expected_bytes = canonical.serialize(arena, expected) catch |err| return sqlError(err);
        const actual_bytes = canonical.serialize(arena, op.input.envelope) catch |err| return sqlError(err);
        if (!std.mem.eql(u8, expected_bytes, actual_bytes)) {
            op.result = .{ .fail = .{ .EnvelopeMismatch = .{ .planId = op.input.plan_id, .expected = expected_bytes, .actual = actual_bytes } } };
            return;
        }
        const status = std.meta.stringToEnum(enum { pending, approved, denied }, row[2]) orelse return error.Schema;
        switch (status) {
            .pending => {
                op.result = .{ .receipt = try project(arena, .{
                    ._tag = "Parked",
                    .receiptId = op.input.key,
                    .planId = op.input.plan_id,
                    .status = "waiting-approval",
                }) };
                return;
            },
            .denied => {
                op.result = .{ .fail = .{ .PlanDenied = op.input.plan_id } };
                return;
            },
            .approved => {},
        }
        const review: Review = .{
            .plan_id = op.input.plan_id,
            .flow = json.field(card, "flowId") catch return error.Schema,
            .execution_digest = json.optional(card, "executionDigest") catch return error.Schema,
            .envelope = expected,
            .payload = try decode(arena, row[1]),
            .compiled = card.get("plan"),
        };
        const approval = op.store.approval;
        approval.authorize(approval.context, arena, op.io, op.principal, review) catch |err| return op.reject(err, review.plan_id);
        try op.admit(tx, review);
    }

    fn admit(op: *Operation, tx: *database.Transaction, review: Review) SqlError!void {
        var sequence: Sequence = .{};
        _ = try tx.execute(
            "INSERT INTO control_sequences(name,value) VALUES('run',1) " ++
                "ON CONFLICT(name) DO UPDATE SET value=value+1 WHERE value>=0 AND value<9007199254740991 RETURNING value",
            &.{},
            .{ .context = &sequence, .row = Sequence.read },
        );
        const serial = sequence.value orelse return error.Constraint;
        const arena = op.arena;
        const id = try std.fmt.allocPrint(arena, "run-{d}", .{serial});
        const identity: runs.Launch = .{
            .sequence = serial,
            .actor = op.principal.actor,
            .review = .{ .planId = review.plan_id, .planDigest = op.input.digest, .executionDigest = review.execution_digest },
        };
        const admission = op.store.admission;
        admission.run(admission.context, tx, arena, op.io, id, identity, review) catch |err| return op.reject(err, id);
        var admitted = try op.nativeRun(tx, id);
        defer admitted.deinit();
        const row = admitted.row();
        const launch = row.launch orelse return error.Schema;
        if (!launch.eql(identity) or row.snapshot.status != .pending or row.claim != null or row.cancelRequestedAtMs != null or
            row.createdAtMs < 0 or row.createdAtMs > protocol.max_safe_integer) return error.Schema;
        try op.emitAccepted(tx, id, row, review);
        const receipt = try project(arena, .{ ._tag = "Accepted", .receiptId = op.input.key, .runId = id });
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

    fn replay(op: *Operation, tx: *database.Transaction, prior: [2][]const u8) SqlError!void {
        const arena = op.arena;
        if (!std.mem.eql(u8, prior[0], op.identity.fingerprint)) {
            const message = try std.fmt.allocPrint(arena, "idempotency key {s} was used for another mutation", .{op.identity.key});
            op.result = .{ .receipt = try project(arena, .{ ._tag = "Conflict", .message = message }) };
            return;
        }
        const receipt = json.object(try decode(arena, prior[1])) catch return error.Schema;
        const tag = json.field(receipt, "_tag") catch return error.Schema;
        if (!std.mem.eql(u8, tag, "Accepted") and !std.mem.eql(u8, tag, "AlreadyApplied")) return error.Schema;
        const key = json.field(receipt, "receiptId") catch return error.Schema;
        if (!std.mem.eql(u8, key, op.input.key)) return error.Schema;
        const id = json.field(receipt, "runId") catch return error.Schema;
        var admitted = try op.nativeRun(tx, id);
        defer admitted.deinit();
        const row = admitted.row();
        const identity = row.launch orelse return error.Schema;
        const pin = identity.review orelse return error.Schema;
        const expected: runs.Launch = .{
            .sequence = identity.sequence,
            .actor = op.principal.actor,
            .review = .{ .planId = op.input.plan_id, .planDigest = op.input.digest, .executionDigest = pin.executionDigest },
        };
        var buffer: [32]u8 = undefined;
        const address = std.fmt.bufPrint(&buffer, "run-{d}", .{identity.sequence}) catch return error.Schema;
        if (!identity.eql(expected) or !std.mem.eql(u8, address, id)) return error.Schema;
        if (row.snapshot.status == .pending and row.cancelRequestedAtMs == null and op.store.handoff != null) {
            try op.authorizeReplay(tx, id, pin);
            op.wake_id = id;
        }
        op.result = .{ .receipt = try project(arena, .{ ._tag = "AlreadyApplied", .receiptId = key, .runId = id }) };
    }

    fn authorizeReplay(op: *Operation, tx: *database.Transaction, id: []const u8, pin: runs.LaunchReview) SqlError!void {
        const arena = op.arena;
        const row = try readTextRow(3, tx, arena, "SELECT card_json, decoded_input_json, decision FROM control_plans WHERE plan_id=?1", pin.planId) orelse return error.Schema;
        if (!std.mem.eql(u8, row[2], "approved")) return error.Schema;
        const card = plans.cardProjection(arena, try decode(arena, row[0]), pin.planId) catch |err| return sqlError(err);
        const current = json.optional(card, "executionDigest") catch return error.Schema;
        const reviewed: runs.LaunchReview = .{
            .planId = pin.planId,
            .planDigest = json.field(card, "digest") catch return error.Schema,
            .executionDigest = current,
        };
        const envelope = json.require(card, "envelope") catch return error.Schema;
        const have = canonical.serialize(arena, envelope) catch |err| return sqlError(err);
        const need = canonical.serialize(arena, op.input.envelope) catch |err| return sqlError(err);
        if (!pin.eql(reviewed) or !std.mem.eql(u8, have, need)) return op.reject(error.LaunchFailed, id);
        const review: Review = .{
            .plan_id = pin.planId,
            .flow = json.field(card, "flowId") catch return error.Schema,
            .execution_digest = current,
            .envelope = envelope,
            .payload = try decode(arena, row[1]),
            .compiled = card.get("plan"),
        };
        const approval = op.store.approval;
        approval.authorize(approval.context, arena, op.io, op.principal, review) catch |err| return op.reject(err, id);
    }

    fn nativeRun(op: *Operation, tx: *database.Transaction, id: []const u8) SqlError!runs.Read {
        const backing: engine_store.TransactionStore = .{ .transaction = tx };
        const store: runs.RunStore = .{
            .allocator = op.arena,
            .io = op.io,
            .backend = backing.service(),
            .digest = op.store.digest,
            .clock = op.store.clock,
        };
        return store.get(id) catch |err| return sqlError(err);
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
            .digest = op.input.digest,
            .status = "accepted",
            .trigger = if (trigger != null and trigger.? == .object) trigger else null,
            .factVersion = @as(u8, 1),
            .baseline = "created",
            .run = .{
                .runId = id,
                .flowId = review.flow,
                .status = "accepted",
                .planId = review.plan_id,
                .planDigest = op.input.digest,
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
        }) catch |err| return sqlError(err);
        _ = op.store.history.appendInTransaction(tx, prepared, .unfenced, history.fingerprint()) catch |err| return sqlError(err);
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

const Sequence = struct {
    value: ?u64 = null,

    fn read(context: ?*anyopaque, fields: []const database.Field) SqlError!void {
        const state: *Sequence = @ptrCast(@alignCast(context orelse return error.Schema));
        if (state.value != null or fields.len != 1 or fields[0].value != .integer) return error.Schema;
        const value = fields[0].value.integer;
        if (value < 1 or value > protocol.max_safe_integer) return error.Schema;
        state.value = @intCast(value);
    }
};

fn readTextRow(comptime columns: usize, tx: *database.Transaction, arena: Allocator, statement: []const u8, bind: []const u8) SqlError!?[columns][]const u8 {
    const Reader = struct {
        arena: Allocator,
        value: ?[columns][]const u8 = null,

        fn read(context: ?*anyopaque, fields: []const database.Field) SqlError!void {
            const state: *@This() = @ptrCast(@alignCast(context orelse return error.Schema));
            if (state.value != null or fields.len != columns) return error.Schema;
            var result: [columns][]const u8 = undefined;
            for (fields, &result) |field, *target| {
                if (field.value != .text or field.value.text.len > max_document) return error.Schema;
                target.* = try state.arena.dupe(u8, field.value.text);
            }
            state.value = result;
        }
    };
    var state: Reader = .{ .arena = arena };
    _ = try tx.execute(statement, &.{.{ .text = bind }}, .{ .context = &state, .row = Reader.read });
    return state.value;
}

fn decode(arena: Allocator, source: []const u8) SqlError!json.Json {
    json.preflight(arena, source, .{ .max_frame = max_document, .max_depth = 64, .max_tokens = 250_000 }) catch |err| return sqlError(err);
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
