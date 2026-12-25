//! Tier-aware preflight, compensation, and rollback for one rewind.
const std = @import("std");
const cache = @import("../step_cache.zig");
const jj = @import("../jj.zig");
const redaction = @import("../journal.zig");
const travel = @import("../time_travel.zig");
const boundary = @import("effect_boundary.zig");
const handlers = @import("compensation_handlers.zig");
const rewind_store = @import("rewind_store.zig");
const wire = @import("wire.zig");
const workspaces = @import("workspace.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Error = travel.TimeTravelError;
const Operation = travel.Operation;
const EffectRecord = boundary.EffectRecord;
const RollbackReceipt = handlers.RollbackReceipt;

/// Bounds each external call, not the whole protocol.
pub const default_timeout_ms = 3 * std.time.ms_per_min;

pub const Assessment = struct {
    effect: EffectRecord,
    classification: handlers.Classification,
    reason: []const u8,
    residue: []const u8,

    fn from(effect: EffectRecord, verdict: handlers.Verdict) Assessment {
        return .{ .effect = effect, .classification = verdict.classification, .reason = verdict.reason, .residue = verdict.residue };
    }
};

/// Every cache read and handler lookup finished before a plan exists.
pub const Plan = struct {
    effects: []const EffectRecord,
    assessments: []const Assessment,
    target_change_id: ?[]const u8 = null,
    /// Set for a whole-repository rewind.
    target_operation_id: ?[]const u8 = null,

    fn executable(plan: Plan, op: *Operation) Error!void {
        const blocked = try plan.blocking(op.arena);
        if (blocked.len == 0) return;
        const err = op.refuse(error.Irreversible, "rewind is blocked by {d} crossed effect(s)", .{blocked.len});
        op.refusal.blocked = blocked;
        return err;
    }

    pub fn blocking(plan: Plan, arena: Allocator) Allocator.Error![]const travel.BlockedEffect {
        var blocked: std.ArrayList(travel.BlockedEffect) = .empty;
        for (plan.assessments) |assessment| if (assessment.classification == .blocking) try blocked.append(arena, .{
            .id = assessment.effect.id,
            .kind = assessment.effect.kind,
            .tier = assessment.effect.tier,
            .seq = assessment.effect.seq,
            .reason = assessment.reason,
        });
        return blocked.items;
    }
};

/// Both operations are present for a whole-repository restore, and both are
/// absent for a tree restore. A receipt is undone the way it was applied.
pub const WorkspaceReceipt = struct {
    current_change_id: []const u8,
    target_change_id: []const u8,
    current_operation_id: ?[]const u8 = null,
    target_operation_id: ?[]const u8 = null,
};

/// Every reversible mutation made before the journal is truncated.
pub const Result = struct {
    receipts: []const RollbackReceipt = &.{},
    workspace: ?WorkspaceReceipt = null,

    pub fn toJson(result: Result, arena: Allocator) Allocator.Error!Json {
        var receipts: std.json.Array = .init(arena);
        for (result.receipts) |receipt| try receipts.append(try receipt.toJson(arena));
        var fields: wire.Builder = .{ .arena = arena };
        try fields.put("handlerReceipts", .{ .array = receipts });
        if (result.workspace) |workspace| {
            var pointer: wire.Builder = .{ .arena = arena };
            try pointer.text("currentChangeId", workspace.current_change_id);
            try pointer.text("targetChangeId", workspace.target_change_id);
            try pointer.text("currentOperationId", workspace.current_operation_id);
            try pointer.text("targetOperationId", workspace.target_operation_id);
            try fields.put("workspace", pointer.build());
        }
        return fields.build();
    }

    pub fn fromJson(arena: Allocator, value: Json) wire.DecodeError!Result {
        const fields: wire.Reader = try .init(value);
        const list = fields.raw("handlerReceipts") orelse return error.Malformed;
        if (list != .array) return error.Malformed;
        const receipts = try arena.alloc(RollbackReceipt, list.array.items.len);
        for (receipts, list.array.items) |*receipt, item| receipt.* = try .fromJson(item);
        const pointer = fields.raw("workspace") orelse return .{ .receipts = receipts };
        const members: wire.Reader = try .init(pointer);
        return .{ .receipts = receipts, .workspace = .{
            .current_change_id = try wire.required(try members.identifier("currentChangeId")),
            .target_change_id = try wire.required(try members.identifier("targetChangeId")),
            .current_operation_id = try members.identifier("currentOperationId"),
            .target_operation_id = try members.identifier("targetOperationId"),
        } };
    }

    pub fn storeReceipts(result: Result, arena: Allocator, audit_id: []const u8) Allocator.Error![]const rewind_store.Receipt {
        const receipts = try arena.alloc(rewind_store.Receipt, result.receipts.len);
        for (receipts, result.receipts) |*stored, receipt| stored.* = .{
            .id = try std.fmt.allocPrint(arena, "{s}:{s}", .{ audit_id, receipt.id }),
            .audit_id = audit_id,
            .effect_id = receipt.effect.id,
            .receipt = try receipt.toJson(arena),
        };
        return receipts;
    }
};

pub const Target = struct {
    change_id: ?[]const u8 = null,
    /// Restores the whole repository instead of the working-copy tree.
    whole_repository: bool = false,
    operation_id: ?[]const u8 = null,
};

/// Classifies every crossed effect before anything changes. A sealed effect
/// needs its cache entry, a compensable one needs the frame's pointer, and an
/// irreversible one needs its handler. This never runs a producer.
pub fn assess(op: *Operation, reader: travel.CacheReader, registry: handlers.Registry, effects: []const EffectRecord, target: Target) Error!Plan {
    const ordered = try op.arena.dupe(EffectRecord, effects);
    std.mem.sort(EffectRecord, ordered, {}, boundary.bySeq);
    const assessments = try op.arena.alloc(Assessment, ordered.len);
    for (assessments, ordered) |*assessment, effect| assessment.* = .from(effect, switch (effect.tier) {
        .sealed => try sealed(op, reader, effect),
        .compensable => try compensable(op.arena, target),
        .irreversible => try registry.assess(op, effect),
    });
    return .{
        .effects = ordered,
        .assessments = assessments,
        .target_change_id = target.change_id,
        .target_operation_id = if (target.whole_repository) target.operation_id else null,
    };
}

fn sealed(op: *Operation, reader: travel.CacheReader, effect: EffectRecord) Error!handlers.Verdict {
    const residue = effect.residue orelse "The sealed result cannot be re-derived without its recorded cache entry.";
    const key = effect.cache_key orelse return .{
        .classification = .blocking,
        .reason = "The sealed effect has no content-addressed cache key.",
        .residue = residue,
    };
    var cached: ?cache.OwnedEntry = reader.get_fn(reader.context, op.arena, op.io, key, .{}) catch |err|
        return op.wrap(err, error.Unknown, "could not consult sealed result {s}", .{key});
    if (cached) |*entry| {
        entry.deinit();
        return .{ .classification = .warning, .reason = "The sealed result is present and replay remains a cache hit.", .residue = residue };
    }
    return .{
        .classification = .blocking,
        .reason = try std.fmt.allocPrint(op.arena, "Sealed cache entry {s} is missing.", .{key}),
        .residue = residue,
    };
}

fn compensable(arena: Allocator, target: Target) Allocator.Error!handlers.Verdict {
    const change_id = target.change_id orelse return .{
        .classification = .blocking,
        .reason = "The target frame has no recorded jj snapshot pointer.",
        .residue = "Workspace mutations cannot be restored to the selected frame.",
    };
    if (!target.whole_repository) return .{
        .classification = .revertible,
        .reason = try std.fmt.allocPrint(arena, "The workspace will be restored to jj change {s}.", .{change_id}),
        .residue = "Workspace state after the target frame stays reachable only through `jj evolog` and `jj op log`.",
    };
    const operation_id = target.operation_id orelse return .{
        .classification = .blocking,
        .reason = "The target frame has no recorded jj operation.",
        .residue = "Repository changes cannot be restored to the selected frame.",
    };
    return .{
        .classification = .revertible,
        .reason = try std.fmt.allocPrint(arena, "The repository will be restored to jj operation {s}.", .{operation_id}),
        .residue = "Repository state after the target frame stays reachable only through `jj op log`.",
    };
}

/// Hears every receipt collected so far after each reversal. The next handler
/// starts only once this returns, so a crash never loses a receipt.
pub const Recorder = struct {
    context: *anyopaque,
    record_fn: *const fn (*anyopaque, *Operation, []const RollbackReceipt) Error!void,
};

/// Runs the mutating half of a rewind. A step that fails undoes its own work
/// before it returns, and the caller must not undo it again, because no handler
/// promises that its rollback is idempotent.
pub const Compensator = struct {
    op: *Operation,
    registry: handlers.Registry,
    workspace: workspaces.Workspace,
    timeout_ms: u64 = default_timeout_ms,
    /// Receipts the last failed step could not undo. Null means none are left.
    standing: ?Result = null,
    /// Room to list them, held before anything is reversed.
    survivors: []RollbackReceipt = &.{},

    /// Reverses irreversible effects in reverse journal order.
    pub fn compensate(run: *Compensator, plan: Plan, recorder: ?Recorder) Error![]const RollbackReceipt {
        run.standing = null;
        const op = run.op;
        try plan.executable(op);
        const caller = op.io.swapCancelProtection(.blocked);
        defer _ = op.io.swapCancelProtection(caller);
        // Reserving first keeps a completed reversal from being forgotten.
        var receipts: std.ArrayList(RollbackReceipt) = try .initCapacity(op.arena, plan.assessments.len);
        try run.reserve(plan.assessments.len);
        var index = plan.assessments.len;
        while (index > 0) {
            index -= 1;
            const assessment = plan.assessments[index];
            const effect = assessment.effect;
            if (effect.tier != .irreversible or assessment.classification != .revertible) continue;
            const receipt = run.bounded(handlers.Registry.revert, .{ run.registry, op, effect }) catch |err| {
                const reason = op.describe(err);
                run.undo(receipts.items, null);
                return op.wrap(err, error.CompensationFailed, "could not compensate {s}: {s}", .{ effect.id, reason });
            };
            receipts.appendAssumeCapacity(receipt);
            admit(op, recorder, receipts.items) catch |err| {
                const reason = op.describe(err);
                run.undo(receipts.items, null);
                return op.wrap(err, error.CompensationFailed, "could not persist compensation receipt for {s}: {s}", .{ effect.id, reason });
            };
        }
        return receipts.items;
    }

    /// Takes over the receipts `compensate` returned, and reads the pointer to
    /// return to if the target restore fails. The caller records the result
    /// before it restores.
    pub fn prepare(run: *Compensator, plan: Plan, receipts: []const RollbackReceipt) Error!Result {
        run.standing = null;
        try run.reserve(receipts.len);
        const op = run.op;
        const caller = op.io.swapCancelProtection(.blocked);
        defer _ = op.io.swapCancelProtection(caller);
        errdefer {
            // The refusal explains why the restore never started. Cleanup must
            // not replace it.
            const refusal = op.refusal;
            run.undo(receipts, null);
            op.refusal = refusal;
            if (run.standing != null) std.log.warn("time travel could not roll back after a refused restore", .{});
        }
        try plan.executable(op);
        var restores = plan.target_operation_id != null;
        for (plan.effects) |effect| restores = restores or effect.tier == .compensable;
        if (!restores) return .{ .receipts = receipts };
        const target = plan.target_change_id orelse
            return op.refuse(error.CompensationFailed, "target jj pointer was not resolved during preflight", .{});
        const current = run.bounded(snapshot, .{ op, run.workspace }) catch |err|
            return op.wrap(err, error.CompensationFailed, "could not snapshot current jj state: {s}", .{op.describe(err)});
        if (plan.target_operation_id != null and current.operation_id == null)
            return op.refuse(error.CompensationFailed, "could not read the current jj operation to restore the whole repository", .{});
        return .{ .receipts = receipts, .workspace = .{
            .current_change_id = current.commit_id,
            .target_change_id = target,
            .current_operation_id = if (plan.target_operation_id != null) current.operation_id else null,
            .target_operation_id = plan.target_operation_id,
        } };
    }

    /// Moves a prepared workspace to the target frame.
    pub fn restore(run: *Compensator, prepared: Result) Error!void {
        run.standing = null;
        try run.reserve(prepared.receipts.len);
        const receipt = prepared.workspace orelse return;
        const op = run.op;
        const caller = op.io.swapCancelProtection(.blocked);
        defer _ = op.io.swapCancelProtection(caller);
        run.bounded(restoreTo, .{ op, run.workspace, receipt.target_change_id, receipt.target_operation_id }) catch |err| {
            const reason = op.describe(err);
            const left = run.leaveWorkspace(receipt);
            run.undo(prepared.receipts, left);
            return op.wrap(err, error.CompensationFailed, "could not restore jj state {s}: {s}", .{ receipt.target_operation_id orelse receipt.target_change_id, reason });
        };
    }

    /// Reverses a whole compensation, workspace first. A call that runs out of
    /// memory has reversed nothing.
    pub fn rollback(run: *Compensator, result: Result) Error!void {
        run.standing = null;
        try run.reserve(result.receipts.len);
        const op = run.op;
        const caller = op.io.swapCancelProtection(.blocked);
        defer _ = op.io.swapCancelProtection(caller);
        const left = if (result.workspace) |receipt| run.leaveWorkspace(receipt) else null;
        run.undo(result.receipts, left);
        const standing = run.standing orelse return;
        const failures = @as(usize, @intFromBool(left != null)) + @intFromBool(standing.receipts.len != 0);
        return op.refuse(error.CompensationFailed, "{d} rewind rollback operation(s) failed", .{failures});
    }

    /// Returns the receipt when the workspace could not go back.
    fn leaveWorkspace(run: *Compensator, receipt: WorkspaceReceipt) ?WorkspaceReceipt {
        run.bounded(restoreTo, .{ run.op, run.workspace, receipt.current_change_id, receipt.current_operation_id }) catch |err| {
            std.log.warn("time travel could not return the workspace to its state before the rewind: {t}", .{err});
            return receipt;
        };
        return null;
    }

    fn reserve(run: *Compensator, count: usize) Allocator.Error!void {
        if (run.survivors.len < count) run.survivors = try run.op.arena.alloc(RollbackReceipt, count);
    }

    /// Rolls receipts back newest first and keeps the ones that would not go.
    fn undo(run: *Compensator, receipts: []const RollbackReceipt, workspace: ?WorkspaceReceipt) void {
        const refusal = run.op.refusal;
        defer run.op.refusal = refusal;
        const survivors = run.survivors[0..receipts.len];
        var first = survivors.len;
        var index = receipts.len;
        while (index > 0) {
            index -= 1;
            run.bounded(handlers.Registry.rollback, .{ run.registry, run.op, receipts[index] }) catch |err| {
                std.log.warn("time travel could not roll back a compensation: {t}", .{err});
                first -= 1;
                survivors[first] = receipts[index];
            };
        }
        if (first == survivors.len and workspace == null) return;
        run.standing = .{ .receipts = survivors[first..], .workspace = workspace };
    }

    /// Runs one external call on its own task, which stays cancelable at the
    /// deadline while the protocol around it does not.
    fn bounded(run: *Compensator, comptime work: anytype, args: anytype) @typeInfo(@TypeOf(work)).@"fn".return_type.? {
        const op = run.op;
        const Response = @typeInfo(@TypeOf(work)).@"fn".return_type.?;
        const Completion = union(enum) { work: Response, deadline: std.Io.Cancelable!void };
        var queue: [2]Completion = undefined;
        var choice = std.Io.Select(Completion).init(op.io, &queue);
        defer choice.cancelDiscard();
        op.refusal = .{};
        // The timer starts first so that no call can ever run without one.
        choice.concurrent(.deadline, sleep, .{ op.io, run.timeout_ms }) catch return unsupervised(op);
        choice.concurrent(.work, work, args) catch return unsupervised(op);
        switch (choice.await() catch return error.Canceled) {
            .work => |result| return result,
            .deadline => {
                // A call that finished in spite of the deadline did its work,
                // and dropping a receipt would leave the reversal untracked.
                while (choice.cancel()) |late| if (late == .work) return late.work catch break;
                return op.refuse(error.CompensationFailed, "Operation timed out after '{d}ms'", .{run.timeout_ms});
            },
        }
    }
};

fn unsupervised(op: *Operation) Error {
    return op.refuse(error.CompensationFailed, "the host cannot run a compensation under a deadline", .{});
}

fn sleep(io: std.Io, timeout_ms: u64) std.Io.Cancelable!void {
    return io.sleep(.fromMilliseconds(@intCast(@min(timeout_ms, travel.max_safe_integer))), .awake);
}

fn snapshot(op: *Operation, workspace: workspaces.Workspace) Error!workspaces.Pointer {
    return workspace.vtable.snapshot(workspace.context, op.io, op.arena) catch |err| hostFailure(op, err, "snapshot");
}

fn restoreTo(op: *Operation, workspace: workspaces.Workspace, change_id: []const u8, operation_id: ?[]const u8) Error!void {
    if (operation_id != null and workspace.vtable.restore_operation == null)
        return op.refuse(error.CompensationFailed, "not_installed: Jj.opRestore: this jj host cannot restore an operation", .{});
    return workspace.restoreTo(op.io, change_id, operation_id) catch |err|
        hostFailure(op, err, if (operation_id == null) "restore" else "opRestore");
}

fn hostFailure(op: *Operation, err: jj.JjError, method: []const u8) Error {
    const code: jj.JjErrorCode = switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        error.NotInstalled, error.HostUnavailable => .not_installed,
        error.Conflict => .conflict,
        error.InvalidRef => .invalid_ref,
        error.SnapshotRefused => .snapshot_refused,
        error.StaleWorkspace => .stale_workspace,
        error.UnsupportedVersion => .unsupported_version,
        error.Unknown => .unknown,
    };
    return op.refuse(error.CompensationFailed, "{t}: Jj.{s}", .{ code, method });
}

fn admit(op: *Operation, recorder: ?Recorder, receipts: []const RollbackReceipt) Error!void {
    try refuseCredential(op, receipts[receipts.len - 1]);
    if (recorder) |port| try port.record_fn(port.context, op, receipts);
}

/// A receipt is stored verbatim so that rollback reads it back unchanged. One
/// that redaction would rewrite holds a credential, so it is never stored. The
/// value itself stays out of the refusal.
fn refuseCredential(op: *Operation, receipt: RollbackReceipt) Error!void {
    const text = std.json.Stringify.valueAlloc(op.arena, receipt.data, .{}) catch return error.OutOfMemory;
    const bounds: redaction.JsonStringLimits = .{
        .input_bytes = max_receipt_bytes,
        .output_bytes = max_receipt_bytes,
        .walk_budget = max_receipt_bytes,
    };
    const redacted = redaction.redactJsonString(op.arena, .structural, text, bounds) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |cause| return cause,
        error.RedactionLimitExceeded => return op.refuse(
            error.CompensationFailed,
            "receipt for {s} is too large to check for credentials",
            .{receipt.effect.id},
        ),
    };
    const unchanged = if (wire.parse(op.arena, redacted)) |value| wire.equal(value, receipt.data) else |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Malformed => false,
    };
    if (!unchanged) return op.refuse(
        error.CompensationFailed,
        "receipt for {s} carries a credential-shaped value; return a secret reference or an identifier instead",
        .{receipt.effect.id},
    );
}

const max_receipt_bytes = 4 * 1024 * 1024;
