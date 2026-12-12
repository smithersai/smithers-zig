//! EngineStore linked-child admission and scoped durable ancestry.
const std = @import("std");
const db = @import("database.zig");
const runs = @import("run_store_upstream.zig");
const journal = @import("journal.zig");
const canonical = @import("canonical.zig");
const edges = @import("engine_store_upstream/edges.zig");
const events = @import("engine_store_upstream/provenance.zig");

const Allocator = std.mem.Allocator;
const Tx = db.Transaction;
const DbError = db.DatabaseError;
const Json = std.json.Value;
const BindingRefusal = error{ ExecutionIdentityConflict, InvalidRun, DecodeFailed, NotFoundRow, PersistenceFailed, CommitUncertain } || edges.Refusal || journal.JournalError;

pub const Store = edges.Store;
pub const Error = DbError || BindingRefusal;
pub const RunParentEdge = edges.RunParentEdge;
pub const RecordRunParentOutcome = edges.RecordRunParentOutcome;
pub const OwnedEdges = edges.OwnedEdges;
pub const OwnedPath = edges.OwnedPath;
pub const Limits = edges.Limits;
pub const Provenance = events.Provenance;
pub const Facts = events.Facts;
pub const Baseline = events.Baseline;
pub const schema = @import("engine_store_upstream/schema.zig");
pub const migrations = @import("engine_store_upstream/migrations.zig");
pub const waits = @import("engine_store_upstream/waits.zig");
pub const approval = @import("engine_store_upstream/approval.zig");
pub const human_attempt = @import("engine_store_upstream/human_attempt.zig");
pub const sealed_rejection = @import("engine_store_upstream/sealed_rejection.zig");
pub const human_turn = @import("engine_store_upstream/human_turn.zig");
pub const action_attempt = @import("engine_store_upstream/action_attempt.zig");
pub const action_facts = @import("engine_store_upstream/action_facts.zig");
pub const action_boundary = @import("engine_store_upstream/action_boundary.zig");
pub const step_boundary_native = @import("engine_store_upstream/step_boundary_native.zig");
pub const step_boundary_native_replay = @import("engine_store_upstream/step_boundary_native_replay.zig");
pub const step_boundary_tree = @import("engine_store_upstream/step_boundary_tree.zig");
pub const step_boundary_tree_receipt = @import("engine_store_upstream/step_boundary_tree_receipt.zig");
pub const step_boundary_copy_back = @import("engine_store_upstream/step_boundary_copy_back.zig");
pub const step_boundary_copy_back_escrow = @import("engine_store_upstream/step_boundary_copy_back_escrow.zig");
pub const step_boundary_mediation = @import("engine_store_upstream/step_boundary_mediation.zig");
pub const step_boundary_codemode = @import("engine_store_upstream/step_boundary_codemode.zig");
pub const plan_codemode_admission = @import("engine_store_upstream/plan_codemode_admission.zig");
pub const plan_codemode_executor = @import("engine_store_upstream/plan_codemode_executor.zig");
pub const plan_codemode_recovery = @import("engine_store_upstream/plan_codemode_recovery.zig");
pub const action_compensation = @import("engine_store_upstream/action_compensation.zig");
pub const plan_inputs = @import("engine_store_upstream/plan_inputs.zig");
pub const plan_merge_store = @import("engine_store_upstream/plan_merge_store.zig");
pub const plan_merge_graph = @import("engine_store_upstream/plan_merge_graph.zig");
pub const plan_merge_commit = @import("engine_store_upstream/plan_merge_commit.zig");
pub const plan_observations = @import("engine_store_upstream/plan_observations.zig");
pub const runtime_graph = @import("engine_store_upstream/runtime_graph.zig");
pub const writer_fences = @import("engine_store_upstream/writer_fences.zig");
pub const plan_scheduler = @import("engine_store_upstream/plan_scheduler.zig");
pub const plan_scheduler_evolution = @import("engine_store_upstream/plan_scheduler_evolution.zig");
pub const plan_scheduler_journal = @import("engine_store_upstream/plan_scheduler_journal.zig");
pub const plan_selection = @import("engine_store_upstream/plan_selection.zig");
pub const plan_selection_store = @import("engine_store_upstream/plan_selection_store.zig");
pub const plan_selection_debt = @import("engine_store_upstream/plan_selection_debt.zig");
pub const reconciliation = @import("engine_store_upstream/reconciliation.zig");
pub const disaster_recovery = @import("engine_store_upstream/disaster_recovery.zig");
pub const artifact_gc = @import("engine_store_upstream/artifact_gc.zig");
pub const execution_snapshot_roots = @import("engine_store_upstream/execution_snapshot_roots.zig");
pub const execution_facts = @import("engine_store_upstream/execution_facts.zig");
pub const retention = @import("engine_store_upstream/retention.zig");
pub const wake_bus = @import("engine_store_upstream/wake_bus.zig");
pub const wake_delivery = @import("engine_store_upstream/wake_delivery.zig");
pub const wake_poll = @import("engine_store_upstream/wake_poll.zig");
pub const wake_parked = @import("engine_store_upstream/wake_parked.zig");
pub const wake_parked_sql = @import("engine_store_upstream/wake_parked_sql.zig");
pub const wake_hosted = @import("engine_store_upstream/wake_hosted.zig");
pub const wake_parent_delivery = @import("engine_store_upstream/wake_parent_delivery.zig");
pub const waiting_state = @import("engine_store_upstream/waiting_state.zig");
pub const plan_result_executor = @import("engine_store_upstream/plan_result_executor.zig");
pub const plan_boundary_executor = @import("engine_store_upstream/plan_boundary_executor.zig");
pub const plan_compensation_executor = @import("engine_store_upstream/plan_compensation_executor.zig");
pub const step_cache_fold = @import("engine_store_upstream/step_cache_fold.zig");
pub const step_cache_publish = @import("engine_store_upstream/step_cache_publish.zig");
pub const step_cache_replay = @import("engine_store_upstream/step_cache_replay.zig");
pub const testing = @import("engine_store_upstream/conformance.zig");

test {
    _ = disaster_recovery;
    _ = action_facts.testing;
    _ = wake_bus;
    _ = wake_delivery;
    _ = wake_poll;
    _ = plan_merge_store;
    _ = @import("engine_store_upstream/plan_merge_graph_conformance.zig");
    _ = @import("engine_store_upstream/plan_scheduler_evolution_conformance.zig");
    _ = @import("engine_store_upstream/plan_selection_conformance.zig");
    _ = @import("engine_store_upstream/plan_selection_debt_conformance.zig");
}

/// The caller supplies its engine's join rules for execution identity and
/// capability ceilings. This check runs against the row in the transaction.
pub const JoinVerifier = struct {
    context: ?*anyopaque,
    verify: *const fn (?*anyopaque, *Tx, Allocator, runs.Row, runs.CreateRequest) (DbError || error{ ExecutionIdentityConflict, DecodeFailed })!void,
};

pub const Admission = struct {
    child_id: []const u8,
    parent_id: []const u8,
    child: union(enum) {
        existing,
        create_or_join: struct { create: runs.CreateRequest, join: JoinVerifier },
    },
};

pub const AdmissionReceipt = struct {
    created: bool,
    edge: RecordRunParentOutcome,
    inherited_cancellation_at_ms: ?i64 = null,
};

pub const Engine = struct {
    edges: Store,
    runs: runs.Store,
    provenance: Provenance,

    pub fn registerLinkedChild(engine: Engine, allocator: Allocator, input: Admission, cycle: ?*?OwnedPath) Error!AdmissionReceipt {
        return engine.register(null, allocator, input, cycle);
    }

    pub fn registerLinkedChildInTransaction(engine: Engine, tx: *Tx, allocator: Allocator, input: Admission, cycle: ?*?OwnedPath) Error!AdmissionReceipt {
        return engine.register(tx, allocator, input, cycle);
    }

    fn register(engine: Engine, tx: ?*Tx, allocator: Allocator, input: Admission, cycle: ?*?OwnedPath) Error!AdmissionReceipt {
        if (cycle) |out| out.* = null;
        try engine.edges.limits.validate();
        try edges.validateRun(input.child_id);
        try edges.validateRun(input.parent_id);
        if (engine.runs.writer != engine.edges.writer or engine.provenance.journal_store.writer != engine.edges.writer) return error.InvalidTransaction;
        if (tx) |scope| try engine.edges.validateScope(scope);
        var request: Registration = .{ .engine = engine, .allocator = allocator, .input = input, .want_cycle = cycle != null };
        defer if (request.cycle) |*path| path.deinit();
        const body: db.Body = .{ .context = &request, .run = Registration.apply };
        const result = if (tx) |scope| scope.savepoint(body) else engine.edges.writer.write(body);
        result catch |err| {
            if (err == error.InvalidStatement) if (request.refusal) |cause| {
                if (cycle) |out| {
                    out.* = request.cycle;
                    request.cycle = null;
                }
                return cause;
            };
            return err;
        };
        return request.receipt orelse error.InvalidTransaction;
    }

    /// Walks the other rounds and linked descendants in pinned breadth-first
    /// order. Archived IDs still lead to any retained linked children.
    pub fn descendantsInTransaction(engine: Engine, tx: *Tx, allocator: Allocator, id: []const u8) Error!OwnedPath {
        try edges.validateRun(id);
        try engine.edges.limits.validate();
        try engine.edges.validateScope(tx);
        if (engine.runs.writer != tx.writer) return error.InvalidTransaction;
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        var walk: Descendants = .{ .scratch = arena.allocator(), .limit = engine.edges.limits.max_vertices };
        try walk.admit(id);
        var walked: usize = 0;
        var index: usize = 0;
        while (index < walk.frontier.items.len) : (index += 1) {
            const parent = walk.frontier.items[index];
            if (!walk.resolved.contains(parent)) {
                try walk.resolved.put(walk.scratch, parent, {});
                var rounds = try engine.runs.lineageInTransaction(tx, allocator, parent, .{ .include_state = false });
                defer rounds.deinit();
                for (rounds.rows) |round| {
                    try walk.admit(round.run_id);
                    try walk.resolved.put(walk.scratch, walk.frontier.items[walk.seen.get(round.run_id).?], {});
                }
            }
            var children = try engine.edges.childrenForWalk(tx, allocator, parent, engine.edges.limits.max_edges - walked);
            defer children.deinit();
            if (children.skipped != 0) return error.DecodeFailed;
            walked += children.edges.len;
            for (children.edges) |edge| try walk.admit(edge.child_id);
        }
        return .{ .arena = arena, .ids = walk.frontier.items[1..] };
    }
};

const Descendants = struct {
    scratch: Allocator,
    limit: usize,
    frontier: std.ArrayList([]const u8) = .empty,
    seen: std.StringHashMapUnmanaged(usize) = .empty,
    resolved: std.StringHashMapUnmanaged(void) = .empty,

    fn admit(walk: *Descendants, id: []const u8) (Allocator.Error || error{AncestryLimitExceeded})!void {
        if (walk.seen.contains(id)) return;
        if (walk.frontier.items.len == walk.limit) return error.AncestryLimitExceeded;
        const owned = try walk.scratch.dupe(u8, id);
        try walk.seen.put(walk.scratch, owned, walk.frontier.items.len);
        try walk.frontier.append(walk.scratch, owned);
    }
};

const Registration = struct {
    engine: Engine,
    allocator: Allocator,
    input: Admission,
    want_cycle: bool,
    cycle: ?OwnedPath = null,
    receipt: ?AdmissionReceipt = null,
    refusal: ?BindingRefusal = null,

    fn apply(context: ?*anyopaque, tx: *Tx) DbError!void {
        const registration: *Registration = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        registration.refusal = null;
        registration.receipt = registration.write(tx) catch |err| switch (err) {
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
                registration.refusal = cause;
                return error.InvalidStatement;
            },
        };
    }

    fn write(registration: *Registration, tx: *Tx) Error!AdmissionReceipt {
        const engine = registration.engine;
        const input = registration.input;
        var arena: std.heap.ArenaAllocator = .init(registration.allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const edge = try engine.edges.recordRunParentInTransaction(tx, registration.allocator, input.child_id, input.parent_id, if (registration.want_cycle) &registration.cycle else null);
        const created = switch (input.child) {
            .existing => false,
            .create_or_join => |attempt| try createChild(engine.runs, tx, input.child_id, attempt.create),
        };
        var child = try engine.runs.getInTransaction(tx, scratch, input.child_id);
        defer child.deinit();
        const state = try readChildState(scratch, child.row.state_json, engine.runs.max_state_bytes);
        defer state.deinit();
        const run_state = state.value.object;
        const flow = run_state.get("flowName").?.string;
        if (created) {
            const stored_parent = run_state.get("parentExecutionId") orelse return error.InvalidRun;
            if (stored_parent != .string or !std.mem.eql(u8, stored_parent.string, input.parent_id)) return error.InvalidRun;
            try engine.provenance.decision(tx, scratch, child.row, .{ .created = .{ .state = state.value, .parent = input.parent_id } });
            try engine.provenance.spawn(tx, scratch, input.parent_id, input.child_id, flow);
        } else if (input.child == .create_or_join) {
            const candidate = input.child.create_or_join;
            const existing = child.row;
            if (!optionalTextEqual(existing.lineage_id, candidate.create.options.lineage_id) or
                existing.round_ordinal != candidate.create.options.round_ordinal or
                (candidate.create.options.parent_run_id != null and !optionalTextEqual(existing.parent_run_id, candidate.create.options.parent_run_id))) return error.ExecutionIdentityConflict;
            try candidate.join.verify(candidate.join.context, tx, scratch, existing, candidate.create);
        }
        const inherited = try inherit(engine, tx, scratch, input, run_state.get("onParentExit"));
        if (edge == .recorded) {
            var updated = try engine.runs.getInTransaction(tx, scratch, input.child_id);
            defer updated.deinit();
            try engine.provenance.decision(tx, scratch, updated.row, .{ .parent_recorded = input.parent_id });
        }
        return .{ .edge = edge, .created = created, .inherited_cancellation_at_ms = inherited };
    }
};

fn createChild(store: runs.Store, tx: *Tx, id: []const u8, request: runs.CreateRequest) Error!bool {
    const result = store.applyInTransaction(tx, id, .{ .create_with_options = request }) catch |err| {
        if (err == error.Constraint) return false;
        return err;
    };
    if (result != .created) return error.InvalidTransaction;
    return true;
}

fn readChildState(allocator: Allocator, raw: []const u8, maximum: usize) Error!std.json.Parsed(Json) {
    const parsed = canonical.parseLegacyDocument(allocator, raw, .{ .max_bytes = maximum }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.DecodeFailed,
    };
    errdefer parsed.deinit();
    if (parsed.value != .object) return error.DecodeFailed;
    const object = parsed.value.object;
    const version = object.get("version") orelse return error.DecodeFailed;
    const flow = object.get("flowName") orelse return error.DecodeFailed;
    const v1 = (version == .integer and version.integer == 1) or (version == .float and version.float == 1);
    if (!v1 or flow != .string or flow.string.len == 0 or !object.contains("payload")) return error.DecodeFailed;
    if (object.get("onParentExit")) |policy| {
        if (policy != .string or (!std.mem.eql(u8, policy.string, "detach") and !std.mem.eql(u8, policy.string, "cancel"))) return error.DecodeFailed;
    }
    return parsed;
}

fn optionalTextEqual(first: ?[]const u8, second: ?[]const u8) bool {
    return if (first) |value| if (second) |other| std.mem.eql(u8, value, other) else false else second == null;
}

fn inherit(engine: Engine, tx: *Tx, scratch: Allocator, input: Admission, policy: ?Json) Error!?i64 {
    var parents = try engine.runs.lineageInTransaction(tx, scratch, input.parent_id, .{ .include_state = false });
    defer parents.deinit();
    if (parents.rows.len == 0) return null;
    const at = try inheritanceTime(engine.runs, parents.rows, policy) orelse return null;
    const result = try engine.runs.applyInTransaction(tx, input.child_id, .{ .request_cancel = at });
    if (result.request_cancel != .requested) return null;
    var updated = try engine.runs.getInTransaction(tx, scratch, input.child_id);
    defer updated.deinit();
    try engine.provenance.decision(tx, scratch, updated.row, .cancel_requested);
    return at;
}

fn inheritanceTime(store: runs.Store, parents: []const runs.LineageRow, policy: ?Json) runs.RunStoreError!?i64 {
    var settled = true;
    for (parents) |parent| {
        if (parent.cancel_requested_at_ms) |at| return at;
        if (parent.snapshot.status == .cancelled) return try store.clock.now_ms(store.clock.context, store.writer.io);
        if (parent.snapshot.status != .completed and parent.snapshot.status != .failed) settled = false;
    }
    if (!settled) return null;
    if (policy) |value| if (std.mem.eql(u8, value.string, "detach")) return null;
    return try store.clock.now_ms(store.clock.context, store.writer.io);
}
