//! Native semantic lifecycle observations from the owning SQL transaction.
const std = @import("std");
const db = @import("../database.zig");
const crypto = @import("../crypto.zig");
const deferred = @import("../durable_deferred.zig");
const wait_for = @import("../flow_wait_for.zig");
const journal = @import("../journal.zig");
const journal_model = @import("../journal/model.zig");
const runs = @import("../run_store_upstream.zig");
const run_model = @import("../run_store_upstream/model.zig");
const ancestry = @import("edges.zig");
const waiting_state = @import("waiting_state.zig");
const provenance = @import("provenance.zig");
const ownership = @import("waits_model.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Tx = db.Transaction;
pub const Error = db.DatabaseError || journal.JournalError || crypto.DigestError || error{InvalidObservation};
pub const Baseline = provenance.Baseline;
pub const ParentPolicy = enum { cancel, detach };
pub const OwnedObservation = ownership.Owned(Observation);
pub const RequestCancelOutcome = run_model.RequestCancelOutcome;
pub const CancellationError = runs.TransactionError || journal.JournalError;
pub const testing = @import("execution_facts_conformance.zig");

pub const Waiting = struct {
    reason: []const u8,
    wake_at_ms: ?i64,
    token_digest: ?[64]u8,
    point: ?[]const u8,
    request: Json,
};

pub const Observation = struct {
    execution_id: []const u8,
    flow_name: []const u8,
    status: runs.RunStatus,
    created_at_ms: i64,
    started_at_ms: ?i64,
    finished_at_ms: ?i64,
    parent_run_id: ?[]const u8,
    lineage_id: []const u8,
    round_ordinal: i64,
    cancel_requested_at_ms: ?i64,
    parent_policy: ParentPolicy,
    waiting: ?Waiting,

    /// The observation's strings must live through serialization.
    pub fn wire(observation: Observation, scratch: Allocator) Allocator.Error!Json {
        const waiting = if (observation.waiting) |wait| try provenance.object(scratch, &.{
            .{ "reason", string(wait.reason) },
            .{ "wakeAtMs", integer(wait.wake_at_ms) },
            .{ "tokenDigest", if (wait.token_digest) |digest| string(try scratch.dupe(u8, &digest)) else .null },
            .{ "point", text(wait.point) },
            .{ "request", wait.request },
        }) else .null;
        return provenance.object(scratch, &.{
            .{ "executionId", string(observation.execution_id) },
            .{ "flowName", string(observation.flow_name) },
            .{ "status", string(@tagName(observation.status)) },
            .{ "createdAtMs", integer(observation.created_at_ms) },
            .{ "startedAtMs", integer(observation.started_at_ms) },
            .{ "finishedAtMs", integer(observation.finished_at_ms) },
            .{ "parentRunId", text(observation.parent_run_id) },
            .{ "lineageId", string(observation.lineage_id) },
            .{ "roundOrdinal", integer(observation.round_ordinal) },
            .{ "cancelRequestedAtMs", integer(observation.cancel_requested_at_ms) },
            .{ "treeVersion", integer(1) },
            .{ "parentPolicy", string(@tagName(observation.parent_policy)) },
            .{ "waiting", waiting },
        });
    }
};

/// Pinned JavaScript uses the process locale only when old edges tie at the
/// minimum sequence. Native clients may inject their matching collation.
pub const ParentOrder = struct {
    context: ?*anyopaque,
    compare: *const fn (?*anyopaque, []const u8, []const u8) std.math.Order,

    pub const bytewise: ParentOrder = .{ .context = null, .compare = bytes };

    fn bytes(_: ?*anyopaque, left: []const u8, right: []const u8) std.math.Order {
        return std.mem.order(u8, left, right);
    }
};

pub const Projector = struct {
    waiting: waiting_state.Store,
    edges: ancestry.Store,
    digest: crypto.Digest,
    redactor: journal.Redactor,
    request_budget: usize = journal_model.default_max_entry_bytes,
    parent_order: ParentOrder = .bytewise,

    pub fn observe(projector: Projector, allocator: Allocator, tx: *Tx, row: runs.Row) Error!OwnedObservation {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const value = try projector.observeInto(arena.allocator(), tx, row);
        return .{ .arena = arena, .value = value };
    }

    /// Produces an owned JSON-shaped fact in the caller's scratch allocator.
    /// Semantic schema failures preserve the mutation with a coverage marker.
    pub fn fact(projector: Projector, scratch: Allocator, tx: *Tx, row: runs.Row, baseline: Baseline) Error!Json {
        const observed = projector.observeInto(scratch, tx, row) catch |err| switch (err) {
            error.InvalidObservation => return provenance.object(scratch, &.{
                .{ "version", integer(1) },
                .{ "unavailable", string("invalid-observation") },
            }),
            else => return err,
        };
        return provenance.object(scratch, &.{
            .{ "version", integer(1) },
            .{ "baseline", string(@tagName(baseline)) },
            .{ "observation", try observed.wire(scratch) },
        });
    }

    pub fn binding(projector: *Projector) provenance.Facts {
        return .{ .context = projector, .project = projectFact };
    }

    fn projectFact(context: ?*anyopaque, tx: *Tx, scratch: Allocator, row: runs.Row, baseline: Baseline) db.DatabaseError!Json {
        const projector: *const Projector = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        return projector.fact(scratch, tx, row, baseline) catch |err| return dbError(err);
    }

    fn observeInto(projector: Projector, scratch: Allocator, tx: *Tx, row: runs.Row) Error!Observation {
        try projector.edges.validateScope(tx);
        const waiting = try projectWaiting(projector, tx, scratch, row.run_id);
        const parent = if (row.parent_run_id) |id|
            try scratch.dupe(u8, id)
        else
            try projectParent(projector, tx, scratch, row.run_id);

        const state = try observationState(scratch, row.state_json);
        const lineage = row.lineage_id orelse row.run_id;
        const round = row.round_ordinal orelse 0;
        if (!run_model.identifier(row.run_id) or !run_model.identifier(lineage) or !run_model.validTime(round) or
            !run_model.validTime(row.created_at_ms)) return error.InvalidObservation;
        if (parent) |id| if (!run_model.identifier(id)) return error.InvalidObservation;
        for ([_]?i64{ row.started_at_ms, row.finished_at_ms, row.cancel_requested_at_ms }) |time|
            if (time) |value| if (!run_model.validTime(value)) return error.InvalidObservation;

        return .{
            .execution_id = try scratch.dupe(u8, row.run_id),
            .flow_name = state.flow_name,
            .status = row.snapshot.status,
            .created_at_ms = row.created_at_ms,
            .started_at_ms = row.started_at_ms,
            .finished_at_ms = row.finished_at_ms,
            .parent_run_id = parent,
            .lineage_id = try scratch.dupe(u8, lineage),
            .round_ordinal = round,
            .cancel_requested_at_ms = row.cancel_requested_at_ms,
            .parent_policy = state.parent_policy,
            .waiting = waiting,
        };
    }

    fn projectWaiting(projector: Projector, tx: *Tx, scratch: Allocator, run_id: []const u8) Error!?Waiting {
        const store = projector.waiting.inTransaction(tx) catch |err| return dbError(err);
        var read = store.waiting(tx.writer.allocator, run_id) catch |err| return dbError(err);
        defer read.deinit();
        const saved = read.value orelse return null;
        const result: Waiting = .{
            .reason = try scratch.dupe(u8, saved.reason),
            .wake_at_ms = saved.wake_at_ms,
            .token_digest = if (saved.token) |token| try projector.digest.digest(token) else null,
            .point = if (saved.token) |token| try waitPoint(scratch, token) else null,
            .request = if (saved.request) |request| try projector.redactRequest(scratch, tx.writer.allocator, request) else .null,
        };
        return result;
    }

    fn redactRequest(projector: Projector, scratch: Allocator, transient: Allocator, request: Json) Error!Json {
        var redacted_arena: std.heap.ArenaAllocator = .init(transient);
        defer redacted_arena.deinit();
        const arena = redacted_arena.allocator();
        const redacted = try projector.redactor.apply(arena, request, projector.request_budget);
        // Redaction can share unchanged strings with the SQL read. Detach the
        // redacted value before releasing either borrowed arena.
        const encoded = try std.json.Stringify.valueAlloc(arena, redacted, .{});
        if (encoded.len > projector.request_budget) return error.InvalidEvent;
        return std.json.parseFromSliceLeaky(Json, scratch, encoded, .{ .allocate = .alloc_always, .duplicate_field_behavior = .use_last }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidEvent,
        };
    }

    fn projectParent(projector: Projector, tx: *Tx, scratch: Allocator, run_id: []const u8) Error!?[]const u8 {
        var list = projector.edges.runParentsInTransaction(tx, tx.writer.allocator, run_id) catch |err| return dbError(err);
        defer list.deinit();
        var first: ?ancestry.RunParentEdge = null;
        for (list.edges) |edge| {
            if (first) |prior| {
                if (edge.seq > prior.seq) continue;
                if (edge.seq == prior.seq and projector.parent_order.compare(projector.parent_order.context, edge.parent_id, prior.parent_id) != .lt) continue;
            }
            first = edge;
        }
        return if (first) |edge| try scratch.dupe(u8, edge.parent_id) else null;
    }
};

/// Caller-authorized cancellation in the native state and journal writer.
/// Journal admission and each actual request timestamp commit together.
pub const Cancellation = struct {
    runs: runs.Store,
    events: provenance.Provenance,

    pub fn requestCancel(store: Cancellation, allocator: Allocator, run_id: []const u8, at: i64) CancellationError!RequestCancelOutcome {
        return store.request(null, allocator, run_id, at, .one);
    }

    pub fn requestCancelLineage(store: Cancellation, allocator: Allocator, run_id: []const u8, at: i64) CancellationError!RequestCancelOutcome {
        return store.request(null, allocator, run_id, at, .lineage);
    }

    pub fn requestCancelInTransaction(store: Cancellation, tx: *Tx, allocator: Allocator, run_id: []const u8, at: i64) CancellationError!RequestCancelOutcome {
        return store.request(tx, allocator, run_id, at, .one);
    }

    pub fn requestCancelLineageInTransaction(store: Cancellation, tx: *Tx, allocator: Allocator, run_id: []const u8, at: i64) CancellationError!RequestCancelOutcome {
        return store.request(tx, allocator, run_id, at, .lineage);
    }

    fn request(store: Cancellation, scope: ?*Tx, allocator: Allocator, run_id: []const u8, at: i64, mode: CancelOperation.Mode) CancellationError!RequestCancelOutcome {
        const writer = store.runs.writer;
        if (writer != store.events.journal_store.writer) return error.InvalidTransaction;
        if (scope) |tx| if (tx.writer != writer or tx.poisoned) return error.InvalidTransaction;
        var operation: CancelOperation = .{ .store = store, .allocator = allocator, .run_id = run_id, .at = at, .mode = mode };
        const body: db.Body = .{ .context = &operation, .run = CancelOperation.apply };
        const result = if (scope) |tx| tx.savepoint(body) else writer.write(body);
        result catch |err| {
            if (err == error.InvalidStatement) if (operation.refusal) |refusal| return refusal;
            return err;
        };
        return operation.outcome orelse error.InvalidTransaction;
    }
};

const CancelOperation = struct {
    store: Cancellation,
    allocator: Allocator,
    run_id: []const u8,
    at: i64,
    mode: Mode,
    outcome: ?RequestCancelOutcome = null,
    refusal: ?CancellationError = null,

    const Mode = enum { one, lineage };

    fn apply(context: ?*anyopaque, tx: *Tx) db.DatabaseError!void {
        const operation: *CancelOperation = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        operation.outcome = null;
        operation.refusal = null;
        operation.outcome = operation.write(tx) catch |err| {
            operation.refusal = err;
            return dbError(err);
        };
    }

    fn write(operation: *const CancelOperation, tx: *Tx) CancellationError!RequestCancelOutcome {
        const store = operation.store;
        if (operation.mode == .one) {
            const changed = try store.runs.applyInTransaction(tx, operation.run_id, .{ .request_cancel = operation.at });
            const result = changed.request_cancel;
            if (result == .requested) try operation.record(tx, operation.run_id);
            return result;
        }
        var before = try store.runs.lineageInTransaction(tx, operation.allocator, operation.run_id, .{ .include_state = false });
        defer before.deinit();
        const changed = try store.runs.applyInTransaction(tx, operation.run_id, .{ .request_cancel_lineage = operation.at });
        const result = changed.request_cancel_lineage;
        if (result == .requested) for (before.rows) |row| {
            if (row.cancel_requested_at_ms == null and !run_model.terminal(row.snapshot.status))
                try operation.record(tx, row.run_id);
        };
        return result;
    }

    fn record(operation: *const CancelOperation, tx: *Tx, run_id: []const u8) CancellationError!void {
        var read = try operation.store.runs.getInTransaction(tx, operation.allocator, run_id);
        defer read.deinit();
        if (read.row.cancel_requested_at_ms != operation.at) return error.InvalidTransaction;
        var arena: std.heap.ArenaAllocator = .init(operation.allocator);
        defer arena.deinit();
        try operation.store.events.decision(tx, arena.allocator(), read.row, .cancel_requested);
    }
};

const State = struct { flow_name: []const u8, parent_policy: ParentPolicy };

fn observationState(scratch: Allocator, encoded: []const u8) Error!State {
    const value = std.json.parseFromSliceLeaky(Json, scratch, encoded, .{ .allocate = .alloc_always, .duplicate_field_behavior = .use_last }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidObservation,
    };
    if (value != .object) return error.InvalidObservation;
    const name = value.object.get("flowName") orelse return error.InvalidObservation;
    if (name != .string or name.string.len == 0) return error.InvalidObservation;
    const policy = value.object.get("onParentExit") orelse return .{ .flow_name = name.string, .parent_policy = .cancel };
    if (policy != .string) return error.InvalidObservation;
    return .{
        .flow_name = name.string,
        .parent_policy = std.meta.stringToEnum(ParentPolicy, policy.string) orelse return error.InvalidObservation,
    };
}

fn waitPoint(scratch: Allocator, raw: []const u8) Allocator.Error!?[]const u8 {
    var parsed = deferred.TokenParsed.parse(scratch, raw) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.MalformedToken => (try oldToken(scratch, raw)) orelse return null,
        else => return null,
    };
    defer parsed.deinit();
    const name = parsed.address.deferred_name;
    if (!std.mem.startsWith(u8, name, wait_for.namespace)) return null;
    return try scratch.dupe(u8, name[wait_for.namespace.len..]);
}

/// Old Effect readers accept bounded URL-safe padding, CR/LF, and ignored
/// trailing bits. Normalize only this display parse; the hash uses raw bytes
/// and a decoded point grants no authority to resolve the wait.
fn oldToken(scratch: Allocator, raw: []const u8) Allocator.Error!?deferred.TokenParsed {
    if (raw.len == 0 or raw.len > 32 * 1024) return null;
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const normalized = try scratch.alloc(u8, raw.len);
    defer scratch.free(normalized);
    var count: usize = 0;
    var padding: usize = 0;
    for (raw) |byte| {
        switch (byte) {
            '\r', '\n' => continue,
            '=' => {
                padding += 1;
                if (padding > 2) return null;
            },
            else => {
                if (padding != 0 or std.mem.indexOfScalar(u8, alphabet, byte) == null) return null;
                normalized[count] = byte;
                count += 1;
            },
        }
    }
    if (count == 0 or (padding != 0 and (count + padding) % 4 != 0)) return null;
    const last = std.mem.indexOfScalar(u8, alphabet, normalized[count - 1]) orelse return null;
    switch (count % 4) {
        0 => {},
        2 => normalized[count - 1] = alphabet[last & 0x30],
        3 => normalized[count - 1] = alphabet[last & 0x3c],
        else => return null,
    }
    return deferred.TokenParsed.parse(scratch, normalized[0..count]) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
}

fn string(value: []const u8) Json {
    return .{ .string = value };
}

fn text(value: ?[]const u8) Json {
    return if (value) |item| string(item) else .null;
}

fn integer(value: ?i64) Json {
    return if (value) |item| .{ .integer = item } else .null;
}

fn dbError(err: anyerror) db.DatabaseError {
    inline for (@typeInfo(db.DatabaseError).error_set.error_names.?) |name| {
        const member = @field(db.DatabaseError, name);
        if (err == member) return member;
    }
    return error.InvalidStatement;
}
