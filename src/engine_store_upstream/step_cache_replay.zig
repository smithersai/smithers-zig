//! Native ActionPersistence cache lookup and owner-fenced hit settlement.
const std = @import("std");
const database = @import("../database.zig");
const crypto = @import("../crypto.zig");
const json = @import("../rpc/json.zig");
const cache = @import("../step_cache/model.zig");
const runs = @import("../run_store_upstream.zig");
const run_model = @import("../run_store_upstream/model.zig");
const journal = @import("../journal.zig");
const journal_model = @import("../journal/model.zig");
const check_scope = @import("../owned_flow_wait.zig");
const attempts = @import("action_attempt.zig");
const attempt_rows = @import("action_attempt_rows.zig");
const attempt_history = @import("action_history.zig");
const provenance = @import("provenance.zig");
const commit_cache = @import("step_cache_publish.zig");
const generation = @import("step_cache_publish_sql.zig").generation;
const barrier = @import("step_cache_fold_sql.zig");
const evidence = @import("step_cache_replay_evidence.zig");
const receipts = @import("step_cache_replay_history.zig");
const sql = @import("step_cache_replay_sql.zig");

const Allocator = std.mem.Allocator;
const Tx = database.Transaction;
const DbError = database.DatabaseError;
const JSON = std.json.Value;

pub const Error = commit_cache.Error || attempts.FactError || error{ InvalidReplayEvidence, CacheCorruptionDetected };
pub const Descriptor = evidence.Descriptor;
pub const CanonicalPath = evidence.CanonicalPath;
pub const Read = evidence.Read;
pub const Corruption = receipts.History.Corruption;
pub const Artifact = struct { path: []const u8, digest: [64]u8 };
pub const Materialization = union(enum) {
    restored,
    host,
    missing_artifact: Artifact,
    corrupt: Corruption,
};

pub const Host = struct {
    context: ?*anyopaque,
    /// Read snapshots are allocated in the supplied scratch arena. Null
    /// means the host could not measure these inputs at present.
    measure: *const fn (?*anyopaque, Allocator, std.Io, Descriptor) (Allocator.Error || std.Io.Cancelable)!?[]const Read,
    /// This trusted host service receives only pre-admitted output evidence.
    materialize: *const fn (?*anyopaque, Allocator, std.Io, Candidate) (Allocator.Error || std.Io.Cancelable)!Materialization,
    hydrate: ?*const fn (?*anyopaque, Allocator, std.Io, Candidate, Artifact) (Allocator.Error || std.Io.Cancelable)!bool = null,
};

pub const Candidate = struct {
    declaration: Descriptor,
    approved: evidence.Approved,
    recorded: cache.RecordedRef,
};

/// Optional annotations use the existing journal and execution transaction.
/// Host operations belong to Host, outside this writer.
pub const Facts = struct {
    context: ?*anyopaque = null,
    invoked: ?*const fn (?*anyopaque, *Tx, Allocator, attempts.Invocation) Error!void = null,
    step_settled: ?*const fn (?*anyopaque, *Tx, Allocator, attempts.Invocation, []const u8) Error!void = null,
    settled: ?*const fn (?*anyopaque, *Tx, Allocator, attempts.Invocation, []const u8) Error!void = null,
};

pub const Request = struct {
    fence: commit_cache.Fence,
    invocation: attempts.Invocation,
    source_id: []const u8,
    declaration: Descriptor,
    ttl_ms: ?u53 = null,
};

pub const Miss = union(enum) {
    disabled,
    absent,
    unavailable,
    expired,
    attempt_present,
    changed_head,
    unmeasurable,
    stale_read_set,
    host,
    quarantined,
    refused: evidence.Refusal,
};

pub const Hit = struct {
    allocator: Allocator,
    /// Exact, validated storage bytes for the existing action output decoder.
    result_json: []u8,
    recorded_by: cache.RecordedBy,

    pub fn deinit(hit: *Hit) void {
        hit.allocator.free(hit.result_json);
        hit.allocator.free(hit.recorded_by.run_id);
        hit.* = undefined;
    }
};

pub const Result = union(enum) { miss: Miss, hit: Hit };

pub const Store = struct {
    publisher: commit_cache.Publisher,
    host: Host,
    canonical_path: CanonicalPath = .ascii,
    facts: Facts = .{},
    corruption: enum { fail, tolerate } = .fail,
    max_history_events: usize = 16_384,
    max_history_bytes: usize = 64 * 1024 * 1024,

    /// Call under the dispatcher's per-attempt and workspace admission.
    /// Successful cache reuse owns a durable succeeded attempt before handing
    /// the result back to the caller. An existing local attempt retains
    /// execution precedence and can be replayed by the attempt dispatcher.
    pub fn lookup(store: Store, allocator: Allocator, request: Request) Error!Result {
        if (!valid(request)) return error.InvalidReplayEvidence;
        if (request.invocation.tier != .sealed or !evidence.validDescriptor(request.declaration, store.canonical_path)) return .{ .miss = .disabled };
        const key = request.invocation.key.encode() catch return error.InvalidReplayEvidence;
        const digest = try store.publisher.journal_services.digest.digest(&key);
        const cache_key = request.invocation.cache_key orelse digest;
        _ = crypto.parseDigest(&cache_key) catch return error.InvalidReplayEvidence;
        var owner: std.heap.ArenaAllocator = .init(allocator);
        defer owner.deinit();
        var op: Operation = .{
            .store = store,
            .request = request,
            .key = &cache_key,
            .address = .{ .run = request.fence.scope.execution, .digest = digest, .number = request.invocation.number },
            .arena = &owner,
        };
        try op.run(.inspect);
        if (try op.missed()) |reason| return .{ .miss = reason };
        const pending = op.selected orelse return error.InvalidTransaction;
        const candidate: Candidate = .{
            .declaration = request.declaration,
            .approved = op.approved orelse return error.InvalidTransaction,
            .recorded = ref(pending.row),
        };
        const io = store.publisher.journal_store.writer.io;
        const scratch = owner.allocator();
        const observed = try store.host.measure(store.host.context, scratch, io, request.declaration);
        if (observed == null or !evidence.validMeasurement(observed.?)) {
            try op.run(.unmeasurable);
            return .{ .miss = (try op.missed()) orelse return error.InvalidTransaction };
        }
        if (!evidence.readSetMatches(request.declaration.reads, observed.?)) {
            try op.run(.stale);
            return .{ .miss = (try op.missed()) orelse return error.InvalidTransaction };
        }
        try op.run(.invoke);
        if (try op.missed()) |reason| return .{ .miss = reason };

        var result = try store.host.materialize(store.host.context, scratch, io, candidate);
        if (result == .missing_artifact) {
            const missing = result.missing_artifact;
            if (!candidate.approved.names(missing.path, missing.digest)) return error.InvalidReplayEvidence;
            if (store.host.hydrate) |hydrate| {
                if (try hydrate(store.host.context, scratch, io, candidate, missing)) {
                    try op.run(.confirm);
                    if (try op.missed()) |reason| return .{ .miss = reason };
                    result = try store.host.materialize(store.host.context, scratch, io, candidate);
                    if (result == .missing_artifact and
                        !candidate.approved.names(result.missing_artifact.path, result.missing_artifact.digest)) return error.InvalidReplayEvidence;
                }
            }
        }
        switch (result) {
            .host, .missing_artifact => {
                try op.run(.host);
                return .{ .miss = (try op.missed()) orelse return error.InvalidTransaction };
            },
            .corrupt => |bad| {
                if (!candidate.approved.names(bad.path, bad.recorded_digest) or !validCorruption(bad)) return error.InvalidReplayEvidence;
                op.bad = bad;
                try op.run(.quarantine);
                return .{ .miss = (try op.missed()) orelse return error.InvalidTransaction };
            },
            .restored => {},
        }
        const result_json = try allocator.dupe(u8, pending.row.result_json);
        errdefer allocator.free(result_json);
        const recording_run = try allocator.dupe(u8, pending.row.recorded_by.run_id);
        errdefer allocator.free(recording_run);
        try op.run(.settle);
        if (try op.missed()) |reason| {
            allocator.free(result_json);
            allocator.free(recording_run);
            return .{ .miss = reason };
        }
        return .{ .hit = .{ .allocator = allocator, .result_json = result_json, .recorded_by = .{
            .run_id = recording_run,
            .event_seq = pending.row.recorded_by.event_seq,
        } } };
    }

    fn history(store: Store) receipts.History {
        return .{ .store = store.publisher.journal_store, .services = store.publisher.journal_services, .max_events = store.max_history_events, .max_bytes = store.max_history_bytes };
    }
};

const Phase = enum { inspect, unmeasurable, stale, invoke, confirm, host, quarantine, settle };
const Decision = union(enum) { proceed, miss: Miss, conflict, strict_corruption };

const Operation = struct {
    store: Store,
    request: Request,
    key: []const u8,
    address: attempt_history.Address,
    arena: *std.heap.ArenaAllocator,
    phase: Phase = .inspect,
    failure: ?Error = null,
    decision: ?Decision = null,
    selected: ?sql.Ready = null,
    approved: ?evidence.Approved = null,
    bad: ?Corruption = null,

    fn missed(op: *const Operation) Error!?Miss {
        return switch (op.decision orelse return error.InvalidTransaction) {
            .proceed => null,
            .miss => |reason| reason,
            .conflict => error.IdempotencyConflict,
            .strict_corruption => error.CacheCorruptionDetected,
        };
    }

    fn run(op: *Operation, phase: Phase) Error!void {
        op.phase = phase;
        const writer = op.store.publisher.journal_store.writer;
        writer.write(.{ .context = op, .run = transact }) catch |err| {
            if (err == error.InvalidStatement) if (op.failure) |failure| return failure;
            return err;
        };
    }

    fn transact(context: ?*anyopaque, tx: *Tx) DbError!void {
        const op: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        op.failure = null;
        op.decision = null;
        op.decision = op.apply(tx) catch |err| switch (err) {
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
            => |db_error| return db_error,
            else => |failure| {
                op.failure = failure;
                return error.InvalidStatement;
            },
        };
    }

    fn apply(op: *Operation, tx: *Tx) Error!Decision {
        try op.authorize(tx);
        if (op.phase == .inspect) {
            _ = op.arena.reset(.free_all);
            op.selected = null;
            op.approved = null;
            return op.inspect(tx, op.arena.allocator());
        }
        // Retryable SQL failures leave the outside host evidence intact.
        var arena: std.heap.ArenaAllocator = .init(op.arena.child_allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const selected = op.selected orelse return error.InvalidTransaction;
        const head = try sql.head(tx, scratch, op.key);
        if (head != .ready or !sql.Ready.eql(selected, head.ready)) return miss(.changed_head);
        if (try attempt_rows.get(tx, scratch, op.address, true) != null) return miss(.attempt_present);
        const current = ref(selected.row);
        const scope = op.request.fence.scope;
        const history = op.store.history();
        switch (op.phase) {
            .inspect => return error.InvalidTransaction,
            .unmeasurable => return miss(.unmeasurable),
            .stale => {
                try op.retire(tx, scratch, current, .stale_read_set);
                return miss(.stale_read_set);
            },
            .invoke => {
                if (op.store.facts.invoked) |invoke| try invoke(op.store.facts.context, tx, scratch, op.request.invocation);
            },
            .confirm => {},
            .host => {
                try history.failure(tx, scratch, scope, current, "host");
                return miss(.host);
            },
            .quarantine => {
                const bad = op.bad orelse return error.InvalidReplayEvidence;
                try op.retire(tx, scratch, current, .{ .replay_failed = .corruption });
                try history.corruption(tx, scratch, scope, current, bad, op.store.corruption == .fail);
                return if (op.store.corruption == .fail) .strict_corruption else miss(.quarantined);
            },
            .settle => {
                try history.hit(tx, scratch, scope, current);
                try op.recordAttempt(tx, scratch, selected.row.result_json);
            },
        }
        return .proceed;
    }

    fn authorize(op: *const Operation, tx: *Tx) Error!void {
        const owner = op.request.fence.scope;
        const consensus = op.store.publisher.consensus;
        if (!try owner.matches(tx) or !try consensus.vtable.guard(consensus.context, tx, owner.execution, owner.owner)) return error.FenceLost;
        try barrier.holdSnapshot(tx);
        if (try generation(tx, owner.execution) != op.request.fence.generation) return error.GenerationChanged;
    }

    fn inspect(op: *Operation, tx: *Tx, scratch: Allocator) Error!Decision {
        const history = op.store.history();
        const scope = op.request.fence.scope;
        if (op.request.ttl_ms == null and try history.age(tx, op.arena.child_allocator, scope, op.key, null, null) == .incompatible) return .conflict;
        const current = switch (try sql.head(tx, scratch, op.key)) {
            .absent => return miss(.absent),
            .unavailable => return miss(.unavailable),
            .ready => |ready| ready,
        };
        if (!try receipts.recordingMatches(scratch, current.recording_payload, op.key)) return miss(.unavailable);
        const reference = ref(current.row);
        const meta = parse(scratch, current.row.meta_json) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                try history.failure(tx, scratch, scope, reference, "invalid-meta");
                return miss(.{ .refused = .@"invalid-meta" });
            },
        };
        const candidate = try evidence.admit(scratch, op.request.declaration, op.store.canonical_path, meta);
        if (candidate == .refused) {
            try history.failure(tx, scratch, scope, reference, @tagName(candidate.refused));
            return miss(.{ .refused = candidate.refused });
        }
        _ = parse(scratch, current.row.result_json) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return miss(.unavailable),
        };
        if (op.request.ttl_ms) |ttl| {
            const stamp = try op.now(tx);
            const measured_age = stamp - @as(i64, @intCast(current.row.created_at_ms));
            const measured: receipts.Verdict = if (measured_age <= ttl) .admitted else .expired;
            const verdict = switch (try history.age(tx, op.arena.child_allocator, scope, op.key, reference, ttl)) {
                .absent => blk: {
                    try history.recordAge(tx, scratch, scope, reference, ttl, measured);
                    break :blk measured;
                },
                .verdict => |historical| historical,
                .incompatible => {
                    try history.failure(tx, scratch, scope, reference, "incompatible-age-history");
                    return .conflict;
                },
            };
            if (verdict == .expired) {
                try op.retire(tx, scratch, reference, .{ .expired = .{ .ttl_ms = ttl, .age_ms = @intCast(measured_age) } });
                return miss(.expired);
            }
        }
        if (try attempt_rows.get(tx, scratch, op.address, true) != null) return miss(.attempt_present);
        op.selected = current;
        op.approved = candidate.approved;
        return .proceed;
    }

    fn retire(op: *const Operation, tx: *Tx, scratch: Allocator, reference: cache.RecordedRef, reason: commit_cache.Retirement) Error!void {
        _ = try op.store.publisher.retireInTransaction(tx, scratch, .{ .fence = op.request.fence, .ref = reference, .reason = reason });
    }

    fn recordAttempt(op: *const Operation, tx: *Tx, scratch: Allocator, raw: []const u8) Error!void {
        const current = op.request.fence.scope.owner;
        const admitted_by = try provenance.object(scratch, &.{
            .{ "hostId", .{ .string = current.host_id } },
            .{ "pid", .{ .integer = @intCast(current.pid) } },
            .{ "nonce", .{ .string = current.nonce } },
        });
        var meta = try provenance.object(scratch, &.{
            .{ "tier", .{ .string = "sealed" } },
            .{ "keyed", .{ .bool = true } },
            .{ "admittedBy", admitted_by },
        });
        if (op.request.invocation.nondeterministic) try meta.object.put(scratch, "nondeterministic", .{ .bool = true });
        const encoded = try std.json.Stringify.valueAlloc(scratch, meta, .{});
        const stamp = try op.now(tx);
        if (!try attempt_rows.insert(tx, op.address, stamp, encoded)) return error.FenceLost;
        if (!try attempt_rows.finish(tx, op.address, .succeeded, stamp, raw, null, null)) return error.FenceLost;
        const history: attempt_history.Sink = .{
            .store = op.store.publisher.journal_store,
            .services = op.store.publisher.journal_services,
            .source = op.request.source_id,
        };
        const key: *const [64]u8 = op.key[0..64];
        const facts = op.store.facts;
        const committed = if (facts.step_settled != null or facts.settled != null) stored: {
            const outcome = try attempt_rows.get(tx, scratch, op.address, false) orelse return error.PersistedFactOutcomeMissing;
            if (!equal(outcome.state, "succeeded")) return error.PersistedFactOutcomeMissing;
            break :stored outcome.success orelse return error.PersistedFactOutcomeMissing;
        } else raw;
        if (facts.step_settled) |step| try step(facts.context, tx, scratch, op.request.invocation, committed);
        try history.append(tx, scratch, current, op.address, .sealed, key.*, .{ .finished = .succeeded });
        if (facts.settled) |settled| try settled(facts.context, tx, scratch, op.request.invocation, committed);
    }

    fn now(op: *const Operation, tx: *Tx) Error!i64 {
        const clock = op.store.publisher.clock;
        const stamp = clock.now_ms(clock.context, tx.writer.io) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |failure| return failure,
            else => return error.InvalidReplayEvidence,
        };
        if (!run_model.validTime(stamp)) return error.InvalidReplayEvidence;
        return stamp;
    }
};

fn valid(request: Request) bool {
    const scope = request.fence.scope;
    const invocation = request.invocation;
    _ = journal_model.identifierLength(request.source_id) catch return false;
    return !journal.isCompanionRunId(scope.execution) and run_model.identifier(scope.execution) and
        check_scope.validAddressPart(scope.flow, 16 * 1024) and run_model.validOwner(scope.owner) and scope.owner.pid != 0 and
        equal(scope.execution, invocation.run) and equal(scope.flow, invocation.flow);
}

fn validCorruption(bad: Corruption) bool {
    return switch (bad.measured_digest) {
        .invalid_base64 => true,
        .sha256 => |measured| blk: {
            _ = crypto.parseDigest(&measured) catch break :blk false;
            break :blk !equal(&measured, &bad.recorded_digest);
        },
    };
}

fn parse(scratch: Allocator, raw: []const u8) Error!JSON {
    json.preflight(scratch, raw, .{
        .max_frame = cache.maximum_json_bytes,
        .max_depth = cache.maximum_json_depth,
        .max_tokens = cache.maximum_json_nodes * 4 + 1,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.DecodeFailed,
    };
    const parsed = std.json.parseFromSliceLeaky(JSON, scratch, raw, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.DecodeFailed,
    };
    try cache.validateJson(scratch, parsed);
    return parsed;
}

fn ref(row: cache.Record) cache.RecordedRef {
    return .{ .key_digest = row.key_digest, .recorded_by = row.recorded_by };
}

fn miss(reason: Miss) Decision {
    return .{ .miss = reason };
}

fn equal(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
