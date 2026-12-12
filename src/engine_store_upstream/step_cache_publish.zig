//! Owner-fenced publication and retirement over the pinned step-cache schema.
const std = @import("std");
const canonical = @import("../canonical.zig");
const cache = @import("../step_cache/model.zig");
const database = @import("../database.zig");
const journal = @import("../journal/model.zig");
const journal_public = @import("../journal.zig");
const native_journal = @import("../journal_upstream_store.zig");
const crypto = @import("../crypto.zig");
const keys = @import("../keys.zig");
const runs = @import("../run_store_upstream.zig");
const run_model = @import("../run_store_upstream/model.zig");
const scope_model = @import("../owned_flow_wait.zig");
const action = @import("action_attempt.zig");
const rows = @import("action_attempt_rows.zig");
const history = @import("action_history.zig");
const fold = @import("step_cache_fold.zig");
const barrier = @import("step_cache_fold_sql.zig");
const provenance = @import("provenance.zig");
const sql = @import("step_cache_publish_sql.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Tx = database.Transaction;
const DbError = database.DatabaseError;

pub const Error = native_journal.TransactionError || cache.CacheStoreError || keys.KeyDerivationError || error{
    PublicationRefused,
    GenerationChanged,
    AttemptChanged,
    CacheLeaseBusy,
};

pub const Scope = scope_model.Scope;
pub const Fence = struct { scope: Scope, generation: u53 };

/// The trusted boundary adapter attests the exact hard declaration, declared
/// reads and independently durable local outputs for this recorded attempt.
/// Any artifact I/O belongs here, before opening the publication transaction.
pub const ArtifactEvidence = struct {
    context: ?*anyopaque,
    verify: *const fn (?*anyopaque, Allocator, std.Io, Candidate) (Allocator.Error || std.Io.Cancelable)!bool,
};

pub const Candidate = struct {
    invocation: action.Invocation,
    key_digest: []const u8,
    generation: u53,
    raw_result_json: []const u8,
    raw_meta_json: []const u8,
    finished_at_ms: u64,
};

pub const RecordRequest = struct {
    fence: Fence,
    invocation: action.Invocation,
    key_digest: []const u8,
    source_id: []const u8,
    artifacts: ArtifactEvidence,
    /// An optional caller-supplied observation of the existing permit owner.
    recover: ?runs.Evidence = null,
};

pub const Published = struct {
    outcome: cache.PutResult,
    /// The canonical sequence of this attempt to record, even on conflict.
    recorded_event_seq: journal.Seq,
};

pub const Retirement = union(enum) {
    expired: struct { ttl_ms: u53, age_ms: i54 },
    stale_read_set,
    replay_failed: enum { host, corruption },
};

pub const RetireRequest = struct {
    fence: Fence,
    ref: cache.RecordedRef,
    /// The caller has adjudicated expiry, measured reads or replay failure.
    reason: Retirement,
    recover: ?runs.Evidence = null,
};

pub const Retired = struct { event_seq: journal.Seq, evicted: bool };

pub const Publisher = struct {
    journal_store: native_journal.Store,
    journal_services: native_journal.AppendServices,
    consensus: runs.Consensus,
    /// This clock feeds explicit resource lease transitions.
    clock: runs.Clock,

    /// Capture before beginning the host operation that yields cache evidence.
    /// The fence borrows the scope strings. The database must have the
    /// pinned cache tables and native journal-generation tables installed.
    pub fn capture(store: Publisher, scope: Scope) Error!Fence {
        try validateScope(scope);
        var op: Capture = .{ .store = store, .scope = scope };
        try store.run(null, &op, Capture.read);
        return .{ .scope = scope, .generation = op.result orelse return error.InvalidTransaction };
    }

    pub fn publish(store: Publisher, allocator: Allocator, request: RecordRequest) Error!Published {
        try validateScope(request.fence.scope);
        try cache.validateKey(request.key_digest);
        _ = try journal.identifierLength(request.source_id);
        const inv = request.invocation;
        const scope = request.fence.scope;
        if (inv.tier != .sealed or !equal(inv.run, scope.execution) or !equal(inv.flow, scope.flow)) return error.PublicationRefused;
        const key = inv.key.encode() catch return error.PublicationRefused;
        const address: history.Address = .{
            .run = scope.execution,
            .digest = try store.journal_services.digest.digest(&key),
            .number = inv.number,
        };
        const cache_digest = inv.cache_key orelse address.digest;
        _ = crypto.parseDigest(&cache_digest) catch return error.PublicationRefused;
        if (!equal(&cache_digest, request.key_digest)) return error.PublicationRefused;
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        var observation: Observation = .{ .store = store, .fence = request.fence, .address = address, .allocator = scratch };
        try store.run(null, &observation, Observation.read);
        const observed = observation.result orelse return error.PublicationRefused;
        const success = try succeeded(observed);
        var result = try parse(scratch, success);
        defer result.deinit();
        var meta = try parse(scratch, observed.meta);
        defer meta.deinit();
        try validateAdmission(meta.value, request.invocation.nondeterministic);
        const finished: u64 = @intCast(observed.finished orelse return error.PublicationRefused);
        const generation_key = try deriveGeneration(scratch, store.journal_services.digest, meta.value, result.value);
        const pending: cache.Record = try .prepare(scratch, .{
            .key_digest = request.key_digest,
            .result = result.value,
            .meta = meta.value,
            .created_at_ms = finished,
            .recorded_by = .{ .run_id = scope.execution, .event_seq = 0 },
        });
        const proved = try request.artifacts.verify(request.artifacts.context, allocator, store.journal_store.writer.io, .{
            .invocation = request.invocation,
            .key_digest = pending.key_digest,
            .generation = request.fence.generation,
            .raw_result_json = success,
            .raw_meta_json = observed.meta,
            .finished_at_ms = finished,
        });
        if (!proved) return error.PublicationRefused;
        var op: Publication = .{
            .store = store,
            .request = request,
            .address = address,
            .pending = pending,
            .observed = observed,
            .generation_key = generation_key,
            .allocator = allocator,
        };
        try store.run(null, &op, Publication.write);
        return op.result orelse error.InvalidTransaction;
    }

    pub fn retire(store: Publisher, allocator: Allocator, request: RetireRequest) Error!Retired {
        return store.retireScoped(null, allocator, request);
    }

    /// The outer owner must commit before treating the eviction as durable.
    pub fn retireInTransaction(store: Publisher, tx: *Tx, allocator: Allocator, request: RetireRequest) Error!Retired {
        return store.retireScoped(tx, allocator, request);
    }

    fn retireScoped(store: Publisher, tx: ?*Tx, allocator: Allocator, request: RetireRequest) Error!Retired {
        try validateScope(request.fence.scope);
        try cache.validateKey(request.ref.key_digest);
        try cache.validateRecordedBy(request.ref.recorded_by);
        if (request.reason == .expired and request.reason.expired.age_ms == std.math.minInt(i54)) return error.InvalidCache;
        var op: Retire = .{ .store = store, .request = request, .allocator = allocator };
        try store.run(tx, &op, Retire.write);
        return op.result orelse error.InvalidTransaction;
    }

    fn authorize(store: Publisher, tx: *Tx, scope: Scope) Error!void {
        if (!try scope.matches(tx) or !try store.consensus.vtable.guard(store.consensus.context, tx, scope.execution, scope.owner)) return error.FenceLost;
    }

    fn verifyGeneration(tx: *Tx, fence: Fence) Error!void {
        if (try sql.generation(tx, fence.scope.execution) != fence.generation) return error.GenerationChanged;
    }

    fn run(store: Publisher, scope: ?*Tx, op: anytype, comptime apply: anytype) Error!void {
        const writer = store.journal_store.writer;
        if (writer.client.read_only) return error.InvalidTransaction;
        const Wrapper = struct {
            fn body(context: ?*anyopaque, tx: *Tx) DbError!void {
                const self: @TypeOf(op) = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
                self.refusal = null;
                apply(self, tx) catch |err| switch (err) {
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
                    => |failure| return failure,
                    else => |refusal| {
                        self.refusal = refusal;
                        return error.InvalidStatement;
                    },
                };
            }
        };
        const body: database.Body = .{ .context = op, .run = Wrapper.body };
        const done = if (scope) |tx| blk: {
            if (tx.writer != writer or tx.poisoned) return error.InvalidTransaction;
            break :blk tx.savepoint(body);
        } else writer.write(body);
        done catch |err| {
            if (err == error.InvalidStatement) if (op.refusal) |refusal| return refusal;
            return err;
        };
    }
};

const Capture = struct {
    store: Publisher,
    scope: Scope,
    result: ?u53 = null,
    refusal: ?Error = null,

    fn read(op: *Capture, tx: *Tx) Error!void {
        try op.store.authorize(tx, op.scope);
        op.result = try sql.generation(tx, op.scope.execution);
    }
};

const Observation = struct {
    store: Publisher,
    fence: Fence,
    address: history.Address,
    allocator: Allocator,
    result: ?rows.Row = null,
    refusal: ?Error = null,

    fn read(op: *Observation, tx: *Tx) Error!void {
        try op.store.authorize(tx, op.fence.scope);
        try Publisher.verifyGeneration(tx, op.fence);
        op.result = try rows.get(tx, op.allocator, op.address, false);
    }
};

const Publication = struct {
    store: Publisher,
    request: RecordRequest,
    address: history.Address,
    pending: cache.Record,
    observed: rows.Row,
    generation_key: [keys.KeyV1.prefix.len + 64]u8,
    allocator: Allocator,
    result: ?Published = null,
    refusal: ?Error = null,

    fn write(op: *Publication, tx: *Tx) Error!void {
        var arena: std.heap.ArenaAllocator = .init(op.allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const store = op.store;
        const request = op.request;
        const owner = request.fence.scope.owner;
        try store.authorize(tx, request.fence.scope);
        try barrier.holdSnapshot(tx);
        try Publisher.verifyGeneration(tx, request.fence);
        const current = (try rows.get(tx, scratch, op.address, true)) orelse return error.AttemptChanged;
        if (!sameCompletion(current, op.observed)) return error.AttemptChanged;
        const permit = try Permit.acquire(store, tx, scratch, request.fence.scope, op.pending.key_digest, request.recover);
        const source = try std.fmt.allocPrint(scratch, "{s}:cache:{s}:recorded:{s}", .{ request.source_id, op.pending.key_digest, &op.generation_key });
        const receipt = try store.journal_store.appendInTransaction(tx, scratch, .{
            .run_id = op.pending.recorded_by.run_id,
            .source_id = source,
            .source_seq = 0,
            .event_type = fold.event_type,
            .payload = try provenance.object(scratch, &.{ .{ "keyDigest", string(op.pending.key_digest) }, .{ "action", string("recorded") } }),
            .meta = try metadata(scratch, op.pending.recorded_by.run_id, op.pending.key_digest),
        }, .{ .owned = owner }, store.journal_services);
        var row = op.pending;
        row.recorded_by.event_seq = receiptSeq(receipt);
        const outcome = try sql.put(tx, row);
        if (outcome == .inserted) _ = try emitRef(store, tx, scratch, request.fence.scope, .{
            .key_digest = row.key_digest,
            .recorded_by = row.recorded_by,
        }, .admitted);
        try permit.release(store, tx);
        op.result = .{ .outcome = outcome, .recorded_event_seq = row.recorded_by.event_seq };
    }
};

const Retire = struct {
    store: Publisher,
    request: RetireRequest,
    allocator: Allocator,
    result: ?Retired = null,
    refusal: ?Error = null,

    fn write(op: *Retire, tx: *Tx) Error!void {
        var arena: std.heap.ArenaAllocator = .init(op.allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const request = op.request;
        const store = op.store;
        try store.authorize(tx, request.fence.scope);
        try barrier.holdSnapshot(tx);
        try Publisher.verifyGeneration(tx, request.fence);
        const permit = try Permit.acquire(store, tx, scratch, request.fence.scope, request.ref.key_digest, request.recover);
        const seq = try emitRef(store, tx, scratch, request.fence.scope, request.ref, .{ .retire = request.reason });
        const evicted = if (request.reason == .replay_failed and request.reason.replay_failed == .host)
            false
        else
            try sql.evict(tx, request.ref);
        try permit.release(store, tx);
        op.result = .{ .event_seq = seq, .evicted = evicted };
    }
};

const Permit = struct {
    key: []const u8,
    owner: runs.OwnerId,

    fn acquire(store: Publisher, tx: *Tx, scratch: Allocator, scope: Scope, key: []const u8, evidence: ?runs.Evidence) Error!Permit {
        const resource = try std.fmt.allocPrint(scratch, "engine-cache:{s}", .{key});
        const nonce = try std.fmt.allocPrint(scratch, "{s}:{s}", .{ scope.owner.nonce, scope.execution });
        var owner = scope.owner;
        owner.nonce = nonce;
        if (!run_model.identifier(resource) or !run_model.validOwner(owner)) return error.PublicationRefused;
        const now = store.clock.now_ms(store.clock.context, tx.writer.io) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |failure| return failure,
            else => return error.PublicationRefused,
        };
        if (!run_model.validTime(now)) return error.PublicationRefused;
        const consensus = store.consensus;
        var grant = try consensus.vtable.claim(consensus.context, tx, resource, owner, now);
        if (grant == .rejected and grant.rejected == .owner_held) {
            if (evidence) |checked| grant = try consensus.vtable.steal(consensus.context, tx, resource, owner, now, checked);
        }
        if (grant != .claimed) return error.CacheLeaseBusy;
        if (!try consensus.vtable.activate(consensus.context, tx, resource, owner, grant.claimed, now)) return error.CacheLeaseBusy;
        return .{ .key = resource, .owner = owner };
    }

    fn release(permit: Permit, store: Publisher, tx: *Tx) DbError!void {
        const consensus = store.consensus;
        try consensus.vtable.release(consensus.context, tx, permit.key, permit.owner, null);
    }
};

const RefEvent = union(enum) { admitted, retire: Retirement };

fn emitRef(store: Publisher, tx: *Tx, scratch: Allocator, scope: Scope, ref: cache.RecordedRef, event: RefEvent) Error!u53 {
    const action_name = switch (event) {
        .admitted => "admitted",
        .retire => |reason| @tagName(reason),
    };
    const source = try std.fmt.allocPrint(scratch, "cache:{s}:{s}:{s}:{d}", .{ ref.key_digest, action_name, ref.recorded_by.run_id, ref.recorded_by.event_seq });
    var payload = try provenance.object(scratch, &.{
        .{ "keyDigest", string(ref.key_digest) },
        .{ "action", string(action_name) },
        .{ "recordedRunId", string(ref.recorded_by.run_id) },
        .{ "recordedEventSeq", .{ .integer = @intCast(ref.recorded_by.event_seq) } },
    });
    if (event == .retire) switch (event.retire) {
        .expired => |expired| {
            try payload.object.put(scratch, "ttlMs", .{ .integer = expired.ttl_ms });
            try payload.object.put(scratch, "ageMs", .{ .integer = expired.age_ms });
        },
        .replay_failed => |reason| try payload.object.put(scratch, "reason", string(@tagName(reason))),
        .stale_read_set => {},
    };
    const receipt = store.journal_store.appendInTransaction(tx, scratch, .{
        .run_id = scope.execution,
        .source_id = source,
        .source_seq = 0,
        .event_type = fold.event_type,
        .payload = payload,
        .meta = try metadata(scratch, scope.execution, null),
    }, .{ .owned = scope.owner }, store.journal_services) catch |err| {
        if (err != error.IdempotencyConflict or event != .retire) return err;
        return (try sql.sameSlot(tx, scratch, scope.execution, source, fold.event_type, action_name, ref, store.journal_store.max_entry_bytes)) orelse err;
    };
    return receiptSeq(receipt);
}

fn metadata(allocator: Allocator, run: []const u8, key: ?[]const u8) Allocator.Error!Json {
    var value = try provenance.object(allocator, &.{.{ "lineageId", string(try provenance.journalLineage(allocator, run)) }});
    if (key) |cache_key| try value.object.put(allocator, "cacheKey", string(cache_key));
    return value;
}

fn receiptSeq(receipt: native_journal.StagedReceipt) u53 {
    const seq = switch (receipt) {
        .accepted, .duplicate => |saved| saved.seq,
    };
    // The journal validates the receipt against its safe-integer bound.
    return @intCast(seq);
}

fn validateScope(scope: Scope) Error!void {
    if (!run_model.identifier(scope.execution) or journal_public.isCompanionRunId(scope.execution) or
        !scope_model.validAddressPart(scope.flow, 16 * 1024) or
        !run_model.validOwner(scope.owner) or scope.owner.pid == 0) return error.PublicationRefused;
}

fn validateAdmission(meta: Json, nondeterministic: bool) Error!void {
    if (meta != .object) return error.PublicationRefused;
    const fields = meta.object;
    const tier = fields.get("tier") orelse return error.PublicationRefused;
    if (tier != .string or !equal(tier.string, "sealed") or !truth(fields.get("keyed")) or
        !truth(fields.get("readSetVerified")) or fields.contains("boundaryQuarantined") or fields.contains("hardViolation")) return error.PublicationRefused;
    if (fields.contains("nondeterministic") != nondeterministic or (nondeterministic and !truth(fields.get("nondeterministic")))) return error.PublicationRefused;
    const boundary = fields.get("boundary") orelse return error.PublicationRefused;
    if (boundary != .object or boundary.object.contains("deviation") or
        !truth(boundary.object.get("wholeTreeWritesVerified")) or
        !truth(boundary.object.get("hermeticReadsVerified"))) return error.PublicationRefused;
}

fn truth(value: ?Json) bool {
    const field = value orelse return false;
    return field == .bool and field.bool;
}

fn succeeded(row: rows.Row) Error![]const u8 {
    const finished = row.finished orelse return error.PublicationRefused;
    if (!equal(row.state, "succeeded") or row.failure != null or !run_model.validTime(finished)) return error.PublicationRefused;
    return row.success orelse error.PublicationRefused;
}

fn sameCompletion(left: rows.Row, right: rows.Row) bool {
    const before = right.success orelse return false;
    const now = succeeded(left) catch return false;
    return left.started == right.started and left.finished == right.finished and equal(left.meta, right.meta) and equal(now, before);
}

fn parse(allocator: Allocator, raw: []const u8) Error!std.json.Parsed(Json) {
    return canonical.parseLegacyDocument(allocator, raw, .{ .max_bytes = cache.maximum_json_bytes }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.DecodeFailed,
    };
}

pub fn deriveGeneration(allocator: Allocator, digest: crypto.Digest, meta: Json, result: Json) Error![keys.KeyV1.prefix.len + 64]u8 {
    var material = try provenance.object(allocator, &.{ .{ "kind", string("cache-generation") }, .{ "meta", meta }, .{ "result", result } });
    defer material.object.deinit(allocator);
    return (try keys.deriveKey(allocator, digest, material)).text();
}

fn string(raw: []const u8) Json {
    return .{ .string = raw };
}

fn equal(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
