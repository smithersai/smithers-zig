//! Owner-fenced persistence for stop-merge generations and their source observations.
const std = @import("std");
const capability = @import("../capability.zig");
const crypto = @import("../crypto.zig");
const db = @import("../database.zig");
const dispatch = @import("../engine_plan_dispatch.zig");
const keys = @import("../keys.zig");
const plan = @import("../plan.zig");
const plan_store = @import("../plan_store.zig");
const runs = @import("../run_store_upstream.zig");
const graph = @import("plan_merge_graph.zig");
const inputs = @import("plan_inputs.zig");
const merge = @import("plan_merge_store.zig");
const observations = @import("plan_observations.zig");
const journal = @import("plan_merge_commit_journal.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Error = observations.Error || graph.Error || merge.Error || plan_store.PlanStoreError ||
    db.DatabaseError || journal.Error || error{PlanChanged};
pub const testing = @import("plan_merge_commit_conformance.zig");
pub const Journal = journal.Journal;

pub const Identity = struct {
    run_id: []const u8,
    plan_id: []const u8,
    base_digest: keys.StoredKey,
    environment: keys.StoredKey,
    owner: runs.OwnerId,
    source_id: []const u8 = "",

    fn address(identity: Identity, base: []const u8, environment: []const u8) merge.Identity {
        return .{
            .run_id = identity.run_id,
            .plan_id = identity.plan_id,
            .base_digest = base,
            .environment_digest = environment,
        };
    }

    fn input(identity: Identity, base: []const u8, environment: []const u8, generation: u32) inputs.Address {
        return .{
            .run_id = identity.run_id,
            .plan_id = identity.plan_id,
            .base_digest = base,
            .environment_digest = environment,
            .generation = generation,
        };
    }

    fn admission(identity: Identity, candidate: plan.Plan, authority: ?*const capability.CapabilitySet) observations.Admission {
        return .{
            .run_id = identity.run_id,
            .owner = identity.owner,
            .candidate = candidate,
            .environment = identity.environment,
            .authority = authority,
        };
    }
};

/// One coordinator owns the adapter and performs observation and graph
/// publication synchronously. Admit dispatched reads into the request arena
/// before sharing them with worker tasks.
pub const Adapter = struct {
    writer: *db.DurableWriter,
    digest: crypto.Digest,
    host: observations.Host,
    clock: runs.Clock,
    journal: ?journal.Journal = null,
    world: ?observations.World = null,

    pub fn deinit(adapter: *Adapter) void {
        if (adapter.world) |*world| world.deinit();
        adapter.world = null;
    }

    /// The allocator is the caller's run arena and owns all decision strings.
    pub fn list(adapter: *Adapter, arena: Allocator, identity: Identity) Error![]const merge.Decision {
        var recorded = try adapter.decisions(arena, identity);
        defer recorded.deinit();
        const copied = try arena.alloc(merge.Decision, recorded.value.len);
        for (recorded.value, copied) |source, *target| {
            target.* = .{
                .intent = try copyIntent(arena, source.intent),
                .completion = if (source.completion) |completion| try copyCompletion(arena, completion) else null,
            };
        }
        return copied;
    }

    /// Open an exact recovered plan. The initial generation can be installed
    /// here, while grown candidates must correspond to the durable SQL head.
    pub fn open(adapter: *Adapter, allocator: Allocator, io: Io, identity: Identity, candidate: plan.Plan, authority: ?*const capability.CapabilitySet) Error!void {
        try validateIdentity(identity, candidate);
        var recorded = try adapter.decisions(allocator, identity);
        defer recorded.deinit();
        var verified = try graph.recover(allocator, adapter.digest, candidate, recorded.value);
        defer verified.deinit();
        if (!samePlan(candidate, verified)) return error.PlanChanged;
        if (try adapter.plans().get(allocator, candidate.plan_id)) |stored| {
            var persisted = stored;
            defer persisted.deinit();
            if (!samePlan(verified, persisted)) return error.PlanChanged;
        } else {
            if (verified.generation != 0) return error.CorruptState;
            const time = adapter.clock.now_ms(adapter.clock.context, io) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                else => return error.PersistenceFailed,
            };
            if (time < 0) return error.InvalidInput;
            var request: Record = .{ .adapter = adapter, .allocator = allocator, .identity = identity, .candidate = verified, .time = @intCast(time) };
            adapter.writer.write(.{ .context = &request, .run = Record.transact }) catch |err| return transactionError(err, request.refusal);
            try adapter.checkHead(allocator, verified);
        }

        var completed: std.ArrayList(u53) = .empty;
        defer completed.deinit(allocator);
        for (recorded.value) |decision| if (decision.completion) |receipt| {
            try completed.append(allocator, receipt.generation);
        };
        const reopened = try observations.World.restore(
            allocator,
            io,
            adapter.digest,
            adapter.inputStore(),
            identity.admission(verified, authority),
            adapter.host,
            .{ .admit = completed.items },
        );
        adapter.replace(reopened);
    }

    /// Commit the first admitted cohort and return an arena-owned copy.
    pub fn intend(adapter: *Adapter, arena: Allocator, io: Io, identity: Identity, intent: merge.Intent) Error!merge.Intent {
        try io.checkCancel();
        const world = try adapter.worldFor(identity);
        _ = try graph.validateIntent(arena, world.compiled, intent);
        const base = identity.base_digest.text();
        const environment = identity.environment.text();
        var recorded = try adapter.mergeStore().intend(arena, null, identity.address(&base, &environment), identity.owner, intent);
        defer recorded.deinit();
        _ = try graph.validateIntent(arena, world.compiled, recorded.value);
        return copyIntent(arena, recorded.value);
    }

    pub fn commit(
        adapter: *Adapter,
        allocator: Allocator,
        io: Io,
        identity: Identity,
        current: plan.Plan,
        intent: merge.Intent,
        prepared: graph.Prepared,
        authority: ?*const capability.CapabilitySet,
    ) Error!void {
        try validateIdentity(identity, current);
        const world = try adapter.worldFor(identity);
        var recorded = try adapter.decisions(allocator, identity);
        defer recorded.deinit();
        const decision = find(recorded.value, intent.nodeId) orelse return error.CorruptState;
        if (!sameIntent(decision.intent, intent)) return error.IncompatibleState;
        var grown = try graph.recover(allocator, adapter.digest, current, &.{.{
            .intent = decision.intent,
            .completion = prepared.completion,
        }});
        defer grown.deinit();
        if (grown.generation != current.generation + 1 or !samePlan(grown, prepared.grown)) return error.PlanChanged;

        if (decision.completion) |existing| {
            if (!existing.eql(prepared.completion)) return error.IncompatibleState;
            if (!samePlan(world.compiled, current) and !samePlan(world.compiled, grown)) return error.PlanChanged;
        } else {
            if (!samePlan(world.compiled, current)) return error.PlanChanged;
            var staged_world = try world.stage(allocator, adapter.digest, identity.admission(grown, authority));
            defer staged_world.deinit();
            var scratch: std.heap.ArenaAllocator = .init(allocator);
            defer scratch.deinit();
            const arena = scratch.allocator();
            const base = identity.base_digest.text();
            const environment = identity.environment.text();
            const address = identity.input(&base, &environment, grown.generation);
            var previous = try adapter.inputStore().get(allocator, null, address, identity.owner);
            defer if (previous) |*snapshot| snapshot.deinit();
            const proposed = if (previous) |snapshot| snapshot.snapshot else try staged_world.captureNewest(arena, io, authority);
            try staged_world.validateNewest(allocator, io, proposed);
            const event = if (adapter.journal) |events| try events.prepareAppend(arena, identity.run_id, identity.source_id, identity.owner, grown) else null;
            var request: Complete = .{
                .adapter = adapter,
                .allocator = allocator,
                .identity = identity,
                .address = address,
                .world = &staged_world,
                .snapshot = proposed,
                .intent = decision.intent,
                .receipt = prepared.completion,
                .event = event,
            };
            adapter.writer.write(.{ .context = &request, .run = Complete.transact }) catch |err| return transactionError(err, request.refusal);
        }

        // Reopen the committed world while the old one is still in service.
        // A canceled or failed reopen can be retried from the durable receipt.
        try adapter.checkHead(allocator, grown);
        const reopened = try observations.World.restore(
            allocator,
            io,
            adapter.digest,
            adapter.inputStore(),
            identity.admission(grown, authority),
            adapter.host,
            .committed,
        );
        adapter.replace(reopened);
    }

    pub fn measurements(adapter: *Adapter) dispatch.MeasuredReads {
        return .{ .context = adapter, .measure = measure };
    }

    fn measure(context: ?*anyopaque, arena: Allocator, io: Io, request: dispatch.BoundaryRequest) dispatch.SchedulerError![]const plan.dispatch_identity.Hermetic.Read {
        const adapter: *Adapter = @ptrCast(@alignCast(context orelse return error.InvalidBoundary));
        const world = if (adapter.world) |*present| present else return error.InvalidBoundary;
        const boundary = world.measurements();
        return boundary.measure(boundary.context, arena, io, request);
    }

    fn worldFor(adapter: *Adapter, identity: Identity) Error!*observations.World {
        const world = if (adapter.world) |*value| value else return error.InvalidInput;
        try validateIdentity(identity, world.compiled);
        if (!same(world.run_id, identity.run_id) or !same(&world.environment.hash, &identity.environment.hash)) return error.IncompatibleState;
        return world;
    }

    fn replace(adapter: *Adapter, next: observations.World) void {
        adapter.deinit();
        adapter.world = next;
    }

    fn plans(adapter: *Adapter) plan_store.sql.Store {
        return .{ .writer = adapter.writer, .digest = adapter.digest };
    }

    fn inputStore(adapter: *Adapter) inputs.Store {
        return .{ .writer = adapter.writer, .digest = adapter.digest };
    }

    fn mergeStore(adapter: *Adapter) merge.Store {
        return .{ .writer = adapter.writer, .digest = adapter.digest };
    }

    fn decisions(adapter: *Adapter, allocator: Allocator, identity: Identity) Error!merge.Owned([]const merge.Decision) {
        const base = identity.base_digest.text();
        const environment = identity.environment.text();
        return adapter.mergeStore().list(allocator, null, identity.address(&base, &environment), identity.owner);
    }

    fn checkHead(adapter: *Adapter, allocator: Allocator, expected: plan.Plan) Error!void {
        var stored = (try adapter.plans().get(allocator, expected.plan_id)) orelse return error.CorruptState;
        defer stored.deinit();
        if (!samePlan(stored, expected)) return error.PlanChanged;
    }
};

const Record = struct {
    adapter: *Adapter,
    allocator: Allocator,
    identity: Identity,
    candidate: plan.Plan,
    time: u64,
    refusal: ?Error = null,

    fn transact(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const request: *Record = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        request.refusal = null;
        request.apply(tx) catch |err| return refuse(&request.refusal, err);
    }

    fn apply(request: *Record, tx: *db.Transaction) Error!void {
        if (!try inputs.lockRunningOwner(tx, request.identity.run_id, request.identity.owner)) return error.FenceLost;
        const result = try request.adapter.plans().recordInTransaction(request.allocator, tx, request.candidate, request.time);
        if (result == .conflict) return error.PlanChanged;
        if (result == .recorded) if (request.adapter.journal) |events| {
            try events.recordBase(tx, request.allocator, request.identity.run_id, request.identity.source_id, request.identity.owner, request.candidate);
        };
    }
};

const Complete = struct {
    adapter: *Adapter,
    allocator: Allocator,
    identity: Identity,
    address: inputs.Address,
    world: *observations.World,
    snapshot: inputs.Snapshot,
    intent: merge.Intent,
    receipt: merge.Completion,
    event: ?journal.Prepared,
    refusal: ?Error = null,

    fn transact(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const request: *Complete = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        request.refusal = null;
        request.apply(tx) catch |err| return refuse(&request.refusal, err);
    }

    fn apply(request: *Complete, tx: *db.Transaction) Error!void {
        const adapter = request.adapter;
        const owner = request.identity.owner;
        var recorded = try adapter.inputStore().recordInTransaction(request.allocator, tx, request.address, owner, request.snapshot);
        defer recorded.deinit();
        try request.world.validateNewest(request.allocator, tx.writer.io, recorded.snapshot);
        try adapter.plans().appendInTransaction(request.allocator, tx, request.world.compiled);
        if (request.event) |event| try adapter.journal.?.append(tx, request.allocator, owner, event);
        const scope = request.identity.address(request.address.base_digest, request.address.environment_digest);
        var receipt = try adapter.mergeStore().complete(request.allocator, tx, scope, owner, request.intent.nodeId, request.receipt);
        defer receipt.deinit();
        if (!receipt.value.eql(request.receipt)) return error.CorruptState;
    }
};

fn refuse(slot: *?Error, err: Error) db.DatabaseError {
    return switch (err) {
        error.OutOfMemory, error.Canceled, error.Busy => |specific| specific,
        else => {
            slot.* = err;
            return error.InvalidStatement;
        },
    };
}

fn transactionError(err: db.DatabaseError, refusal: ?Error) Error {
    return if (err == error.InvalidStatement) refusal orelse err else err;
}

fn validateIdentity(identity: Identity, candidate: plan.Plan) Error!void {
    if (!same(candidate.plan_id, identity.plan_id) or !same(&candidate.base_digest.hash, &identity.base_digest.hash)) return error.IncompatibleState;
}

fn samePlan(left: plan.Plan, right: plan.Plan) bool {
    return same(left.plan_id, right.plan_id) and same(left.flow, right.flow) and
        same(&left.digest.hash, &right.digest.hash) and same(&left.base_digest.hash, &right.base_digest.hash) and
        left.generation == right.generation and left.nodes.len == right.nodes.len;
}

fn find(decisions: []const merge.Decision, node: []const u8) ?merge.Decision {
    for (decisions) |decision| {
        if (same(decision.intent.nodeId, node)) return decision;
    }
    return null;
}

fn sameIntent(left: merge.Intent, right: merge.Intent) bool {
    if (left.version != right.version or left.attempts != right.attempts or left.rebases != right.rebases or
        !same(left.nodeId, right.nodeId) or !same(left.nodeKey, right.nodeKey) or !same(left.dispatchKey, right.dispatchKey) or
        left.peers.len != right.peers.len) return false;
    for (left.peers, right.peers) |a, b| if (!same(a, b)) return false;
    return true;
}

fn copyIntent(arena: Allocator, intent: merge.Intent) Allocator.Error!merge.Intent {
    var owned = intent;
    owned.nodeId = try arena.dupe(u8, intent.nodeId);
    owned.nodeKey = try arena.dupe(u8, intent.nodeKey);
    owned.dispatchKey = try arena.dupe(u8, intent.dispatchKey);
    owned.peers = try copyNames(arena, intent.peers);
    return owned;
}

fn copyCompletion(arena: Allocator, receipt: merge.Completion) Allocator.Error!merge.Completion {
    var owned = receipt;
    owned.parentDigest = try arena.dupe(u8, receipt.parentDigest);
    owned.planDigest = try arena.dupe(u8, receipt.planDigest);
    owned.mergeId = try arena.dupe(u8, receipt.mergeId);
    owned.mergeKey = try arena.dupe(u8, receipt.mergeKey);
    owned.winners = try copyNames(arena, receipt.winners);
    return owned;
}

fn copyNames(arena: Allocator, names: []const []const u8) Allocator.Error![]const []const u8 {
    const owned = try arena.alloc([]const u8, names.len);
    for (names, owned) |name, *target| target.* = try arena.dupe(u8, name);
    return owned;
}

fn same(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
