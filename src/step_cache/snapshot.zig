//! A bounded cache namespace over an atomic snapshot store.
const std = @import("std");
const engine_store = @import("../engine_store.zig");
const failure = @import("failure.zig");
const model = @import("model.zig");
const Metrics = @import("metrics.zig").Metrics;

const SnapshotStore = @This();
const Allocator = std.mem.Allocator;
const Error = model.CacheStoreError;
const Failure = failure.Failure;
const Reporter = failure.Reporter;

storage: engine_store.Store,
namespace: []const u8,
clock: model.Clock = .{},
metrics: ?Metrics = null,
failures: ?Reporter = null,
max_transaction_retries: u8 = 16,

const service_vtable: model.CacheStore.VTable = .{
    .get = get,
    .put = put,
    .import_head = importHead,
    .evict = evict,
    .sweep_expired = sweepExpired,
};

pub fn service(store: *const SnapshotStore) model.CacheStore {
    return .{ .context = store, .vtable = &service_vtable };
}

const WireState = struct { version: u8, heads: []model.Record, ledger: []model.Record };

const State = struct {
    revision: ?u64 = null,
    heads: std.ArrayList(model.Record) = .empty,
    ledger: std.ArrayList(model.Record) = .empty,

    fn lookup(state: State, key: []const u8, provenance: ?model.RecordedBy) ?model.Record {
        if (provenance) |by| {
            if (indexOf(state.ledger.items, key, by)) |idx| return state.ledger.items[idx];
        }
        return if (indexOf(state.heads.items, key, null)) |idx| state.heads.items[idx] else null;
    }
};

const Mutation = union(enum) {
    put: struct { entry: model.Record, record_provenance: bool },
    evict: struct { key: []const u8, fence: ?model.RecordedBy },
    sweep: struct { floor: i128, reclaim: ?model.Reclaim },
    rebuild: []const model.RecordedRef,
};

const Outcome = struct {
    written: bool,
    value: union(enum) { put: model.PutResult, evict: bool, count: usize },
};

fn refuse(store: *const SnapshotStore, reason: Failure) Error {
    return Reporter.refuse(store.failures, reason);
}

fn get(context: *const anyopaque, allocator: Allocator, io: std.Io, key: []const u8, options: model.GetOptions) Error!?model.OwnedEntry {
    const store: *const SnapshotStore = @ptrCast(@alignCast(context));
    model.validateKey(key) catch return store.refuse(.key_digest);
    model.validateAge(options.max_age_ms) catch return store.refuse(.{ .bound = .max_age_ms });
    model.validateRecordedBy(options.recorded_by) catch return store.refuse(.{ .provenance = .recorded_by });
    const floor = if (options.max_age_ms) |age| store.clock.floor(io, age) else null;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const state = try store.read(arena.allocator(), io);
    const record = state.lookup(key, options.recorded_by) orelse {
        Metrics.lookup(store.metrics, false);
        return null;
    };
    if (floor) |time| {
        if (record.created_at_ms < time) {
            Metrics.lookup(store.metrics, false);
            return null;
        }
    }
    const found = try record.decode(allocator, store.failures);
    Metrics.lookup(store.metrics, true);
    return found;
}

fn put(context: *const anyopaque, allocator: Allocator, io: std.Io, entry: model.CacheEntry) Error!model.PutResult {
    const store: *const SnapshotStore = @ptrCast(@alignCast(context));
    return store.write(allocator, io, entry, true);
}

fn importHead(context: *const anyopaque, allocator: Allocator, io: std.Io, entry: model.CacheEntry) Error!model.PutResult {
    const store: *const SnapshotStore = @ptrCast(@alignCast(context));
    return store.write(allocator, io, entry, false);
}

fn write(store: *const SnapshotStore, allocator: Allocator, io: std.Io, entry: model.CacheEntry, record: bool) Error!model.PutResult {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const stored = try model.Record.admit(arena.allocator(), entry, store.failures);
    const result = try store.mutate(allocator, io, .{ .put = .{ .entry = stored, .record_provenance = record } });
    Metrics.put(store.metrics, result.value.put);
    return result.value.put;
}

fn evict(context: *const anyopaque, allocator: Allocator, io: std.Io, key: []const u8, options: model.EvictOptions) Error!bool {
    const store: *const SnapshotStore = @ptrCast(@alignCast(context));
    model.validateKey(key) catch return store.refuse(.key_digest);
    model.validateRecordedBy(options.if_recorded_by) catch return store.refuse(.{ .provenance = .eviction_fence });
    const result = try store.mutate(allocator, io, .{ .evict = .{ .key = key, .fence = options.if_recorded_by } });
    return result.value.evict;
}

fn sweepExpired(context: *const anyopaque, allocator: Allocator, io: std.Io, age: u64, options: model.SweepOptions) Error!usize {
    const store: *const SnapshotStore = @ptrCast(@alignCast(context));
    model.validateBound(age) catch return store.refuse(.{ .bound = .older_than_ms });
    const result = try store.mutate(allocator, io, .{ .sweep = .{
        .floor = store.clock.floor(io, age),
        .reclaim = options.can_reclaim_recorded,
    } });
    return result.value.count;
}

pub fn rebuildHeads(store: *const SnapshotStore, allocator: Allocator, io: std.Io, candidates: []const model.RecordedRef) Error!usize {
    var unique: std.StringHashMapUnmanaged(void) = .empty;
    defer unique.deinit(allocator);
    for (candidates) |reference| {
        model.validateKey(reference.key_digest) catch return store.refuse(.key_digest);
        model.validateRecordedBy(reference.recorded_by) catch return store.refuse(.{ .provenance = .rebuild_candidate });
        const item = try unique.getOrPut(allocator, reference.key_digest);
        if (item.found_existing) return store.refuse(.repeated_candidate);
    }
    const result = try store.mutate(allocator, io, .{ .rebuild = candidates });
    return result.value.count;
}

fn read(store: *const SnapshotStore, arena: Allocator, io: std.Io) Error!State {
    const raw = store.storage.load(arena, io, store.namespace) catch |err| return store.storageError(err);
    const snapshot = raw orelse return .{};
    const data = std.json.parseFromSliceLeaky(WireState, arena, snapshot.bytes, .{}) catch |err| {
        return if (err == error.OutOfMemory) error.OutOfMemory else store.refuse(.snapshot);
    };
    if (data.version != 1) return store.refuse(.snapshot);
    return .{
        .revision = snapshot.revision,
        .heads = .fromOwnedSlice(data.heads),
        .ledger = .fromOwnedSlice(data.ledger),
    };
}

fn mutate(store: *const SnapshotStore, allocator: Allocator, io: std.Io, mutation: Mutation) Error!Outcome {
    var attempt: usize = 0;
    while (attempt <= store.max_transaction_retries) : (attempt += 1) {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        var state = try store.read(scratch, io);
        const outcome = try apply(&state, scratch, io, mutation);
        if (!outcome.written) return outcome;
        const bytes = try std.json.Stringify.valueAlloc(scratch, WireState{
            .version = 1,
            .heads = state.heads.items,
            .ledger = state.ledger.items,
        }, .{});
        _ = store.storage.commit(scratch, io, store.namespace, state.revision, bytes) catch |err| switch (err) {
            error.RevisionConflict => continue,
            else => return store.storageError(err),
        };
        return outcome;
    }
    return store.refuse(.persistence);
}

fn apply(state: *State, arena: Allocator, io: std.Io, mutation: Mutation) Error!Outcome {
    switch (mutation) {
        .put => |request| return applyPut(state, arena, request.entry, request.record_provenance),
        .evict => |request| {
            const found = indexOf(state.heads.items, request.key, request.fence) orelse {
                return .{ .written = false, .value = .{ .evict = false } };
            };
            _ = state.heads.swapRemove(found);
            return .{ .written = true, .value = .{ .evict = true } };
        },
        .sweep => |request| return applySweep(state, io, request.floor, request.reclaim),
        .rebuild => |candidates| {
            const had_heads = state.heads.items.len != 0;
            state.heads.clearRetainingCapacity();
            for (candidates) |reference| {
                const idx = indexOf(state.ledger.items, reference.key_digest, reference.recorded_by) orelse continue;
                try state.heads.append(arena, state.ledger.items[idx]);
            }
            const count = state.heads.items.len;
            return .{ .written = had_heads or count != 0, .value = .{ .count = count } };
        },
    }
}

fn applyPut(state: *State, arena: Allocator, entry: model.Record, record: bool) Error!Outcome {
    var written = false;
    if (record) {
        if (indexOf(state.ledger.items, entry.key_digest, entry.recorded_by)) |idx| {
            if (!state.ledger.items[idx].sameProvenanceContent(entry)) {
                return .{ .written = false, .value = .{ .put = .conflict } };
            }
        } else {
            try state.ledger.append(arena, entry);
            written = true;
        }
    }
    const idx = indexOf(state.heads.items, entry.key_digest, null) orelse {
        try state.heads.append(arena, entry);
        return .{ .written = true, .value = .{ .put = .inserted } };
    };
    const same = std.mem.eql(u8, state.heads.items[idx].result_json, entry.result_json);
    return .{ .written = written, .value = .{ .put = if (same) .existing_same else .conflict } };
}

fn applySweep(state: *State, io: std.Io, floor: i128, reclaim: ?model.Reclaim) Error!Outcome {
    var heads: usize = 0;
    var idx: usize = 0;
    while (idx < state.heads.items.len) {
        if (state.heads.items[idx].created_at_ms < floor) {
            _ = state.heads.swapRemove(idx);
            heads += 1;
        } else {
            idx += 1;
        }
    }
    var written = heads != 0;
    if (reclaim) |policy| {
        idx = 0;
        while (idx < state.ledger.items.len) {
            const entry = state.ledger.items[idx];
            if (entry.created_at_ms < floor and
                try policy.allowed_fn(policy.context, io, .{ .key_digest = entry.key_digest, .recorded_by = entry.recorded_by }))
            {
                _ = state.ledger.swapRemove(idx);
                written = true;
            } else {
                idx += 1;
            }
        }
    }
    return .{ .written = written, .value = .{ .count = heads } };
}

fn indexOf(rows: []const model.Record, key: []const u8, provenance: ?model.RecordedBy) ?usize {
    for (rows, 0..) |row, idx| {
        if (!std.mem.eql(u8, row.key_digest, key)) continue;
        if (provenance) |by| if (!row.recorded_by.eql(by)) continue;
        return idx;
    }
    return null;
}

fn storageError(store: *const SnapshotStore, err: engine_store.StoreError) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.IntegrityMismatch => store.refuse(.snapshot),
        error.InvalidExecutionId, error.StateTooLarge => store.refuse(.constraint),
        else => store.refuse(.persistence),
    };
}
