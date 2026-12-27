//! Read through the shared tier while keeping local replay authority.
const std = @import("std");
const model = @import("model.zig");
const Reporter = @import("failure.zig").Reporter;
const Metrics = @import("metrics.zig").Metrics;

const CombinedCacheStore = @This();
const Allocator = std.mem.Allocator;
const Error = model.CacheStoreError;

local: model.CacheStore,
remote: model.CacheStore,
clock: model.Clock = .{},
publication: enum { inline_publish, deferred } = .inline_publish,
metrics: ?Metrics = null,
/// Receives this store's own argument refusals. Each tier reports its own.
failures: ?Reporter = null,

const basic: model.CacheStore.VTable = .{ .get = get, .put = put, .evict = evict, .sweep_expired = sweep };
const importable: model.CacheStore.VTable = .{
    .get = get,
    .put = put,
    .import_head = importHead,
    .evict = evict,
    .sweep_expired = sweep,
};

pub fn service(store: *const CombinedCacheStore) model.CacheStore {
    return .{ .context = store, .vtable = if (store.local.vtable.import_head == null) &basic else &importable };
}

fn get(
    context: *const anyopaque,
    allocator: Allocator,
    io: std.Io,
    key: []const u8,
    options: model.GetOptions,
) Error!?model.OwnedEntry {
    const store: *const CombinedCacheStore = @ptrCast(@alignCast(context));
    model.validateKey(key) catch return Reporter.refuse(store.failures, .key_digest);
    model.validateAge(options.max_age_ms) catch return Reporter.refuse(store.failures, .{ .bound = .max_age_ms });
    model.validateRecordedBy(options.recorded_by) catch return Reporter.refuse(store.failures, .{ .provenance = .recorded_by });
    if (try store.local.get(allocator, io, key, options)) |local| return local;
    if (try store.refusedLocally(allocator, io, key, options)) return null;

    const found = store.remote.get(allocator, io, key, options) catch |err| switch (err) {
        error.Canceled, error.OutOfMemory => |fatal| return fatal,
        else => {
            Metrics.remoteFailure(store.metrics, .get);
            return null;
        },
    };
    var shared = found orelse return null;
    errdefer shared.deinit();
    if (options.max_age_ms) |age| {
        if (try store.refreshExpiredHead(allocator, io, key, options.recorded_by, age)) {
            shared.deinit();
            return null;
        }
    }
    const written = try store.local.importHead(allocator, io, shared.value);
    if (written == .inserted and options.recorded_by == null) return shared;
    if (try store.local.get(allocator, io, key, options)) |local| {
        shared.deinit();
        return local;
    }
    if (try store.refusedLocally(allocator, io, key, options)) {
        shared.deinit();
        return null;
    }
    return shared;
}

fn refusedLocally(
    store: *const CombinedCacheStore,
    allocator: Allocator,
    io: std.Io,
    key: []const u8,
    options: model.GetOptions,
) Error!bool {
    const by = options.recorded_by orelse return false;
    if (options.max_age_ms == null) return false;
    var recorded = (try store.local.get(allocator, io, key, .{ .recorded_by = by })) orelse return false;
    defer recorded.deinit();
    return recorded.value.recorded_by.eql(by);
}

fn refreshExpiredHead(
    store: *const CombinedCacheStore,
    allocator: Allocator,
    io: std.Io,
    key: []const u8,
    provenance: ?model.RecordedBy,
    age: u64,
) Error!bool {
    var found = (try store.local.get(allocator, io, key, .{ .recorded_by = provenance })) orelse return false;
    defer found.deinit();
    if (found.value.created_at_ms >= store.clock.floor(io, age)) return false;
    if (provenance) |by| if (found.value.recorded_by.eql(by)) return true;
    _ = try store.local.evict(allocator, io, key, .{ .if_recorded_by = found.value.recorded_by });
    return false;
}

fn put(context: *const anyopaque, allocator: Allocator, io: std.Io, entry: model.CacheEntry) Error!model.PutResult {
    const store: *const CombinedCacheStore = @ptrCast(@alignCast(context));
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const record = try model.Record.admit(arena.allocator(), entry, store.failures);
    var detached = try record.owned(arena.allocator());
    defer detached.deinit();

    const outcome = try store.local.put(allocator, io, detached.value);
    if (outcome == .conflict or store.publication == .deferred) return outcome;
    const published = store.remote.put(allocator, io, detached.value) catch |err| switch (err) {
        error.Canceled, error.OutOfMemory => |fatal| return fatal,
        else => {
            Metrics.remoteFailure(store.metrics, .put);
            return outcome;
        },
    };
    if (published == .conflict) Metrics.put(store.metrics, .conflict);
    return outcome;
}

fn importHead(context: *const anyopaque, allocator: Allocator, io: std.Io, entry: model.CacheEntry) Error!model.PutResult {
    const store: *const CombinedCacheStore = @ptrCast(@alignCast(context));
    return (try store.local.importHead(allocator, io, entry)) orelse error.Constraint;
}

fn evict(context: *const anyopaque, allocator: Allocator, io: std.Io, key: []const u8, options: model.EvictOptions) Error!bool {
    const store: *const CombinedCacheStore = @ptrCast(@alignCast(context));
    model.validateKey(key) catch return Reporter.refuse(store.failures, .key_digest);
    return store.local.evict(allocator, io, key, options);
}

fn sweep(context: *const anyopaque, allocator: Allocator, io: std.Io, age: u64, options: model.SweepOptions) Error!usize {
    const store: *const CombinedCacheStore = @ptrCast(@alignCast(context));
    return store.local.sweepExpired(allocator, io, age, options);
}
