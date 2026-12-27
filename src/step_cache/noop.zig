//! A store that refuses every operation it was not given.
const std = @import("std");
const model = @import("model.zig");
const Failure = @import("failure.zig").Failure;
const Reporter = @import("failure.zig").Reporter;

const NoopCacheStore = @This();
const Allocator = std.mem.Allocator;
const Error = model.CacheStoreError;
const VTable = model.CacheStore.VTable;

/// Passed to every override.
context: *const anyopaque = &{},
overrides: Overrides = .{},
failures: ?Reporter = null,

/// An override is called as given. Its arguments are not checked first.
pub const Overrides = struct {
    get: ?@FieldType(VTable, "get") = null,
    put: ?@FieldType(VTable, "put") = null,
    import_head: @FieldType(VTable, "import_head") = null,
    evict: ?@FieldType(VTable, "evict") = null,
    sweep_expired: ?@FieldType(VTable, "sweep_expired") = null,
};

const basic: VTable = .{ .get = get, .put = put, .evict = evict, .sweep_expired = sweepExpired };
const importable: VTable = .{
    .get = get,
    .put = put,
    .import_head = importHead,
    .evict = evict,
    .sweep_expired = sweepExpired,
};

/// The store must outlive the service. Head imports exist only as an override.
pub fn service(store: *const NoopCacheStore) model.CacheStore {
    return .{ .context = store, .vtable = if (store.overrides.import_head == null) &basic else &importable };
}

fn from(context: *const anyopaque) *const NoopCacheStore {
    return @ptrCast(@alignCast(context));
}

fn unavailable(store: *const NoopCacheStore, method: Failure.Method) Error {
    return Reporter.refuse(store.failures, .{ .unavailable = method });
}

fn get(context: *const anyopaque, allocator: Allocator, io: std.Io, key: []const u8, options: model.GetOptions) Error!?model.OwnedEntry {
    const store = from(context);
    const operation = store.overrides.get orelse return store.unavailable(.get);
    return operation(store.context, allocator, io, key, options);
}

fn put(context: *const anyopaque, allocator: Allocator, io: std.Io, entry: model.CacheEntry) Error!model.PutResult {
    const store = from(context);
    const operation = store.overrides.put orelse return store.unavailable(.put);
    return operation(store.context, allocator, io, entry);
}

fn importHead(context: *const anyopaque, allocator: Allocator, io: std.Io, entry: model.CacheEntry) Error!model.PutResult {
    const store = from(context);
    const operation = store.overrides.import_head orelse return error.Unknown;
    return operation(store.context, allocator, io, entry);
}

fn evict(context: *const anyopaque, allocator: Allocator, io: std.Io, key: []const u8, options: model.EvictOptions) Error!bool {
    const store = from(context);
    const operation = store.overrides.evict orelse return store.unavailable(.evict);
    return operation(store.context, allocator, io, key, options);
}

fn sweepExpired(context: *const anyopaque, allocator: Allocator, io: std.Io, age: u64, options: model.SweepOptions) Error!usize {
    const store = from(context);
    const operation = store.overrides.sweep_expired orelse return store.unavailable(.sweep_expired);
    return operation(store.context, allocator, io, age, options);
}
