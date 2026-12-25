//! Immutable keys over an injected cache and a bounded LRU memory backend.
const std = @import("std");
const contract = @import("store.zig");
const metrics = @import("metrics.zig");
const Allocator = std.mem.Allocator;
const Runtime = contract.Runtime;

pub const default_max_entry_bytes = 8 * 1024 * 1024;
pub const max_metadata_bytes = 1024;
pub const default_max_total_bytes = 64 * 1024 * 1024;
pub const default_max_entries = 4096;
const address_prefix = "https://immutable-cache.invalid/v1/";

pub const ImmutableCacheError = Allocator.Error || std.Io.Cancelable || error{
    CacheUnavailable,
    CacheFailed,
    CacheCorrupt,
    InvalidNamespace,
    DigestFailed,
};

pub const error_tag = "@smthrs/artifacts/ImmutableCacheError";
pub const PutOutcome = enum { stored, too_large };

pub const Key = struct { namespace: []const u8, parts: []const []const u8 };
pub const Field = struct { name: []const u8, value: []const u8 };
pub const Entry = struct { bytes: []const u8, metadata: []const Field = &.{} };

pub const OwnedEntry = struct {
    value: Entry,

    pub fn deinit(entry: OwnedEntry, allocator: Allocator) void {
        for (entry.value.metadata) |field| {
            allocator.free(field.name);
            allocator.free(field.value);
        }
        allocator.free(entry.value.metadata);
        allocator.free(entry.value.bytes);
    }
};

pub const Backend = struct {
    context: *anyopaque,
    match: *const fn (*anyopaque, Runtime, Allocator, []const u8) ImmutableCacheError!?OwnedEntry,
    put: *const fn (*anyopaque, Runtime, []const u8, Entry) ImmutableCacheError!PutOutcome,
};

pub const Cache = struct {
    backend: Backend,
    max_entry_bytes: usize = default_max_entry_bytes,
    /// Names the backend in metrics, such as "cloudflare".
    label: []const u8 = "custom",

    pub fn get(cache: Cache, runtime: Runtime, allocator: Allocator, key: Key) ImmutableCacheError!?OwnedEntry {
        const url = try address(runtime, allocator, key);
        defer allocator.free(url);
        const found = cache.lookup(runtime, allocator, url);
        if (found) |entry| {
            const bytes = if (entry) |hit| hit.value.bytes.len else 0;
            cache.count(runtime, key, .get, if (entry == null) .miss else .hit, bytes);
        } else |err| cache.count(runtime, key, .get, failure(err), 0);
        return found;
    }

    fn lookup(cache: Cache, runtime: Runtime, allocator: Allocator, url: []const u8) ImmutableCacheError!?OwnedEntry {
        const entry = (try cache.backend.match(cache.backend.context, runtime, allocator, url)) orelse return null;
        errdefer entry.deinit(allocator);
        if (entry.value.bytes.len > cache.max_entry_bytes) return error.CacheCorrupt;
        var buffer: [max_metadata_bytes]u8 = undefined;
        if (try encodeMetadata(allocator, entry.value.metadata, &buffer) == null) return error.CacheCorrupt;
        return entry;
    }

    pub fn put(
        cache: Cache,
        runtime: Runtime,
        allocator: Allocator,
        key: Key,
        entry: Entry,
    ) ImmutableCacheError!PutOutcome {
        const url = try address(runtime, allocator, key);
        defer allocator.free(url);
        const outcome = cache.admit(runtime, allocator, url, entry);
        if (outcome) |answer| switch (answer) {
            .stored => cache.count(runtime, key, .put, .stored, entry.bytes.len),
            .too_large => cache.count(runtime, key, .put, .too_large, 0),
        } else |err| cache.count(runtime, key, .put, failure(err), 0);
        return outcome;
    }

    fn admit(cache: Cache, runtime: Runtime, allocator: Allocator, url: []const u8, entry: Entry) ImmutableCacheError!PutOutcome {
        if (entry.bytes.len > cache.max_entry_bytes) return .too_large;
        var buffer: [max_metadata_bytes]u8 = undefined;
        if (try encodeMetadata(allocator, entry.metadata, &buffer) == null) return .too_large;
        return cache.backend.put(cache.backend.context, runtime, url, entry);
    }

    fn count(
        cache: Cache,
        runtime: Runtime,
        key: Key,
        operation: metrics.ImmutableCall.Operation,
        outcome: metrics.ImmutableCall.Outcome,
        bytes: usize,
    ) void {
        runtime.count(.{ .immutable = .{
            .backend = cache.label,
            .namespace = key.namespace,
            .operation = operation,
            .outcome = outcome,
            .bytes = bytes,
        } });
    }

    fn failure(err: ImmutableCacheError) metrics.ImmutableCall.Outcome {
        return if (err == error.Canceled) .interrupted else .failed;
    }

    pub const Source = struct {
        context: *anyopaque,
        compute: *const fn (*anyopaque, Runtime, Allocator) anyerror!OwnedEntry,
    };

    pub fn readThrough(
        cache: Cache,
        runtime: Runtime,
        allocator: Allocator,
        key: Key,
        source: Source,
    ) anyerror!OwnedEntry {
        const cached = cache.get(runtime, allocator, key) catch |err| blk: {
            if (err == error.Canceled or err == error.InvalidNamespace) return err;
            runtime.report(.immutable_read_failed, err);
            break :blk null;
        };
        if (cached) |entry| return entry;
        const entry = try source.compute(source.context, runtime, allocator);
        errdefer entry.deinit(allocator);
        _ = cache.put(runtime, allocator, key, entry.value) catch |err| blk: {
            if (err == error.Canceled) return err;
            runtime.report(.immutable_write_failed, err);
            break :blk .too_large;
        };
        return entry;
    }
};

pub const MemoryOptions = struct {
    max_entry_bytes: usize = default_max_entry_bytes,
    max_total_bytes: usize = default_max_total_bytes,
    max_entries: usize = default_max_entries,
};

pub const MemoryCache = struct {
    allocator: Allocator,
    options: MemoryOptions,
    mutex: std.Io.Mutex = .init,
    entries: std.StringArrayHashMapUnmanaged(Stored) = .empty,
    total: usize = 0,

    const Stored = struct { entry: OwnedEntry, cost: usize };

    pub fn init(allocator: Allocator, options: MemoryOptions) MemoryCache {
        return .{ .allocator = allocator, .options = options };
    }

    pub fn deinit(memory: *MemoryCache) void {
        for (memory.entries.keys(), memory.entries.values()) |url, stored| {
            memory.allocator.free(url);
            stored.entry.deinit(memory.allocator);
        }
        memory.entries.deinit(memory.allocator);
    }

    pub fn cache(memory: *MemoryCache) Cache {
        return .{
            .backend = .{ .context = memory, .match = get, .put = put },
            .max_entry_bytes = @min(memory.options.max_entry_bytes, memory.options.max_total_bytes),
            .label = "memory",
        };
    }

    fn get(ctx: *anyopaque, runtime: Runtime, allocator: Allocator, url: []const u8) ImmutableCacheError!?OwnedEntry {
        const memory: *MemoryCache = @ptrCast(@alignCast(ctx));
        try memory.mutex.lock(runtime.io);
        defer memory.mutex.unlock(runtime.io);
        const index = memory.entries.getIndex(url) orelse return null;
        const found = memory.entries.values()[index];
        const key = memory.entries.keys()[index];
        const entry = try snapshot(allocator, found.entry.value);
        memory.entries.orderedRemoveAt(index);
        memory.entries.putAssumeCapacityNoClobber(key, found);
        return entry;
    }

    fn put(ctx: *anyopaque, runtime: Runtime, url: []const u8, entry: Entry) ImmutableCacheError!PutOutcome {
        const memory: *MemoryCache = @ptrCast(@alignCast(ctx));
        var buffer: [max_metadata_bytes]u8 = undefined;
        const metadata = (try encodeMetadata(memory.allocator, entry.metadata, &buffer)) orelse return .too_large;
        const cost = entry.bytes.len +| url.len +| encodedMetadataLength(metadata) +| header_overhead;
        try memory.mutex.lock(runtime.io);
        defer memory.mutex.unlock(runtime.io);
        const existing = memory.entries.getIndex(url);
        if (cost > memory.options.max_total_bytes or memory.options.max_entries == 0) {
            if (existing) |index| memory.remove(index);
            return .too_large;
        }
        const key = try memory.allocator.dupe(u8, url);
        errdefer memory.allocator.free(key);
        const value = try snapshot(memory.allocator, entry);
        errdefer value.deinit(memory.allocator);
        try memory.entries.ensureUnusedCapacity(memory.allocator, 1);
        if (existing) |index| memory.remove(index);
        const size_budget = memory.options.max_total_bytes - cost;
        while (memory.total > size_budget or memory.entries.count() >= memory.options.max_entries) {
            memory.remove(0);
        }
        memory.entries.putAssumeCapacityNoClobber(key, .{ .entry = value, .cost = cost });
        memory.total += cost;
        return .stored;
    }

    fn remove(memory: *MemoryCache, index: usize) void {
        const key = memory.entries.keys()[index];
        const found = memory.entries.values()[index];
        memory.entries.orderedRemoveAt(index);
        memory.total -= found.cost;
        memory.allocator.free(key);
        found.entry.deinit(memory.allocator);
    }
};

const header_overhead = 64 + "cache-control".len + "public, max-age=31536000, immutable".len +
    "content-type".len + "application/octet-stream".len + "x-immutable-cache-metadata".len;

fn encodedMetadataLength(metadata: []const u8) usize {
    var size: usize = 0;
    for (metadata) |c| {
        const unescaped = std.ascii.isAlphanumeric(c) or std.mem.findScalar(u8, "-_.!~*'()", c) != null;
        size +|= if (unescaped) 1 else 3;
    }
    return size;
}

pub fn snapshot(allocator: Allocator, source: Entry) Allocator.Error!OwnedEntry {
    const bytes = try allocator.dupe(u8, source.bytes);
    errdefer allocator.free(bytes);
    const metadata = try allocator.alloc(Field, source.metadata.len);
    errdefer allocator.free(metadata);
    var initialized: usize = 0;
    errdefer for (metadata[0..initialized]) |field| {
        allocator.free(field.name);
        allocator.free(field.value);
    };
    for (source.metadata, metadata) |field, *item| {
        const name = try allocator.dupe(u8, field.name);
        errdefer allocator.free(name);
        item.* = .{ .name = name, .value = try allocator.dupe(u8, field.value) };
        initialized += 1;
    }
    return .{ .value = .{ .bytes = bytes, .metadata = metadata } };
}

fn address(runtime: Runtime, allocator: Allocator, key: Key) ImmutableCacheError![]u8 {
    if (!validNamespace(key.namespace)) return error.InvalidNamespace;
    for (key.parts) |part| if (!std.unicode.utf8ValidateSlice(part)) return error.CacheFailed;
    const serialized = try std.json.Stringify.valueAlloc(allocator, key.parts, .{});
    defer allocator.free(serialized);
    const hash = try runtime.hash.hash(serialized);
    return std.fmt.allocPrint(allocator, address_prefix ++ "{s}/{s}", .{ key.namespace, &hash.text() });
}

fn validNamespace(name: []const u8) bool {
    if (name.len == 0 or name.len > 64 or !std.ascii.isLower(name[0])) return false;
    var separated = false;
    for (name[1..]) |c| {
        if (std.ascii.isLower(c) or std.ascii.isDigit(c)) {
            separated = false;
        } else {
            if (separated or std.mem.findScalar(u8, "._-", c) == null) return false;
            separated = true;
        }
    }
    return !separated;
}

fn encodeMetadata(allocator: Allocator, metadata: []const Field, buffer: []u8) ImmutableCacheError!?[]const u8 {
    if (metadata.len > max_metadata_bytes / 5) return null;
    var fields: std.json.ObjectMap = .empty;
    defer fields.deinit(allocator);
    for (metadata) |field| {
        if (field.name.len +| field.value.len > max_metadata_bytes) return null;
        if (!std.unicode.utf8ValidateSlice(field.name) or !std.unicode.utf8ValidateSlice(field.value)) {
            return error.CacheCorrupt;
        }
        const slot = try fields.getOrPut(allocator, field.name);
        if (slot.found_existing) return error.CacheCorrupt;
        slot.value_ptr.* = .{ .string = field.value };
    }
    var writer: std.Io.Writer = .fixed(buffer);
    std.json.Stringify.value(std.json.Value{ .object = fields }, .{}, &writer) catch return null;
    return writer.buffered();
}
