const std = @import("std");
const canonical = @import("../canonical.zig");

pub const maximum_key_digest_length = 256;
pub const maximum_recorded_run_id_length = 1_024;
pub const maximum_json_bytes = 4 * 1024 * 1024;
pub const maximum_json_depth = 128;
pub const maximum_json_nodes = 100_000;
pub const maximum_json_members = 100_000;
pub const maximum_safe_integer = (1 << 53) - 1;

pub const CacheStoreError = std.mem.Allocator.Error || std.Io.Cancelable || error{
    InvalidCache,
    Constraint,
    DecodeFailed,
    PersistenceFailed,
    Unknown,
};

pub const CacheStoreErrorCode = enum { invalid_cache, constraint, decode_failed, persistence_failed, unknown };

pub fn errorCode(err: CacheStoreError) ?CacheStoreErrorCode {
    return switch (err) {
        error.InvalidCache => .invalid_cache,
        error.Constraint => .constraint,
        error.DecodeFailed => .decode_failed,
        error.PersistenceFailed => .persistence_failed,
        error.Unknown => .unknown,
        error.OutOfMemory, error.Canceled => null,
    };
}

pub const RecordedBy = struct {
    run_id: []const u8,
    event_seq: u64,

    pub fn eql(left: RecordedBy, right: RecordedBy) bool {
        return left.event_seq == right.event_seq and std.mem.eql(u8, left.run_id, right.run_id);
    }
};

pub const CacheEntry = struct {
    key_digest: []const u8,
    result: std.json.Value,
    meta: std.json.Value,
    created_at_ms: u64,
    recorded_by: RecordedBy,
};

pub const OwnedEntry = struct {
    arena: std.heap.ArenaAllocator,
    value: CacheEntry,

    pub fn deinit(entry: *OwnedEntry) void {
        entry.arena.deinit();
        entry.* = undefined;
    }
};

pub const GetOptions = struct { recorded_by: ?RecordedBy = null, max_age_ms: ?u64 = null };
pub const EvictOptions = struct { if_recorded_by: ?RecordedBy = null };
pub const PutResult = enum { inserted, existing_same, conflict };
pub const RecordedRef = struct { key_digest: []const u8, recorded_by: RecordedBy };

/// Runs inside one logical sweep and may run again after a CAS conflict.
pub const Reclaim = struct {
    context: ?*anyopaque,
    allowed_fn: *const fn (?*anyopaque, std.Io, RecordedRef) CacheStoreError!bool,
};

pub const SweepOptions = struct { can_reclaim_recorded: ?Reclaim = null };

pub const Clock = struct {
    context: ?*const anyopaque = null,
    now_fn: *const fn (?*const anyopaque, std.Io) i64 = wallMillis,

    pub fn floor(clock: Clock, io: std.Io, age: u64) i128 {
        return @as(i128, clock.now_fn(clock.context, io)) - age;
    }

    fn wallMillis(_: ?*const anyopaque, io: std.Io) i64 {
        return std.Io.Clock.real.now(io).toMilliseconds();
    }
};

pub const CacheStore = struct {
    context: *const anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        get: *const fn (*const anyopaque, std.mem.Allocator, std.Io, []const u8, GetOptions) CacheStoreError!?OwnedEntry,
        put: *const fn (*const anyopaque, std.mem.Allocator, std.Io, CacheEntry) CacheStoreError!PutResult,
        import_head: ?*const fn (*const anyopaque, std.mem.Allocator, std.Io, CacheEntry) CacheStoreError!PutResult = null,
        evict: *const fn (*const anyopaque, std.mem.Allocator, std.Io, []const u8, EvictOptions) CacheStoreError!bool,
        sweep_expired: *const fn (*const anyopaque, std.mem.Allocator, std.Io, u64, SweepOptions) CacheStoreError!usize,
    };

    pub fn get(store: CacheStore, allocator: std.mem.Allocator, io: std.Io, key: []const u8, options: GetOptions) CacheStoreError!?OwnedEntry {
        return store.vtable.get(store.context, allocator, io, key, options);
    }

    pub fn put(store: CacheStore, allocator: std.mem.Allocator, io: std.Io, entry: CacheEntry) CacheStoreError!PutResult {
        return store.vtable.put(store.context, allocator, io, entry);
    }

    pub fn importHead(store: CacheStore, allocator: std.mem.Allocator, io: std.Io, entry: CacheEntry) CacheStoreError!?PutResult {
        const operation = store.vtable.import_head orelse return null;
        return try operation(store.context, allocator, io, entry);
    }

    pub fn evict(store: CacheStore, allocator: std.mem.Allocator, io: std.Io, key: []const u8, options: EvictOptions) CacheStoreError!bool {
        return store.vtable.evict(store.context, allocator, io, key, options);
    }

    pub fn sweepExpired(store: CacheStore, allocator: std.mem.Allocator, io: std.Io, age: u64, options: SweepOptions) CacheStoreError!usize {
        return store.vtable.sweep_expired(store.context, allocator, io, age, options);
    }
};

pub fn validateKey(key: []const u8) CacheStoreError!void {
    if (key.len == 0 or key.len > maximum_key_digest_length) return error.InvalidCache;
    for (key) |c| if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '_') return error.InvalidCache;
}

pub fn validateRecordedBy(provenance: ?RecordedBy) CacheStoreError!void {
    const by = provenance orelse return;
    try validateBound(by.event_seq);
    if (by.run_id.len == 0 or by.run_id.len > maximum_recorded_run_id_length * 3) return error.InvalidCache;
    var iter = (std.unicode.Utf8View.init(by.run_id) catch return error.InvalidCache).iterator();
    var length: usize = 0;
    while (iter.nextCodepoint()) |point| {
        if (point == 0) return error.InvalidCache;
        length += if (point <= 0xffff) @as(usize, 1) else 2;
        if (length > maximum_recorded_run_id_length) return error.InvalidCache;
    }
}

pub fn validateBound(value: u64) CacheStoreError!void {
    if (value > maximum_safe_integer) return error.InvalidCache;
}

pub fn validateAge(age: ?u64) CacheStoreError!void {
    if (age) |value| try validateBound(value);
}

pub const Record = struct {
    key_digest: []const u8,
    result_json: []const u8,
    meta_json: []const u8,
    created_at_ms: u64,
    recorded_by: RecordedBy,

    pub fn prepare(arena: std.mem.Allocator, entry: CacheEntry) CacheStoreError!Record {
        try validateKey(entry.key_digest);
        try validateRecordedBy(entry.recorded_by);
        try validateBound(entry.created_at_ms);
        return .{
            .key_digest = try arena.dupe(u8, entry.key_digest),
            .result_json = try encodeCanonical(arena, entry.result),
            .meta_json = try encodeCanonical(arena, entry.meta),
            .created_at_ms = entry.created_at_ms,
            .recorded_by = .{
                .run_id = try arena.dupe(u8, entry.recorded_by.run_id),
                .event_seq = entry.recorded_by.event_seq,
            },
        };
    }

    pub fn owned(record: Record, allocator: std.mem.Allocator) CacheStoreError!OwnedEntry {
        validateKey(record.key_digest) catch return error.DecodeFailed;
        validateRecordedBy(record.recorded_by) catch return error.DecodeFailed;
        validateBound(record.created_at_ms) catch return error.DecodeFailed;
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const scratch = arena.allocator();
        const value: CacheEntry = .{
            .key_digest = try scratch.dupe(u8, record.key_digest),
            .result = try parsePayload(scratch, record.result_json),
            .meta = try parsePayload(scratch, record.meta_json),
            .created_at_ms = record.created_at_ms,
            .recorded_by = .{
                .run_id = try scratch.dupe(u8, record.recorded_by.run_id),
                .event_seq = record.recorded_by.event_seq,
            },
        };
        return .{ .arena = arena, .value = value };
    }

    pub fn sameProvenanceContent(left: Record, right: Record) bool {
        return left.created_at_ms == right.created_at_ms and
            std.mem.eql(u8, left.result_json, right.result_json) and std.mem.eql(u8, left.meta_json, right.meta_json);
    }
};

/// The caller owns the returned canonical bytes.
pub fn encodeCanonical(allocator: std.mem.Allocator, value: std.json.Value) CacheStoreError![]u8 {
    try validateJson(allocator, value);
    return canonical.serialize(allocator, value) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidCache,
    };
}

pub fn validateJson(allocator: std.mem.Allocator, value: std.json.Value) CacheStoreError!void {
    var budget: Budget = .{ .allocator = allocator };
    try budget.visit(value, 0);
}

fn parsePayload(arena: std.mem.Allocator, json: []const u8) CacheStoreError!std.json.Value {
    if (json.len > maximum_json_bytes) return error.DecodeFailed;
    const value = std.json.parseFromSliceLeaky(std.json.Value, arena, json, .{ .allocate = .alloc_always }) catch |err| {
        return if (err == error.OutOfMemory) error.OutOfMemory else error.DecodeFailed;
    };
    validateJson(arena, value) catch |err| return if (err == error.OutOfMemory) err else error.DecodeFailed;
    return value;
}

const Budget = struct {
    allocator: std.mem.Allocator,
    bytes: usize = maximum_json_bytes,
    nodes: usize = maximum_json_nodes,
    parents: [maximum_json_depth + 1]usize = undefined,

    fn visit(budget: *Budget, value: std.json.Value, depth: usize) CacheStoreError!void {
        if (depth > maximum_json_depth or budget.nodes == 0) return error.InvalidCache;
        budget.nodes -= 1;
        switch (value) {
            .string => |s| try budget.string(s),
            .array => |array| {
                try budget.container(array.items.len, @intFromPtr(array.items.ptr), depth);
                for (array.items) |child| try budget.visit(child, depth + 1);
            },
            .object => |object| {
                const keys = object.keys();
                try budget.container(keys.len, @intFromPtr(keys.ptr), depth);
                try budget.spend(keys.len);
                for (keys, object.values()) |key, child| {
                    if (key.len > 16 * 1024) return error.InvalidCache;
                    try budget.string(key);
                    try budget.visit(child, depth + 1);
                }
            },
            else => {
                var buffer: [128]u8 = undefined;
                var writer: std.Io.Writer = .fixed(&buffer);
                canonical.write(budget.allocator, &writer, value) catch |err| {
                    return if (err == error.OutOfMemory) error.OutOfMemory else error.InvalidCache;
                };
                try budget.spend(writer.buffered().len);
            },
        }
    }

    fn spend(budget: *Budget, count: usize) CacheStoreError!void {
        if (count > budget.bytes) return error.InvalidCache;
        budget.bytes -= count;
    }

    fn string(budget: *Budget, bytes: []const u8) CacheStoreError!void {
        if (bytes.len > budget.bytes or !std.unicode.utf8ValidateSlice(bytes)) return error.InvalidCache;
        try budget.spend(2);
        for (bytes) |char| try budget.spend(switch (char) {
            '"', '\\', '\x08', '\x0c', '\n', '\r', '\t' => 2,
            0...7, 11, 14...31 => 6,
            else => 1,
        });
    }

    fn container(budget: *Budget, len: usize, ptr: usize, depth: usize) CacheStoreError!void {
        if (len > maximum_json_members or len > budget.nodes) return error.InvalidCache;
        try budget.spend(2 + (len -| 1));
        if (len == 0) return;
        for (budget.parents[0..depth]) |parent| if (parent == ptr) return error.InvalidCache;
        budget.parents[depth] = ptr;
    }
};
