const std = @import("std");
const bounded_json = @import("../bounded_json.zig");
const canonical = @import("../canonical.zig");
const failures = @import("failure.zig");

const Failure = failures.Failure;
const Reporter = failures.Reporter;

pub const maximum_key_digest_length = 256;
pub const maximum_recorded_run_id_length = 1_024;
pub const maximum_json_bytes = 4 * 1024 * 1024;
pub const maximum_json_depth = 128;
pub const maximum_json_nodes = 100_000;
pub const maximum_json_members = 100_000;
pub const maximum_safe_integer = (1 << 53) - 1;

const json_limits: bounded_json.Limits = .{
    .max_bytes = maximum_json_bytes,
    .max_depth = maximum_json_depth,
    .max_members = maximum_json_members,
    .max_nodes = maximum_json_nodes,
    .max_string_bytes = maximum_json_bytes,
    .max_key_bytes = 16 * 1024,
};

/// Each field keeps its own budget. The envelope adds one level and five nodes.
const entry_limits: bounded_json.Limits = blk: {
    var limits = json_limits;
    limits.max_depth += 1;
    limits.max_nodes = 2 * maximum_json_nodes + 5;
    break :blk limits;
};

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
        return admit(arena, entry, null);
    }

    pub fn admit(arena: std.mem.Allocator, entry: CacheEntry, reporter: ?Reporter) CacheStoreError!Record {
        const result = try encodeBounded(arena, entry.result, json_limits, .result, reporter);
        const meta = try encodeBounded(arena, entry.meta, json_limits, .meta, reporter);
        checkFields(entry.key_digest, entry.recorded_by, entry.created_at_ms) catch return Reporter.refuse(reporter, .entry);
        return .{
            .key_digest = try arena.dupe(u8, entry.key_digest),
            .result_json = result,
            .meta_json = meta,
            .created_at_ms = entry.created_at_ms,
            .recorded_by = .{
                .run_id = try arena.dupe(u8, entry.recorded_by.run_id),
                .event_seq = entry.recorded_by.event_seq,
            },
        };
    }

    pub fn owned(record: Record, allocator: std.mem.Allocator) CacheStoreError!OwnedEntry {
        return record.decode(allocator, null);
    }

    pub fn decode(record: Record, allocator: std.mem.Allocator, reporter: ?Reporter) CacheStoreError!OwnedEntry {
        checkFields(record.key_digest, record.recorded_by, record.created_at_ms) catch return Reporter.refuse(reporter, .stored_row);
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const scratch = arena.allocator();
        const value: CacheEntry = .{
            .key_digest = try scratch.dupe(u8, record.key_digest),
            .result = try parseStored(allocator, scratch, record.result_json, .result_json, reporter),
            .meta = try parseStored(allocator, scratch, record.meta_json, .meta_json, reporter),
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

fn checkFields(key: []const u8, by: RecordedBy, created_at_ms: u64) CacheStoreError!void {
    try validateKey(key);
    try validateRecordedBy(by);
    try validateBound(created_at_ms);
}

/// The caller owns the returned canonical bytes.
pub fn encodeCanonical(allocator: std.mem.Allocator, value: std.json.Value) CacheStoreError![]u8 {
    return encodeBounded(allocator, value, json_limits, .result, null);
}

/// Encodes a whole entry as the canonical wire form a shared tier stores.
/// The caller owns the bytes and has already admitted the entry's own fields.
pub fn encodeEntryCanonical(allocator: std.mem.Allocator, entry: CacheEntry) CacheStoreError![]u8 {
    return encodeEntry(allocator, entry, null);
}

pub fn encodeEntry(allocator: std.mem.Allocator, entry: CacheEntry, reporter: ?Reporter) CacheStoreError![]u8 {
    validateBound(entry.created_at_ms) catch return Reporter.refuse(reporter, .entry);
    validateBound(entry.recorded_by.event_seq) catch return Reporter.refuse(reporter, .entry);
    var fields: std.json.ObjectMap = .empty;
    defer fields.deinit(allocator);
    try fields.put(allocator, "keyDigest", .{ .string = entry.key_digest });
    try fields.put(allocator, "result", entry.result);
    try fields.put(allocator, "meta", entry.meta);
    try fields.put(allocator, "createdAtMs", .{ .integer = @intCast(entry.created_at_ms) });
    try fields.put(allocator, "recordedRunId", .{ .string = entry.recorded_by.run_id });
    try fields.put(allocator, "recordedEventSeq", .{ .integer = @intCast(entry.recorded_by.event_seq) });
    return encodeBounded(allocator, .{ .object = fields }, entry_limits, .entry, reporter);
}

fn encodeBounded(
    allocator: std.mem.Allocator,
    value: std.json.Value,
    limits: bounded_json.Limits,
    field: Failure.Field,
    reporter: ?Reporter,
) CacheStoreError![]u8 {
    var admission = try bounded_json.admit(allocator, value, limits, .{});
    defer admission.deinit();
    switch (admission) {
        .ok => {},
        .refused => |refusal| return Reporter.refuse(reporter, .{ .value = .{ .field = field, .complaint = refusal.complaint } }),
    }
    return canonical.serialize(allocator, value) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidCache,
    };
}

pub fn validateJson(allocator: std.mem.Allocator, value: std.json.Value) CacheStoreError!void {
    var admission = try bounded_json.admit(allocator, value, json_limits, .{});
    defer admission.deinit();
    if (admission == .refused) return error.InvalidCache;
}

/// Reads JSON as JSON.parse does: the last duplicate member wins, and an
/// unpaired surrogate escape is left for admission to refuse. The arena owns
/// the value.
pub fn parseDocument(arena: std.mem.Allocator, json: []const u8) (std.mem.Allocator.Error || error{Malformed})!std.json.Value {
    const parsed = canonical.parseLegacyDocument(arena, json, .{ .max_bytes = json.len }) catch |err| {
        return if (err == error.OutOfMemory) error.OutOfMemory else error.Malformed;
    };
    return parsed.value;
}

/// Only the parsed value stays in the arena.
fn parseStored(
    allocator: std.mem.Allocator,
    arena: std.mem.Allocator,
    json: []const u8,
    field: Failure.StoredField,
    reporter: ?Reporter,
) CacheStoreError!std.json.Value {
    if (json.len > maximum_json_bytes) return Reporter.refuse(reporter, .{ .stored_value = .{ .field = field, .fault = .oversized } });
    const value = parseDocument(arena, json) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Malformed => return Reporter.refuse(reporter, .{ .stored_value = .{ .field = field, .fault = .malformed } }),
    };
    var admission = try bounded_json.admit(allocator, value, json_limits, .{});
    defer admission.deinit();
    switch (admission) {
        .ok => return value,
        .refused => |refusal| return Reporter.refuse(reporter, .{ .stored_value = .{ .field = field, .fault = .{ .refused = refusal.complaint } } }),
    }
}
