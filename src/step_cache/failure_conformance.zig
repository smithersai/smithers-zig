//! The refusals of the local, combined and no-op stores against the pin.
const std = @import("std");
const cache = @import("../step_cache.zig");
const engine_store = @import("../engine_store.zig");

/// Renders each reported failure while its borrowed text is still valid.
pub const Observed = struct {
    buffer: [512]u8 = undefined,
    message: []const u8 = "",
    code: ?cache.CacheStoreErrorCode = null,
    count: usize = 0,

    pub fn reporter(seen: *Observed) cache.Reporter {
        return .{ .context = seen, .failed = failed };
    }

    fn failed(context: ?*anyopaque, failure: cache.Failure) void {
        const seen: *Observed = @ptrCast(@alignCast(context.?));
        seen.code = failure.code();
        seen.message = std.fmt.bufPrint(&seen.buffer, "{f}", .{failure}) catch "message too long";
        seen.count += 1;
    }

    /// Checks the single failure reported since the last check.
    pub fn expect(seen: *Observed, code: cache.CacheStoreErrorCode, message: []const u8) !void {
        defer seen.count = 0;
        try std.testing.expectEqualStrings(message, seen.message);
        try std.testing.expectEqual(code, seen.code.?);
        try std.testing.expectEqual(@as(usize, 1), seen.count);
    }

    pub fn expectFailure(seen: *Observed, failure: cache.Failure) !void {
        var buffer: [512]u8 = undefined;
        try seen.expect(failure.code(), try std.fmt.bufPrint(&buffer, "{f}", .{failure}));
    }
};

pub fn repeat(comptime text: []const u8, comptime count: usize) *const [text.len * count]u8 {
    const copies: [count][text.len]u8 = @splat(text[0..text.len].*);
    return comptime @ptrCast(&copies);
}

const by: cache.RecordedBy = .{ .run_id = "run", .event_seq = 0 };
const Value = std.json.Value;

fn entryOf(result: Value, meta: Value) cache.CacheEntry {
    return .{ .key_digest = "key", .result = result, .meta = meta, .created_at_ms = 0, .recorded_by = by };
}

fn nested(arena: std.mem.Allocator, depth: usize) !Value {
    var value: Value = .null;
    for (0..depth) |_| {
        var array: std.json.Array = .init(arena);
        try array.append(value);
        value = .{ .array = array };
    }
    return value;
}

fn filled(arena: std.mem.Allocator, byte: u8, count: usize) ![]const u8 {
    const text = try arena.alloc(u8, count);
    @memset(text, byte);
    return text;
}

fn keyed(arena: std.mem.Allocator, key: []const u8) !Value {
    var object: std.json.ObjectMap = .empty;
    try object.put(arena, key, .null);
    return .{ .object = object };
}

test "a publication names the field and the bound that refused it" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var arena_state: std.heap.ArenaAllocator = .init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var seen: Observed = .{};
    const Accept = struct {
        fn put(_: *const anyopaque, _: std.mem.Allocator, _: std.Io, _: cache.CacheEntry) cache.CacheStoreError!cache.PutResult {
            return .inserted;
        }
    };
    const tier: cache.NoopCacheStore = .{ .overrides = .{ .put = Accept.put } };
    const combined: cache.CombinedCacheStore = .{ .local = tier.service(), .remote = tier.service(), .failures = seen.reporter() };
    const store = combined.service();
    var zeros: std.json.Array = .init(arena);
    try zeros.appendNTimes(.{ .integer = 0 }, cache.maximum_json_nodes - 1);
    try std.testing.expectEqual(cache.PutResult.inserted, try store.put(allocator, io, entryOf(.{ .array = zeros }, .null)));
    try zeros.append(.null);

    // Produced by CacheStore.snapshotEntry and CacheStore.encodeCanonical at
    // 22e35152356d4d1a9f46e8e93a26be620af7a1a6.
    const cases = [_]struct { cache.CacheEntry, []const u8 }{
        .{ entryOf(.{ .float = std.math.nan(f64) }, .null), "result contains a non-finite number" },
        .{ entryOf(.null, .{ .float = std.math.inf(f64) }), "meta contains a non-finite number" },
        .{ entryOf(.{ .string = "\xed\xa0\x80" }, .{ .float = std.math.nan(f64) }), "result contains unbounded or ill-formed text" },
        .{ entryOf(.{ .string = try filled(arena, 'a', cache.maximum_json_bytes - 1) }, .null), "result contains unbounded or ill-formed text" },
        .{ entryOf(try keyed(arena, "\xed\xa0\x80"), .null), "result contains an unbounded or ill-formed object key" },
        .{ entryOf(try keyed(arena, try filled(arena, 'a', 16 * 1024 - 1)), .null), "result contains an unbounded or ill-formed object key" },
        .{ entryOf(try keyed(arena, try filled(arena, '"', 8 * 1024)), .null), "result contains an unbounded or ill-formed object key" },
        .{ entryOf(try nested(arena, cache.maximum_json_depth + 1), .null), "result exceeds the maximum JSON depth of 128" },
        .{ entryOf(.{ .array = zeros }, .null), "result contains more than 100000 JSON values" },
        .{ .{ .key_digest = "a/b", .result = .null, .meta = .null, .created_at_ms = 0, .recorded_by = by }, "cache entry violates the persistence contract" },
        .{ .{ .key_digest = "", .result = .{ .float = std.math.nan(f64) }, .meta = .null, .created_at_ms = 0, .recorded_by = by }, "result contains a non-finite number" },
        .{ .{ .key_digest = "key", .result = .null, .meta = .null, .created_at_ms = 1 << 53, .recorded_by = by }, "cache entry violates the persistence contract" },
        .{ .{ .key_digest = "key", .result = .null, .meta = .null, .created_at_ms = 0, .recorded_by = .{ .run_id = "", .event_seq = 0 } }, "cache entry violates the persistence contract" },
    };
    for (cases) |case| {
        try std.testing.expectError(error.InvalidCache, store.put(allocator, io, case[0]));
        try seen.expect(.invalid_cache, case[1]);
    }
    for ([_]Value{
        try keyed(arena, try filled(arena, 'a', 16 * 1024 - 2)),
        try keyed(arena, try filled(arena, '"', 8 * 1024 - 1)),
        try nested(arena, cache.maximum_json_depth),
        .{ .string = try filled(arena, 'a', cache.maximum_json_bytes - 2) },
    }) |value| try std.testing.expectEqual(cache.PutResult.inserted, try store.put(allocator, io, entryOf(value, .null)));
    try std.testing.expectEqual(@as(usize, 0), seen.count);
}

test "a whole entry encodes in the canonical wire form a publication sends" {
    const allocator = std.testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const bytes = try cache.encodeEntryCanonical(allocator, entryOf(try keyed(arena.allocator(), "a"), .{ .integer = 1 }));
    defer allocator.free(bytes);
    try std.testing.expectEqualStrings(
        "{\"createdAtMs\":0,\"keyDigest\":\"key\",\"meta\":1,\"recordedEventSeq\":0,\"recordedRunId\":\"run\",\"result\":{\"a\":null}}",
        bytes,
    );
    // Each field may fill its own depth, but both share one byte bound.
    const deep = try cache.encodeEntryCanonical(allocator, entryOf(try nested(arena.allocator(), 128), try nested(arena.allocator(), 128)));
    allocator.free(deep);
    const half: Value = .{ .string = try filled(arena.allocator(), 'a', cache.maximum_json_bytes / 2) };
    try std.testing.expectError(error.InvalidCache, cache.encodeEntryCanonical(allocator, entryOf(half, half)));
}

test "a no-op store refuses each operation it was not given" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var seen: Observed = .{};
    const Swept = struct {
        fn sweep(context: *const anyopaque, _: std.mem.Allocator, _: std.Io, _: u64, _: cache.SweepOptions) cache.CacheStoreError!usize {
            const count: *const usize = @ptrCast(@alignCast(context));
            return count.*;
        }

        fn head(_: *const anyopaque, _: std.mem.Allocator, _: std.Io, _: cache.CacheEntry) cache.CacheStoreError!cache.PutResult {
            return .conflict;
        }
    };
    const empty: cache.NoopCacheStore = .{ .failures = seen.reporter() };
    const store = empty.service();
    // Nothing is validated first, so even an empty key is merely unavailable.
    try std.testing.expectError(error.Unknown, store.get(allocator, io, "", .{}));
    try seen.expect(.unknown, "get is unavailable");
    try std.testing.expectError(error.Unknown, store.put(allocator, io, entryOf(.null, .null)));
    try seen.expect(.unknown, "put is unavailable");
    try std.testing.expectError(error.Unknown, store.evict(allocator, io, "key", .{}));
    try seen.expect(.unknown, "evict is unavailable");
    try std.testing.expectError(error.Unknown, store.sweepExpired(allocator, io, 0, .{}));
    try seen.expect(.unknown, "sweepExpired is unavailable");
    try std.testing.expectEqual(null, try store.importHead(allocator, io, entryOf(.null, .null)));

    const swept: usize = 7;
    const partial: cache.NoopCacheStore = .{
        .context = &swept,
        .overrides = .{ .sweep_expired = Swept.sweep, .import_head = Swept.head },
        .failures = seen.reporter(),
    };
    try std.testing.expectEqual(@as(usize, 7), try partial.service().sweepExpired(allocator, io, 0, .{}));
    try std.testing.expectEqual(cache.PutResult.conflict, (try partial.service().importHead(allocator, io, entryOf(.null, .null))).?);
    try std.testing.expectEqual(@as(usize, 0), seen.count);
    try std.testing.expectError(error.Unknown, partial.service().get(allocator, io, "key", .{}));
    try seen.expect(.unknown, "get is unavailable");
}

/// One namespace held in memory, or a storage failure.
const Storage = struct {
    bytes: ?[]const u8 = null,
    failure: ?engine_store.StoreError = null,

    const vtable: engine_store.Store.VTable = .{ .load = load, .commit = commit };

    fn service(storage: *const Storage) engine_store.Store {
        return .{ .context = storage, .vtable = &vtable };
    }

    fn load(context: *const anyopaque, allocator: std.mem.Allocator, _: std.Io, _: []const u8) engine_store.StoreError!?engine_store.Snapshot {
        const storage: *const Storage = @ptrCast(@alignCast(context));
        if (storage.failure) |failure| return failure;
        const copy = try allocator.dupe(u8, storage.bytes orelse return null);
        return .{ .revision = 1, .bytes = copy, .storage = copy };
    }

    fn commit(_: *const anyopaque, _: std.mem.Allocator, _: std.Io, _: []const u8, _: ?u64, _: []const u8) engine_store.StoreError!u64 {
        return error.RevisionConflict;
    }
};

test "snapshot refusals name damaged payloads and never echo them" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var storage: Storage = .{};
    var seen: Observed = .{};
    const snapshots: cache.SnapshotStore = .{ .storage = storage.service(), .namespace = "n", .failures = seen.reporter() };
    const store = snapshots.service();

    const row =
        \\{{"version":1,"ledger":[],"heads":[{{"key_digest":"key","result_json":{f},"meta_json":{f},"created_at_ms":0,"recorded_by":{{"run_id":"run","event_seq":0}}}}]}}
    ;
    const damaged = [_]struct { []const u8, []const u8, []const u8 }{
        .{ "secret", "null", "could not decode result_json" },
        .{ "1", "", "could not decode meta_json" },
        .{ "\"\\ud800\"", "1e400", "result_json contains unbounded or ill-formed text" },
        .{ "1", "[1e400]", "meta_json contains a non-finite number" },
        .{ repeat("[", 129) ++ "0" ++ repeat("]", 129), "null", "result_json exceeds the maximum JSON depth of 128" },
    };
    for (damaged) |case| {
        const bytes = try std.fmt.allocPrint(allocator, row, .{ std.json.fmt(case[0], .{}), std.json.fmt(case[1], .{}) });
        defer allocator.free(bytes);
        storage.bytes = bytes;
        try std.testing.expectError(error.DecodeFailed, store.get(allocator, io, "key", .{}));
        try seen.expect(.decode_failed, case[2]);
    }

    storage.bytes = "{\"version\":2,\"heads\":[],\"ledger\":[]}";
    try std.testing.expectError(error.DecodeFailed, store.get(allocator, io, "key", .{}));
    try seen.expect(.decode_failed, "could not decode the step cache snapshot");
    storage.bytes = null;
    try std.testing.expectError(error.PersistenceFailed, store.put(allocator, io, entryOf(.null, .null)));
    try seen.expect(.persistence_failed, "cache persistence failed");
    storage.failure = error.StateTooLarge;
    try std.testing.expectError(error.Constraint, store.get(allocator, io, "key", .{}));
    try seen.expect(.constraint, "cache persistence failed");
    storage.failure = error.Canceled;
    try std.testing.expectError(error.Canceled, store.get(allocator, io, "key", .{}));
    try std.testing.expectEqual(@as(usize, 0), seen.count);

    try std.testing.expectError(error.InvalidCache, snapshots.rebuildHeads(allocator, io, &.{.{ .key_digest = "key", .recorded_by = .{ .run_id = "", .event_seq = 0 } }}));
    try seen.expect(.invalid_cache, "rebuild candidate violates the provenance contract");
    const twice: cache.RecordedRef = .{ .key_digest = "key", .recorded_by = by };
    try std.testing.expectError(error.InvalidCache, snapshots.rebuildHeads(allocator, io, &.{ twice, twice }));
    try seen.expect(.invalid_cache, "rebuild candidates name one key twice");
}

test "a combined store reports its own refusals and leaves a tier's to that tier" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var own: Observed = .{};
    var shared: Observed = .{};
    const storage: Storage = .{};
    const local: cache.SnapshotStore = .{ .storage = storage.service(), .namespace = "n" };
    const remote: cache.NoopCacheStore = .{ .failures = shared.reporter() };
    const combined: cache.CombinedCacheStore = .{ .local = local.service(), .remote = remote.service(), .failures = own.reporter() };
    try std.testing.expectEqual(null, try combined.service().get(allocator, io, "key", .{}));
    try std.testing.expectEqual(@as(usize, 0), own.count);
    try shared.expect(.unknown, "get is unavailable");
    const unsafe: cache.GetOptions = .{ .max_age_ms = std.math.maxInt(u64), .recorded_by = .{ .run_id = "", .event_seq = 0 } };
    try std.testing.expectError(error.InvalidCache, combined.service().get(allocator, io, "key", unsafe));
    try own.expect(.invalid_cache, "maxAgeMs must be a non-negative safe integer");
}
