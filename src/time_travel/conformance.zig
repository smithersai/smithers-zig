const std = @import("std");
const travel = @import("../time_travel.zig");
const journal = @import("../journal.zig");
const cache = @import("../step_cache.zig");
const storage = @import("../engine_store.zig");

const position: travel.Position = .{ .run_id = "run", .frame = .{ .lineage_id = "lineage", .seq = 0 } };
const projection: travel.Projection(u64) = .{ .initial = 1, .reduce_fn = reduce };

fn reduce(_: ?*anyopaque, state: u64, entry: journal.Entry, sealed: ?std.json.Value) travel.TimeTravelError!u64 {
    if (sealed) |value| {
        if (value != .integer or value.integer < 0) return error.Invalid;
        return @intCast(value.integer);
    }
    return state * 10 + entry.seq;
}

fn record(seq: journal.Seq, id: []const u8, meta: []const u8) journal.Entry {
    return .{
        .run_id = "run",
        .seq = seq,
        .event_id = id,
        .source_id = "engine",
        .source_seq = seq,
        .emitted_at_ms = 1,
        .event_type = "projection",
        .payload_json = "null",
        .meta_json = meta,
    };
}

const Page = struct { entries: []const journal.Entry, has_more: bool = false, after: ?journal.Seq = null };
const Reader = struct {
    pages: []const Page,
    calls: *usize,
    failure: ?journal.JournalError = null,
    checkpoint: ?journal.Seq = null,

    fn service(reader: *const Reader) travel.JournalReader {
        return .{ .context = reader, .entries_fn = entries };
    }

    fn entries(context: *const anyopaque, _: std.Io, allocator: std.mem.Allocator, query: journal.EntriesOptions, detail: *journal.ErrorDetail) journal.JournalError!journal.EntriesPage {
        const reader: *const Reader = @ptrCast(@alignCast(context));
        const index = reader.calls.*;
        reader.calls.* += 1;
        if (reader.failure) |failure| {
            detail.checkpoint_seq = reader.checkpoint;
            return failure;
        }
        if (index >= reader.pages.len) return error.ReadFailed;
        const page = reader.pages[index];
        if (page.after != query.after) return error.ReadFailed;
        return .{ .arena = .init(allocator), .entries = page.entries, .has_more = page.has_more };
    }
};

fn absentCache(_: *const anyopaque, _: std.mem.Allocator, _: std.Io, _: []const u8, _: cache.GetOptions) cache.CacheStoreError!?cache.OwnedEntry {
    return null;
}

test "time-travel replay normalizes each page and folds only matching history through the frame" {
    const allocator = std.testing.allocator;
    var calls: usize = 0;
    const start = record(0, "start", "{\"lineageId\":\"lineage\"}");
    const sibling = record(1, "sibling", "{\"lineageId\":\"sibling\",\"cacheKey\":\"unused\"}");
    const reader: Reader = .{ .calls = &calls, .pages = &.{
        .{ .entries = &.{ sibling, start }, .has_more = true },
        .{ .entries = &.{ sibling, record(2, "metadata-optional", "{\"lineageId\":3,\"cacheKey\":null}"), record(4, "tail", "null") }, .after = 1, .has_more = true },
    } };
    const viewer: travel.ReadOnlyTimeTravel = .{
        .io = std.testing.io,
        .journal_reader = reader.service(),
        .cache_reader = .{ .context = &reader, .get_fn = absentCache },
    };
    const gap: travel.Position = .{ .run_id = "run", .frame = .{ .lineage_id = "lineage", .seq = 3 } };
    try std.testing.expectEqual(@as(u64, 102), try viewer.replay(allocator, gap, u64, projection, .{ .page_size = 3 }));
    try std.testing.expectEqual(@as(usize, 2), calls);
    calls = 0;
    try std.testing.expectError(error.LimitExceeded, viewer.replay(allocator, gap, u64, projection, .{ .max_history_entries = 2 }));
    try std.testing.expectEqual(@as(usize, 2), calls);
}

test "time-travel rejects malformed input before reading and refuses invalid continuation pages" {
    const allocator = std.testing.allocator;
    var calls: usize = 0;
    const first = record(0, "first", "{\"lineageId\":\"lineage\"}");
    var reader: Reader = .{ .calls = &calls, .pages = &.{.{ .entries = &.{}, .has_more = true }} };
    const viewer: travel.ReadOnlyTimeTravel = .{
        .io = std.testing.io,
        .journal_reader = reader.service(),
        .cache_reader = .{ .context = &reader, .get_fn = absentCache },
    };
    try std.testing.expectError(error.Invalid, viewer.replay(allocator, position, u64, projection, .{ .page_size = 0 }));
    try std.testing.expectError(error.Invalid, viewer.replay(allocator, position, u64, projection, .{ .page_size = journal.max_entries_limit + 1 }));
    try std.testing.expectError(error.Invalid, viewer.replay(allocator, position, u64, projection, .{ .max_history_entries = 0 }));
    try std.testing.expectError(error.Invalid, viewer.inspect(allocator, .{ .run_id = "", .frame = position.frame }, u64, projection));
    try std.testing.expectEqual(@as(usize, 0), calls);
    try std.testing.expectError(error.Invalid, viewer.inspect(allocator, position, u64, projection));
    try std.testing.expectEqual(@as(usize, 1), calls);

    calls = 0;
    reader.pages = &.{ .{ .entries = &.{first}, .has_more = true }, .{ .entries = &.{first}, .has_more = true, .after = 0 } };
    try std.testing.expectError(error.Invalid, viewer.inspect(allocator, position, u64, projection));
    try std.testing.expectEqual(@as(usize, 2), calls);

    calls = 0;
    reader.pages = &.{.{ .entries = &.{ first, record(0, "different", "null") } }};
    try std.testing.expectError(error.Invalid, viewer.inspect(allocator, position, u64, projection));
    try std.testing.expectEqual(@as(usize, 1), calls);

    calls = 0;
    reader.pages = &.{ .{ .entries = &.{record(2, "advanced", "null")}, .has_more = true }, .{ .entries = &.{first}, .after = 2 } };
    try std.testing.expectError(error.Invalid, viewer.inspect(allocator, .{ .run_id = "run", .frame = .{ .lineage_id = "lineage", .seq = 5 } }, u64, projection));
    try std.testing.expectEqual(@as(usize, 2), calls);
}

test "time-travel refuses absent lineage, frames past the tail, and compacted evidence" {
    const allocator = std.testing.allocator;
    var calls: usize = 0;
    var reader: Reader = .{ .calls = &calls, .pages = &.{.{ .entries = &.{} }} };
    const viewer: travel.ReadOnlyTimeTravel = .{
        .io = std.testing.io,
        .journal_reader = reader.service(),
        .cache_reader = .{ .context = &reader, .get_fn = absentCache },
    };
    try std.testing.expectError(error.NotFound, viewer.inspect(allocator, position, u64, projection));
    calls = 0;
    reader.pages = &.{.{ .entries = &.{record(0, "sibling", "{\"lineageId\":\"sibling\"}")} }};
    try std.testing.expectError(error.NotFound, viewer.inspect(allocator, position, u64, projection));
    calls = 0;
    reader.pages = &.{.{ .entries = &.{record(0, "actual", "{\"lineageId\":\"lineage\"}")} }};
    try std.testing.expectError(error.NotFound, viewer.inspect(allocator, .{ .run_id = "run", .frame = .{ .lineage_id = "lineage", .seq = 1 } }, u64, projection));
    calls = 0;
    reader.failure = error.Compacted;
    reader.checkpoint = 11;
    var detail: travel.ErrorDetail = .{};
    try std.testing.expectError(error.NotFound, viewer.replayWithDetail(allocator, position, u64, projection, .{}, &detail));
    try std.testing.expectEqual(@as(?journal.Seq, 11), detail.checkpoint_seq);
    reader.failure = error.ReadFailed;
    try std.testing.expectError(error.Unknown, viewer.replayWithDetail(allocator, position, u64, projection, .{}, &detail));
    try std.testing.expect(detail.checkpoint_seq == null);
    reader.failure = error.Canceled;
    try std.testing.expectError(error.Canceled, viewer.inspect(allocator, position, u64, projection));
}

test "time-travel requires engine history to match its admitted version, source, and lineage" {
    const allocator = std.testing.allocator;
    var calls: usize = 0;
    var typed = record(0, "engine-event", "{\"lineageId\":\"diagnostic\"}");
    typed.event_type = journal.engine_event.attempt_event_type;
    typed.payload_json =
        \\{"version":2,"lineage":{"kind":"root","runId":"run","lineageId":"lineage","rootRunId":"run","round":0,"parentRunId":null},"executionId":"run","stepKeyDigest":"dispatch","attempt":1,"lifecycle":{"state":"running","startedAtMs":10}}
    ;
    var records = [_]journal.Entry{typed};
    const reader: Reader = .{ .calls = &calls, .pages = &.{.{ .entries = &records }} };
    const viewer: travel.ReadOnlyTimeTravel = .{
        .io = std.testing.io,
        .journal_reader = reader.service(),
        .cache_reader = .{ .context = &reader, .get_fn = absentCache },
    };
    try std.testing.expectError(error.Invalid, viewer.inspect(allocator, position, u64, projection));
    calls = 0;
    var consumer: journal.engine_event.Consumer = .{
        .run_id = "run",
        .lineage_id = "lineage",
        .root_run_id = "run",
        .round = 0,
        .parent_run_id = null,
        .sources = &.{"engine"},
        .unknown = .ignore,
    };
    try std.testing.expectEqual(@as(u64, 10), try viewer.replay(allocator, position, u64, projection, .{ .engine_events = consumer }));
    calls = 0;
    consumer.sources = &.{"foreign"};
    try std.testing.expectError(error.Invalid, viewer.replay(allocator, position, u64, projection, .{ .engine_events = consumer }));
    calls = 0;
    consumer.sources = &.{"engine"};
    consumer.lineage_id = "foreign";
    try std.testing.expectError(error.Invalid, viewer.replay(allocator, position, u64, projection, .{ .engine_events = consumer }));
    calls = 0;
    consumer.lineage_id = "lineage";
    records[0].event_type = "flows.engine.v3.attempt-lifecycle";
    try std.testing.expectError(error.Invalid, viewer.replay(allocator, position, u64, projection, .{ .engine_events = consumer }));
}

test "time-travel reads original cache provenance after the shared head is replaced" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const file: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    const local: cache.SnapshotStore = .{ .storage = file.service(), .namespace = "replay-test" };
    const cache_store = local.service();
    var memory: journal.MemoryStore = .init(allocator);
    defer memory.deinit();
    const log: journal.Journal = .{ .io = io, .store = memory.store(), .redactor = .structural, .digest = .standard };
    const viewer: travel.ReadOnlyTimeTravel = .{
        .io = io,
        .journal_reader = .fromJournal(&log),
        .cache_reader = .fromCache(&cache_store),
    };
    const metadata = try std.json.parseFromSlice(std.json.Value, allocator, "{\"lineageId\":\"lineage\",\"cacheKey\":\"durable-key\"}", .{});
    defer metadata.deinit();
    _ = try log.emitDurableUnfenced(allocator, .{
        .run_id = "run",
        .source_id = "source",
        .event_type = "projection",
        .payload = .null,
        .meta = metadata.value,
    });
    var entry: cache.CacheEntry = .{
        .key_digest = "durable-key",
        .recorded_by = .{ .run_id = "run", .event_seq = 0 },
        .result = .{ .integer = 42 },
        .meta = .null,
        .created_at_ms = 0,
    };
    try std.testing.expectEqual(@as(u64, 10), try viewer.inspect(allocator, position, u64, projection));
    _ = try cache_store.put(allocator, io, entry);
    try std.testing.expectEqual(@as(u64, 42), try viewer.inspect(allocator, position, u64, projection));
    try std.testing.expect(try cache_store.evict(allocator, io, entry.key_digest, .{}));
    entry.result = .{ .integer = 99 };
    entry.recorded_by = .{ .run_id = "other", .event_seq = 0 };
    _ = try cache_store.put(allocator, io, entry);
    try std.testing.expectEqual(@as(u64, 42), try viewer.inspect(allocator, position, u64, projection));
}

test "time-travel requests exact sealed evidence and propagates read and projection failures" {
    const FailingCache = struct {
        fn get(_: *const anyopaque, _: std.mem.Allocator, _: std.Io, key: []const u8, options: cache.GetOptions) cache.CacheStoreError!?cache.OwnedEntry {
            const by = options.recorded_by orelse return error.InvalidCache;
            if (!std.mem.eql(u8, key, "sealed") or !by.eql(.{ .run_id = "run", .event_seq = 0 })) return error.InvalidCache;
            return error.Canceled;
        }

        fn reject(_: ?*anyopaque, _: u64, _: journal.Entry, _: ?std.json.Value) travel.TimeTravelError!u64 {
            return error.Irreversible;
        }
    };
    var calls: usize = 0;
    const reader: Reader = .{ .calls = &calls, .pages = &.{.{ .entries = &.{record(0, "cached", "{\"lineageId\":\"lineage\",\"cacheKey\":\"sealed\"}")} }} };
    var viewer: travel.ReadOnlyTimeTravel = .{
        .io = std.testing.io,
        .journal_reader = reader.service(),
        .cache_reader = .{ .context = &reader, .get_fn = FailingCache.get },
    };
    try std.testing.expectError(error.Canceled, viewer.inspect(std.testing.allocator, position, u64, projection));
    calls = 0;
    viewer.cache_reader.get_fn = absentCache;
    try std.testing.expectError(error.Irreversible, viewer.inspect(std.testing.allocator, position, u64, .{ .initial = 0, .reduce_fn = FailingCache.reject }));
}
