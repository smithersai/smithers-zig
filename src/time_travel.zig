//! Historical projections over the journal and the provenance-aware step cache.
const std = @import("std");
const journal = @import("journal.zig");
const cache = @import("step_cache.zig");

const Allocator = std.mem.Allocator;
pub const max_safe_integer = (1 << 53) - 1;
pub const default_max_history_entries = 100_000;
pub const default_page_size = 100;
pub const fork_created_event_type = "flows.time-travel.fork-created";

pub const TimeTravelError = Allocator.Error || std.Io.Cancelable || error{
    Busy,
    LiveParent,
    LiveChild,
    NotFound,
    Invalid,
    AlreadyCrossed,
    RateLimited,
    CompensationFailed,
    Irreversible,
    FenceLost,
    LimitExceeded,
    Unknown,
};

pub const TimeTravelErrorCode = enum {
    busy,
    live_parent,
    live_child,
    not_found,
    invalid,
    already_crossed,
    rate_limited,
    compensation_failed,
    irreversible,
    fence_lost,
    limit_exceeded,
    unknown,

    pub const tag = "@smthrs/time-travel/TimeTravelError";
};

pub fn errorCode(err: TimeTravelError) ?TimeTravelErrorCode {
    return switch (err) {
        error.Busy => .busy,
        error.LiveParent => .live_parent,
        error.LiveChild => .live_child,
        error.NotFound => .not_found,
        error.Invalid => .invalid,
        error.AlreadyCrossed => .already_crossed,
        error.RateLimited => .rate_limited,
        error.CompensationFailed => .compensation_failed,
        error.Irreversible => .irreversible,
        error.FenceLost => .fence_lost,
        error.LimitExceeded => .limit_exceeded,
        error.Unknown => .unknown,
        error.OutOfMemory, error.Canceled => null,
    };
}

pub const Frame = struct { lineage_id: []const u8, seq: journal.Seq };
pub const Position = struct { run_id: journal.RunId, frame: Frame };
pub const LineageEdgeKind = enum { child, fork, continuation };
pub const LineageEdge = struct {
    parent_run_id: journal.RunId,
    parent_seq: journal.Seq,
    child_run_id: journal.RunId,
    kind: LineageEdgeKind,
    attached: bool,
};
pub const ForkCreated = struct {
    parent_run_id: journal.RunId,
    fork_journal_offset: journal.Seq,
    child_run_id: journal.RunId,
};
pub const TimeTravelStore = @import("time_travel/fork_store.zig").TimeTravelStore;
pub const SqlTimeTravelStore = @import("time_travel/fork_store.zig").SqlTimeTravelStore;
pub const ForkIntent = @import("time_travel/fork_store.zig").ForkIntent;
pub const ForkIntents = @import("time_travel/fork_store.zig").ForkIntents;
pub const ForkCommitStatus = @import("time_travel/fork_store.zig").ForkCommitStatus;
pub const rewind_store = @import("time_travel/rewind_store.zig");
pub const sql_run_quarantine = @import("time_travel/rewind_quarantine.zig").sql_run_quarantine;
pub const NativeRunQuarantine = @import("time_travel/native_run_quarantine.zig").NativeRunQuarantine;
pub const archive_store = @import("time_travel/archive_store.zig");
pub const effect_boundary = @import("time_travel/effect_boundary.zig");
pub const compensation_handlers = @import("time_travel/compensation_handlers.zig");
pub const Operation = @import("time_travel/operation.zig").Operation;
pub const Refusal = @import("time_travel/operation.zig").Refusal;
pub const BlockedEffect = @import("time_travel/operation.zig").BlockedEffect;
pub const Descendants = @import("time_travel/lineage_tree.zig").Descendants;
pub const descendants = @import("time_travel/lineage_tree.zig").descendants;
pub const RunHistory = @import("time_travel/journal_pages.zig").History;
pub const snapshot_projector = @import("time_travel/snapshot_projector.zig");
pub const history_store = @import("time_travel/history_store.zig");
pub const HistoryStore = history_store.HistoryStore;
pub const memory_store = @import("time_travel/memory_store.zig");
pub const MemoryStore = memory_store.MemoryStore;
pub const Runs = @import("time_travel/runs.zig").Runs;
pub const Workspace = @import("time_travel/workspace.zig").Workspace;
pub const compensation = @import("time_travel/compensation.zig");
pub const rewind_audit = @import("time_travel/rewind_audit.zig");
pub const rewind = @import("time_travel/rewind.zig");
pub const fork = @import("time_travel/fork.zig");
pub const recovery = @import("time_travel/recovery.zig");
pub const Services = @import("time_travel/services.zig").Services;
pub const TimeTravel = @import("time_travel/service.zig").TimeTravel;
pub const Options = @import("time_travel/service.zig").Options;
pub const ForkOptions = @import("time_travel/service.zig").ForkOptions;
pub const RewindOptions = @import("time_travel/service.zig").RewindOptions;
pub const Lease = @import("time_travel/lease.zig").Lease;
pub const Clock = @import("time_travel/lease.zig").Clock;
pub const testing = if (@import("builtin").is_test) struct {
    pub const sqliteStoreConformance = @import("time_travel/store_conformance.zig").sqliteStoreConformance;
    pub const sqliteRewindConformance = @import("time_travel/rewind_conformance.zig").sqliteRewindConformance;
    pub const sqliteArchiveConformance = @import("time_travel/archive_conformance.zig").sqliteArchiveConformance;
    pub const sqliteNativeQuarantineConformance = @import("time_travel/native_quarantine_conformance.zig").sqliteNativeQuarantineConformance;
} else void;

pub const ReplayOptions = struct {
    page_size: ?usize = null,
    max_history_entries: ?usize = null,
    engine_events: ?journal.engine_event.Consumer = null,
};

/// When compaction prevents a complete projection this contains its checkpoint.
pub const ErrorDetail = struct { checkpoint_seq: ?journal.Seq = null };

pub fn Projection(comptime State: type) type {
    return struct {
        initial: State,
        context: ?*anyopaque = null,
        /// Entry and sealed data are borrowed through this call. Copy any data retained in State.
        reduce_fn: *const fn (?*anyopaque, State, journal.Entry, ?std.json.Value) TimeTravelError!State,
    };
}

pub const JournalReader = struct {
    context: *const anyopaque,
    entries_fn: *const fn (*const anyopaque, std.Io, Allocator, journal.EntriesOptions, *journal.ErrorDetail) journal.JournalError!journal.EntriesPage,

    pub fn fromJournal(log: *const journal.Journal) JournalReader {
        return .{ .context = log, .entries_fn = read };
    }

    fn read(context: *const anyopaque, io: std.Io, allocator: Allocator, options: journal.EntriesOptions, detail: *journal.ErrorDetail) journal.JournalError!journal.EntriesPage {
        var log = @as(*const journal.Journal, @ptrCast(@alignCast(context))).*;
        log.io = io;
        return log.entriesWithDetail(allocator, options, detail);
    }
};

pub const CacheReader = struct {
    context: *const anyopaque,
    get_fn: *const fn (*const anyopaque, Allocator, std.Io, []const u8, cache.GetOptions) cache.CacheStoreError!?cache.OwnedEntry,

    pub fn fromCache(store: *const cache.CacheStore) CacheReader {
        return .{ .context = store, .get_fn = get };
    }

    fn get(context: *const anyopaque, allocator: Allocator, io: std.Io, key: []const u8, options: cache.GetOptions) cache.CacheStoreError!?cache.OwnedEntry {
        const store: *const cache.CacheStore = @ptrCast(@alignCast(context));
        return store.get(allocator, io, key, options);
    }
};

pub const ReadOnlyTimeTravel = struct {
    io: std.Io,
    journal_reader: JournalReader,
    cache_reader: CacheReader,
    max_history_entries: usize = default_max_history_entries,

    pub fn inspect(service: ReadOnlyTimeTravel, allocator: Allocator, position: Position, comptime State: type, projection: Projection(State)) TimeTravelError!State {
        return service.replay(allocator, position, State, projection, .{});
    }

    pub fn replay(service: ReadOnlyTimeTravel, allocator: Allocator, position: Position, comptime State: type, projection: Projection(State), options: ReplayOptions) TimeTravelError!State {
        return service.replayWithDetail(allocator, position, State, projection, options, null);
    }

    pub fn replayWithDetail(
        service: ReadOnlyTimeTravel,
        allocator: Allocator,
        position: Position,
        comptime State: type,
        projection: Projection(State),
        options: ReplayOptions,
        detail: ?*ErrorDetail,
    ) TimeTravelError!State {
        if (detail) |out| out.* = .{};
        const frame = position.frame;
        if (frame.lineage_id.len == 0 or !std.unicode.utf8ValidateSlice(frame.lineage_id) or frame.seq > max_safe_integer) return error.Invalid;
        const limit = options.max_history_entries orelse service.max_history_entries;
        if (limit == 0 or limit > max_safe_integer) return error.Invalid;
        var query: journal.EntriesOptions = .{ .run_id = position.run_id, .limit = options.page_size orelse default_page_size };
        query.validate() catch return error.Invalid;

        var ids = std.heap.ArenaAllocator.init(allocator);
        defer ids.deinit();
        const keys = ids.allocator();
        var seen: std.AutoHashMapUnmanaged(journal.Seq, []const u8) = .empty;
        defer seen.deinit(allocator);
        var state = projection.initial;
        var matched_lineage = false;
        var tail: ?journal.Seq = null;
        pages: while (true) {
            var page = try service.readPage(allocator, query, detail);
            defer page.deinit();
            const records = try orderedEntries(&page, position.run_id, query.limit);
            for (records) |entry| {
                if (seen.get(entry.seq)) |id| {
                    if (!std.mem.eql(u8, id, entry.event_id)) return error.Invalid;
                    continue;
                }
                if (tail) |previous| if (entry.seq < previous) return error.Invalid;
                tail = entry.seq;
                if (entry.seq > frame.seq) break :pages;
                if (seen.count() >= limit) return error.LimitExceeded;
                try seen.put(allocator, entry.seq, try keys.dupe(u8, entry.event_id));

                const meta = std.json.parseFromSlice(std.json.Value, allocator, entry.meta_json, .{}) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.Invalid,
                };
                defer meta.deinit();
                const lineage = try entryLineage(allocator, entry, position, options.engine_events, meta.value);
                if (lineage) |id| {
                    if (!std.mem.eql(u8, id, frame.lineage_id)) continue;
                    matched_lineage = true;
                }
                const key = field(meta.value, "cacheKey") orelse {
                    state = try projection.reduce_fn(projection.context, state, entry, null);
                    continue;
                };
                var sealed = try service.readSealed(allocator, position.run_id, entry.seq, key);
                defer if (sealed) |*owned| owned.deinit();
                state = try projection.reduce_fn(projection.context, state, entry, if (sealed) |owned| owned.value.result else null);
            }
            if (!page.has_more) break;
            if (records.len == 0) return error.Invalid;
            const next = records[records.len - 1].seq;
            if (query.after) |previous| if (next <= previous) return error.Invalid;
            query.after = next;
        }
        if (!matched_lineage or frame.seq > (tail orelse return error.NotFound)) return error.NotFound;
        return state;
    }

    fn readPage(service: ReadOnlyTimeTravel, allocator: Allocator, query: journal.EntriesOptions, detail: ?*ErrorDetail) TimeTravelError!journal.EntriesPage {
        const reader = service.journal_reader;
        var refusal: journal.ErrorDetail = .{};
        return reader.entries_fn(reader.context, service.io, allocator, query, &refusal) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |failure| return failure,
            error.Compacted => if (refusal.checkpoint_seq) |seq| {
                if (detail) |out| out.checkpoint_seq = seq;
                return error.NotFound;
            } else return error.Unknown,
            else => return error.Unknown,
        };
    }

    fn readSealed(service: ReadOnlyTimeTravel, allocator: Allocator, run_id: journal.RunId, seq: journal.Seq, key: []const u8) TimeTravelError!?cache.OwnedEntry {
        const reader = service.cache_reader;
        return reader.get_fn(reader.context, allocator, service.io, key, .{
            .recorded_by = .{ .run_id = run_id, .event_seq = seq },
        }) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |failure| return failure,
            else => return error.Unknown,
        };
    }
};

fn orderedEntries(page: *journal.EntriesPage, run_id: journal.RunId, limit: usize) TimeTravelError![]const journal.Entry {
    const records = page.entries;
    if (records.len > limit) return error.Invalid;
    var sorted = true;
    for (records, 0..) |entry, index| {
        if (entry.seq > journal.max_sequence or entry.event_id.len == 0 or !std.mem.eql(u8, entry.run_id, run_id)) return error.Invalid;
        if (index != 0 and entry.seq < records[index - 1].seq) sorted = false;
    }
    if (sorted) return records;
    const copy = try page.arena.allocator().dupe(journal.Entry, records);
    std.mem.sort(journal.Entry, copy, {}, struct {
        fn lessThan(_: void, left: journal.Entry, right: journal.Entry) bool {
            return left.seq < right.seq;
        }
    }.lessThan);
    return copy;
}

fn field(meta: std.json.Value, name: []const u8) ?[]const u8 {
    if (meta != .object) return null;
    const value = meta.object.get(name) orelse return null;
    return if (value == .string and value.string.len != 0) value.string else null;
}

fn entryLineage(allocator: Allocator, entry: journal.Entry, position: Position, contract: ?journal.engine_event.Consumer, meta: std.json.Value) TimeTravelError!?[]const u8 {
    if (!versioned(entry.event_type)) return field(meta, "lineageId");
    const consumer = contract orelse return error.Invalid;
    if (!std.mem.eql(u8, consumer.run_id, position.run_id) or !std.mem.eql(u8, consumer.lineage_id, position.frame.lineage_id)) return error.Invalid;
    var decoded = journal.engine_event.decodeEntry(allocator, entry, consumer) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.Invalid,
    };
    defer decoded.deinit();
    return consumer.lineage_id;
}

fn versioned(event_type: []const u8) bool {
    const prefix = "flows.engine.v";
    if (!std.mem.startsWith(u8, event_type, prefix)) return false;
    var end: usize = prefix.len;
    while (end < event_type.len and std.ascii.isDigit(event_type[end])) : (end += 1) {}
    return end > prefix.len and (end == event_type.len or event_type[end] == '.');
}

test {
    _ = @import("time_travel/conformance.zig");
    _ = @import("time_travel/store_conformance.zig");
    _ = @import("time_travel/rewind_conformance.zig");
    _ = @import("time_travel/orchestration_conformance.zig");
    _ = @import("time_travel/orchestration_faults.zig");
}
