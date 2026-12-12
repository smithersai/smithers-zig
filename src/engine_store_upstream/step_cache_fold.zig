//! Rebuilds pinned step-cache heads from committed journal provenance.
const std = @import("std");
const canonical = @import("../canonical.zig");
const db = @import("../database.zig");
const journal = @import("../journal.zig");
const native_journal = @import("../journal_upstream_store.zig");
const cache = @import("../step_cache.zig");
const sql = @import("step_cache_fold_sql.zig");

const Allocator = std.mem.Allocator;
const Tx = db.Transaction;
const DbError = db.DatabaseError;
const Json = std.json.Value;

pub const event_type = "flows.engine.cache-provenance";
pub const projection_name = "flows.engine.step-cache";
pub const retiring_actions = [_][]const u8{ "expired", "stale_read_set", "replay_failed" };
pub const migrations = sql.migrations;
pub const Error = journal.JournalError || cache.CacheStoreError || DbError || error{FoldLimitExceeded};

pub const Limits = struct {
    page_size: usize = 512,
    max_runs: usize = 16_384,
    max_events: usize = 1_048_576,
    max_refs: usize = 131_072,
    max_ref_bytes: usize = 32 * 1024 * 1024,
    max_payload_bytes: usize = 2 * 1024 * 1024,

    fn validate(limits: Limits) Error!void {
        if (limits.page_size == 0 or limits.page_size > journal.max_entries_limit or
            limits.max_runs == 0 or limits.max_runs >= std.math.maxInt(i32) or limits.max_events == 0 or
            limits.max_refs == 0 or limits.max_refs >= std.math.maxInt(i32) or limits.max_ref_bytes == 0 or limits.max_payload_bytes == 0) return error.InvalidCache;
    }
};

/// The JavaScript payload accepts any numeric coordinate. Validation as a
/// durable cache reference happens only if it survives into the head set.
pub const Ref = struct {
    key_digest: []const u8,
    recorded_run_id: []const u8,
    recorded_event_seq: f64,
};

pub fn refId(allocator: Allocator, ref: Ref) Error![]u8 {
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    output.writer.writeByte('[') catch return error.OutOfMemory;
    try writeString(allocator, &output.writer, ref.key_digest);
    output.writer.writeByte(',') catch return error.OutOfMemory;
    try writeString(allocator, &output.writer, ref.recorded_run_id);
    output.writer.writeByte(',') catch return error.OutOfMemory;
    if (std.math.isFinite(ref.recorded_event_seq)) {
        canonical.writeNumber(&output.writer, ref.recorded_event_seq) catch |err| switch (err) {
            error.OutOfMemory, error.WriteFailed => return error.OutOfMemory,
            else => return error.InvalidCache,
        };
    } else {
        output.writer.writeAll("null") catch return error.OutOfMemory;
    }
    output.writer.writeByte(']') catch return error.OutOfMemory;
    return output.toOwnedSlice();
}

fn writeString(allocator: Allocator, writer: *std.Io.Writer, value: []const u8) Error!void {
    canonical.writeWith(allocator, writer, .{ .string = value }, .{ .lone_surrogates = .escape }) catch |err| switch (err) {
        error.OutOfMemory, error.WriteFailed => return error.OutOfMemory,
        else => return error.InvalidCache,
    };
}

const Mark = packed struct { admitted: bool = false, retired: bool = false };
const RefContext = struct {
    pub fn hash(_: RefContext, ref: Ref) u64 {
        var digest = std.hash.Wyhash.init(0);
        var width = ref.key_digest.len;
        digest.update(std.mem.asBytes(&width));
        digest.update(ref.key_digest);
        width = ref.recorded_run_id.len;
        digest.update(std.mem.asBytes(&width));
        digest.update(ref.recorded_run_id);
        const coordinate: u64 = @bitCast(normalized(ref.recorded_event_seq));
        digest.update(std.mem.asBytes(&coordinate));
        return digest.final();
    }

    pub fn eql(_: RefContext, left: Ref, right: Ref) bool {
        return normalized(left.recorded_event_seq) == normalized(right.recorded_event_seq) and
            equal(left.key_digest, right.key_digest) and equal(left.recorded_run_id, right.recorded_run_id);
    }
};

pub const State = struct {
    arena: std.heap.ArenaAllocator,
    limits: Limits,
    refs: std.HashMapUnmanaged(Ref, Mark, RefContext, 80) = .empty,
    events: usize = 0,
    bytes: usize = 0,
    admitted: usize = 0,
    retired: usize = 0,

    pub fn init(allocator: Allocator, limits: Limits) Error!State {
        try limits.validate();
        return .{ .arena = .init(allocator), .limits = limits };
    }

    pub fn deinit(state: *State) void {
        state.arena.deinit();
        state.* = undefined;
    }

    pub fn reduce(state: *State, entry: journal.Entry) Error!void {
        if (!equal(entry.event_type, event_type)) return;
        if (state.events == state.limits.max_events or entry.payload_json.len > state.limits.max_payload_bytes) return error.FoldLimitExceeded;
        const payload = canonical.parseLegacyDocument(state.arena.child_allocator, entry.payload_json, .{ .max_bytes = state.limits.max_payload_bytes }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.DecodeFailed,
        };
        defer payload.deinit();
        try state.add(payload.value);
        state.events += 1;
    }

    fn add(state: *State, value: Json) Error!void {
        if (value != .object) return;
        const fields = value.object;
        const action = text(fields.get("action")) orelse return;
        const admits = equal(action, "admitted");
        if (!admits and !retires(action)) return;
        const ref: Ref = .{
            .key_digest = text(fields.get("keyDigest")) orelse return,
            .recorded_run_id = text(fields.get("recordedRunId")) orelse return,
            .recorded_event_seq = sequence(fields.get("recordedEventSeq")) orelse return,
        };
        if (state.refs.getPtr(ref)) |mark| {
            state.record(mark, admits);
            return;
        }
        const width = ref.key_digest.len +| ref.recorded_run_id.len;
        if (state.refs.count() == state.limits.max_refs or width > state.limits.max_ref_bytes - state.bytes) return error.FoldLimitExceeded;
        const allocator = state.arena.allocator();
        const key = try allocator.dupe(u8, ref.key_digest);
        errdefer allocator.free(key);
        const run = try allocator.dupe(u8, ref.recorded_run_id);
        errdefer allocator.free(run);
        const known = try state.refs.getOrPut(allocator, .{ .key_digest = key, .recorded_run_id = run, .recorded_event_seq = ref.recorded_event_seq });
        known.value_ptr.* = .{};
        state.bytes += width;
        state.record(known.value_ptr, admits);
    }

    fn record(state: *State, mark: *Mark, admits: bool) void {
        if (admits) {
            if (!mark.admitted) state.admitted += 1;
            mark.admitted = true;
        } else {
            if (!mark.retired) state.retired += 1;
            mark.retired = true;
        }
    }

    /// The caller owns the returned slice. Its strings borrow the fold state.
    pub fn candidates(state: *const State, allocator: Allocator) Error![]cache.RecordedRef {
        var unique: std.StringHashMapUnmanaged(?Ref) = .empty;
        defer unique.deinit(allocator);
        var records = state.refs.iterator();
        while (records.next()) |entry| {
            if (!entry.value_ptr.admitted or entry.value_ptr.retired) continue;
            const ref = entry.key_ptr.*;
            const key = try unique.getOrPut(allocator, ref.key_digest);
            key.value_ptr.* = if (key.found_existing) null else ref;
        }
        var heads: std.ArrayList(cache.RecordedRef) = .empty;
        defer heads.deinit(allocator);
        var possible = unique.valueIterator();
        while (possible.next()) |entry| {
            const ref = entry.* orelse continue;
            const coordinate = ref.recorded_event_seq;
            if (!std.math.isFinite(coordinate) or coordinate < 0 or @trunc(coordinate) != coordinate or
                coordinate > @as(f64, @floatFromInt(std.math.maxInt(u53)))) return error.InvalidCache;
            const candidate: cache.RecordedRef = .{
                .key_digest = ref.key_digest,
                .recorded_by = .{ .run_id = ref.recorded_run_id, .event_seq = @intFromFloat(coordinate) },
            };
            try cache.validateKey(candidate.key_digest);
            try cache.validateRecordedBy(candidate.recorded_by);
            try heads.append(allocator, candidate);
        }
        std.mem.sort(cache.RecordedRef, heads.items, {}, less);
        return heads.toOwnedSlice(allocator);
    }
};

pub const Rebuilt = struct {
    runs: usize,
    compacted: usize,
    rewound: usize,
    admitted: usize,
    retired: usize,
    heads: usize,
};

pub const Pages = struct {
    context: ?*anyopaque,
    read: *const fn (?*anyopaque, native_journal.Store, *Tx, Allocator, journal.EntriesOptions) Error!journal.EntriesPage,

    pub const native: Pages = .{ .context = null, .read = readNative };

    fn readNative(_: ?*anyopaque, reader: native_journal.Store, tx: *Tx, allocator: Allocator, options: journal.EntriesOptions) Error!journal.EntriesPage {
        return reader.entriesInTransaction(tx, allocator, options, null);
    }
};

pub const Store = struct {
    journal_store: native_journal.Store,
    limits: Limits = .{},
    pages: Pages = .native,

    /// The journal, immutable recordings and heads share one database. The
    /// retained history must cover the recording and eviction decisions.
    pub fn rebuild(store: Store, allocator: Allocator) Error!Rebuilt {
        return store.run(null, allocator);
    }

    pub fn rebuildInTransaction(store: Store, tx: *Tx, allocator: Allocator) Error!Rebuilt {
        if (tx.writer != store.journal_store.writer or tx.poisoned) return error.InvalidTransaction;
        return store.run(tx, allocator);
    }

    fn run(store: Store, scope: ?*Tx, allocator: Allocator) Error!Rebuilt {
        try store.limits.validate();
        if (store.journal_store.writer.client.read_only) return error.InvalidTransaction;
        var operation: Operation = .{ .store = store, .allocator = allocator };
        const body: db.Body = .{ .context = &operation, .run = Operation.rebuild };
        const result = if (scope) |tx| tx.savepoint(body) else store.journal_store.writer.write(body);
        result catch |err| {
            if (err == error.InvalidStatement) if (operation.refusal) |problem| return problem;
            return err;
        };
        return operation.result orelse error.InvalidTransaction;
    }
};

const Operation = struct {
    store: Store,
    allocator: Allocator,
    result: ?Rebuilt = null,
    refusal: ?Error = null,

    fn rebuild(context: ?*anyopaque, tx: *Tx) DbError!void {
        const op: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        op.refusal = null;
        op.result = op.apply(tx) catch |err| switch (err) {
            error.OutOfMemory,
            error.Canceled,
            error.Busy,
            error.Constraint,
            error.DatabaseIo,
            error.Schema,
            error.UnsupportedBackend,
            error.UnknownDatabaseFailure,
            error.RollbackFailed,
            error.PublicationFailed,
            error.InvalidStatement,
            error.InvalidTransaction,
            => |problem| return problem,
            else => |problem| {
                op.refusal = problem;
                return error.InvalidStatement;
            },
        };
    }

    fn apply(op: *const Operation, tx: *Tx) Error!Rebuilt {
        try sql.holdSnapshot(tx);
        const poison = try sql.poison(tx);
        if (poison.compacted != 0 or poison.rewound != 0) return .{
            .runs = try sql.countRuns(tx, event_type),
            .compacted = poison.compacted,
            .rewound = poison.rewound,
            .admitted = 0,
            .retired = 0,
            .heads = try sql.replaceHeads(tx, &.{}),
        };

        var scratch: std.heap.ArenaAllocator = .init(op.allocator);
        defer scratch.deinit();
        const runs = try sql.listRuns(tx, scratch.allocator(), event_type, op.store.limits.max_runs);
        var state = try State.init(op.allocator, op.store.limits);
        defer state.deinit();
        for (runs) |id| try op.foldRun(tx, &state, id);
        const candidates = try state.candidates(scratch.allocator());
        return .{ .runs = runs.len, .compacted = 0, .rewound = 0, .admitted = state.admitted, .retired = state.retired, .heads = try sql.replaceHeads(tx, candidates) };
    }

    fn foldRun(op: *const Operation, tx: *Tx, state: *State, id: []const u8) Error!void {
        const reader = op.store.pages;
        const limit = op.store.limits.page_size;
        var after: ?journal.Seq = null;
        while (true) {
            try tx.writer.io.checkCancel();
            var page = try reader.read(reader.context, op.store.journal_store, tx, op.allocator, .{
                .run_id = id,
                .event_types = &.{event_type},
                .after = after,
                .limit = limit,
            });
            defer page.deinit();
            if (page.entries.len > limit or (page.has_more and page.entries.len == 0)) return error.ReadFailed;
            for (page.entries) |entry| {
                if (!equal(entry.run_id, id) or !equal(entry.event_type, event_type)) return error.DecodeFailed;
                if (entry.seq > journal.max_sequence) return error.DecodeFailed;
                if (after) |cursor| if (entry.seq <= cursor) return error.DecodeFailed;
                try state.reduce(entry);
                after = entry.seq;
            }
            if (!page.has_more) return;
        }
    }
};

fn sequence(optional: ?Json) ?f64 {
    return switch (optional orelse return null) {
        .integer => |value| @floatFromInt(value),
        .float => |value| normalized(value),
        .number_string => |value| normalized(std.fmt.parseFloat(f64, value) catch return null),
        else => null,
    };
}

fn normalized(value: f64) f64 {
    if (value == 0) return 0;
    return if (std.math.isFinite(value)) value else std.math.inf(f64);
}

fn retires(action: []const u8) bool {
    for (retiring_actions) |eligible| if (equal(action, eligible)) return true;
    return false;
}

fn text(optional: ?Json) ?[]const u8 {
    const value = optional orelse return null;
    return if (value == .string) value.string else null;
}

fn equal(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}

fn less(_: void, left: cache.RecordedRef, right: cache.RecordedRef) bool {
    return std.mem.lessThan(u8, left.key_digest, right.key_digest);
}
