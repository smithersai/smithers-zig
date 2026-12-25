//! Durable SQLite step-cache heads and immutable recording provenance.
const std = @import("std");
const db = @import("../database.zig");
const failures = @import("failure.zig");
const model = @import("model.zig");
const Metrics = @import("metrics.zig").Metrics;

const Allocator = std.mem.Allocator;
const Error = model.CacheStoreError;
const SqlError = db.DatabaseError || Error;
const Failure = failures.Failure;
const Reporter = failures.Reporter;
const Io = std.Io;

const columns = "key_digest, result_json, meta_json, created_at_ms, recorded_run_id, recorded_event_seq";
const identity = "key_digest = ?1 AND recorded_run_id = ?2 AND recorded_event_seq = ?3";
const insertion = "(" ++ columns ++ ") VALUES (?1, ?2, ?3, ?4, ?5, ?6) ";
const payload_columns =
    "result_json TEXT NOT NULL CHECK (json_valid(result_json)), " ++
    "meta_json TEXT NOT NULL CHECK (json_valid(meta_json)), " ++
    "created_at_ms INTEGER NOT NULL CHECK (typeof(created_at_ms) = 'integer' AND created_at_ms BETWEEN 0 AND 9007199254740991), " ++
    "recorded_run_id TEXT NOT NULL CHECK (length(recorded_run_id) > 0), " ++
    "recorded_event_seq INTEGER NOT NULL CHECK (typeof(recorded_event_seq) = 'integer' AND recorded_event_seq BETWEEN 0 AND 9007199254740991)";

/// The pinned 0001 schema and 0002 expiry indexes, applied idempotently.
pub const schema = [_][]const u8{
    "CREATE TABLE IF NOT EXISTS flows_step_cache (key_digest TEXT PRIMARY KEY CHECK (length(key_digest) > 0), " ++ payload_columns ++ ")",
    "CREATE TABLE IF NOT EXISTS flows_step_cache_recorded (key_digest TEXT NOT NULL CHECK (length(key_digest) > 0), " ++ payload_columns ++
        ", PRIMARY KEY (key_digest, recorded_run_id, recorded_event_seq))",
    "CREATE INDEX IF NOT EXISTS flows_step_cache_created_at_ms ON flows_step_cache (created_at_ms)",
    "CREATE INDEX IF NOT EXISTS flows_step_cache_recorded_created_at_ms ON flows_step_cache_recorded (created_at_ms)",
};

pub const SqliteStore = struct {
    writer: *db.DurableWriter,
    clock: model.Clock,
    metrics: ?Metrics = null,
    failures: ?Reporter = null,
    transaction: ?*db.Transaction = null,

    const vtable: model.CacheStore.VTable = .{
        .get = get,
        .put = put,
        .import_head = importHead,
        .evict = evict,
        .sweep_expired = sweepExpired,
    };

    pub fn initialize(store: *const SqliteStore) Error!void {
        _ = try store.change(store.writer.allocator, store.writer.io, .initialize);
    }

    pub fn service(store: *const SqliteStore) model.CacheStore {
        return .{ .context = store, .vtable = &vtable };
    }

    /// Mutations use a savepoint and their receipts are provisional until the
    /// enclosing transaction commits. The binding lives within that transaction.
    pub fn inTransaction(store: SqliteStore, tx: *db.Transaction) Error!SqliteStore {
        if (store.writer != tx.writer) return store.refuse(.persistence);
        var scoped = store;
        scoped.transaction = tx;
        try scoped.checkBackend();
        return scoped;
    }

    fn checkBackend(store: SqliteStore) Error!void {
        if (store.writer.client.dialect != .sqlite) return store.refuse(.persistence);
        if (store.transaction) |tx| if (tx.writer != store.writer) return store.refuse(.persistence);
    }

    fn refuse(store: SqliteStore, failure: Failure) Error {
        return Reporter.refuse(store.failures, failure);
    }

    fn databaseError(store: SqliteStore, err: db.DatabaseError) Error {
        return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.Canceled => error.Canceled,
            error.Constraint => store.refuse(.constraint),
            else => store.refuse(.persistence),
        };
    }

    fn get(context: *const anyopaque, allocator: Allocator, io: Io, key: []const u8, options: model.GetOptions) Error!?model.OwnedEntry {
        const store: *const SqliteStore = @ptrCast(@alignCast(context));
        model.validateKey(key) catch return store.refuse(.key_digest);
        model.validateAge(options.max_age_ms) catch return store.refuse(.{ .bound = .max_age_ms });
        model.validateRecordedBy(options.recorded_by) catch return store.refuse(.{ .provenance = .recorded_by });
        try io.checkCancel();
        try store.checkBackend();
        const floor = if (options.max_age_ms) |age| store.clock.floor(io, age) else null;
        var reader: OneEntry = .{ .allocator = allocator, .failures = store.failures };
        errdefer if (reader.entry) |*saved| saved.deinit();
        if (options.recorded_by) |by| {
            const sql =
                "WITH wanted AS (SELECT " ++ columns ++ " FROM flows_step_cache_recorded WHERE " ++ identity ++ ") " ++
                "SELECT " ++ columns ++ " FROM wanted UNION ALL " ++
                "SELECT " ++ columns ++ " FROM flows_step_cache WHERE key_digest = ?1 AND NOT EXISTS (SELECT 1 FROM wanted)";
            try store.read(&reader, sql, &refArgs(key, by));
        } else {
            try store.read(&reader, "SELECT " ++ columns ++ " FROM flows_step_cache WHERE key_digest = ?1", &.{.{ .text = key }});
        }
        if (floor) |time| {
            if (reader.entry) |*entry| {
                if (entry.value.created_at_ms < time) {
                    entry.deinit();
                    reader.entry = null;
                }
            }
        }
        Metrics.lookup(store.metrics, reader.entry != null);
        return reader.entry;
    }

    fn read(store: *const SqliteStore, reader: *OneEntry, sql: []const u8, args: []const db.Value) Error!void {
        const sink: db.RowSink = .{ .context = reader, .row = OneEntry.read };
        if (store.transaction) |tx| {
            _ = tx.execute(sql, args, sink) catch |err| return reader.failure orelse store.databaseError(err);
        } else {
            store.writer.query(sql, args, sink) catch |err| return reader.failure orelse store.databaseError(err);
        }
    }

    fn put(context: *const anyopaque, allocator: Allocator, io: Io, entry: model.CacheEntry) Error!model.PutResult {
        const store: *const SqliteStore = @ptrCast(@alignCast(context));
        return store.publish(allocator, io, entry, true);
    }

    fn importHead(context: *const anyopaque, allocator: Allocator, io: Io, entry: model.CacheEntry) Error!model.PutResult {
        const store: *const SqliteStore = @ptrCast(@alignCast(context));
        return store.publish(allocator, io, entry, false);
    }

    fn publish(store: *const SqliteStore, allocator: Allocator, io: Io, entry: model.CacheEntry, record: bool) Error!model.PutResult {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const candidate = try model.Record.admit(arena.allocator(), entry, store.failures);
        const result = try store.change(allocator, io, .{ .put = .{ .entry = candidate, .record = record } });
        Metrics.put(store.metrics, result.put);
        return result.put;
    }

    fn evict(context: *const anyopaque, allocator: Allocator, io: Io, key: []const u8, options: model.EvictOptions) Error!bool {
        const store: *const SqliteStore = @ptrCast(@alignCast(context));
        model.validateKey(key) catch return store.refuse(.key_digest);
        model.validateRecordedBy(options.if_recorded_by) catch return store.refuse(.{ .provenance = .eviction_fence });
        const result = try store.change(allocator, io, .{ .evict = .{ .key = key, .fence = options.if_recorded_by } });
        return result.evict;
    }

    fn sweepExpired(context: *const anyopaque, allocator: Allocator, io: Io, age: u64, options: model.SweepOptions) Error!usize {
        const store: *const SqliteStore = @ptrCast(@alignCast(context));
        model.validateBound(age) catch return store.refuse(.{ .bound = .older_than_ms });
        const floor = store.clock.floor(io, age);
        // The schema admits only nonnegative timestamps, so a smaller bound
        // has the same effect as zero and needs no i128 SQL conversion.
        const result = try store.change(allocator, io, .{ .sweep = .{
            .floor = @intCast(@max(floor, 0)),
            .reclaim = options.can_reclaim_recorded,
        } });
        return result.count;
    }

    pub fn rebuildHeads(store: *const SqliteStore, allocator: Allocator, io: Io, references: []const model.RecordedRef) Error!usize {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const candidates = try scratch.alloc(model.RecordedRef, references.len);
        var unique: std.StringHashMapUnmanaged(void) = .empty;
        for (references, candidates) |entry, *copy| {
            model.validateKey(entry.key_digest) catch return store.refuse(.key_digest);
            model.validateRecordedBy(entry.recorded_by) catch return store.refuse(.{ .provenance = .rebuild_candidate });
            if (unique.contains(entry.key_digest)) return store.refuse(.repeated_candidate);
            copy.* = try cloneRef(scratch, entry);
            try unique.putNoClobber(scratch, copy.key_digest, {});
        }
        const result = try store.change(allocator, io, .{ .rebuild = candidates });
        return result.count;
    }

    fn change(store: *const SqliteStore, allocator: Allocator, io: Io, mutation: Mutation) Error!Outcome {
        try io.checkCancel();
        try store.checkBackend();
        if (store.writer.client.read_only) return store.refuse(.persistence);
        var job: Job = .{ .allocator = allocator, .io = io, .mutation = mutation };
        const body: db.Body = .{ .context = &job, .run = Job.run };
        if (store.transaction) |tx| {
            tx.savepoint(body) catch |err| return job.failureOf(store, err);
        } else {
            store.writer.write(body) catch |err| return job.failureOf(store, err);
        }
        return job.result;
    }
};

const OneEntry = struct {
    allocator: Allocator,
    failures: ?Reporter,
    entry: ?model.OwnedEntry = null,
    failure: ?Error = null,

    fn read(raw: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const reader: *OneEntry = @ptrCast(@alignCast(raw orelse return error.InvalidStatement));
        if (reader.entry != null) {
            reader.failure = Reporter.refuse(reader.failures, .stored_row);
            return error.InvalidStatement;
        }
        reader.entry = reader.decode(fields) catch |err| {
            reader.failure = err;
            return if (err == error.OutOfMemory) error.OutOfMemory else error.InvalidStatement;
        };
    }

    fn decode(reader: *OneEntry, fields: []const db.Field) Error!model.OwnedEntry {
        const record = recordOf(fields) catch return Reporter.refuse(reader.failures, .stored_row);
        return record.decode(reader.allocator, reader.failures);
    }

    fn recordOf(fields: []const db.Field) Error!model.Record {
        if (fields.len != 6) return error.DecodeFailed;
        return .{
            .key_digest = try text(fields[0].value),
            .result_json = try text(fields[1].value),
            .meta_json = try text(fields[2].value),
            .created_at_ms = try natural(fields[3].value),
            .recorded_by = .{ .run_id = try text(fields[4].value), .event_seq = try natural(fields[5].value) },
        };
    }
};

const Mutation = union(enum) {
    initialize,
    put: struct { entry: model.Record, record: bool },
    evict: struct { key: []const u8, fence: ?model.RecordedBy },
    sweep: struct { floor: i64, reclaim: ?model.Reclaim },
    rebuild: []const model.RecordedRef,
};

const Outcome = union(enum) { initialized, put: model.PutResult, evict: bool, count: usize };
const Job = struct {
    allocator: Allocator,
    io: Io,
    mutation: Mutation,
    result: Outcome = .initialized,
    /// A host callback's own refusal, which is returned but not reported.
    failure: ?Error = null,
    /// A refusal this store raised, reported once the write has rolled back.
    refusal: ?Failure = null,

    fn run(raw: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const job: *Job = @ptrCast(@alignCast(raw orelse return error.InvalidStatement));
        job.failure = null;
        job.refusal = null;
        job.result = job.execute(tx) catch |err| switch (err) {
            error.InvalidCache, error.DecodeFailed, error.PersistenceFailed, error.Unknown => |failure| {
                if (job.refusal == null) job.failure = failure;
                return error.InvalidStatement;
            },
            else => |other| return other,
        };
    }

    fn execute(job: *Job, tx: *db.Transaction) SqlError!Outcome {
        switch (job.mutation) {
            .initialize => {
                for (schema) |statement| _ = try tx.execute(statement, &.{}, null);
                return .initialized;
            },
            .put => |request| return .{ .put = try insert(job, tx, request.entry, request.record) },
            .evict => |request| {
                const written = if (request.fence) |by|
                    try tx.execute("DELETE FROM flows_step_cache WHERE " ++ identity, &refArgs(request.key, by), null)
                else
                    try tx.execute("DELETE FROM flows_step_cache WHERE key_digest = ?1", &.{.{ .text = request.key }}, null);
                return .{ .evict = written != 0 };
            },
            .sweep => |request| return .{ .count = try sweep(job, tx, request.floor, request.reclaim) },
            .rebuild => |candidates| return .{ .count = try rebuild(tx, candidates) },
        }
    }

    fn failureOf(job: Job, store: *const SqliteStore, err: db.DatabaseError) Error {
        if (err != error.RollbackFailed) {
            if (job.refusal) |refusal| return store.refuse(refusal);
            if (job.failure) |failure| return failure;
        }
        return store.databaseError(err);
    }

    fn refuse(job: *Job, refusal: Failure) Error {
        job.refusal = refusal;
        return refusal.toError();
    }
};

fn insert(job: *Job, tx: *db.Transaction, entry: model.Record, record: bool) SqlError!model.PutResult {
    const args: [6]db.Value = .{
        .{ .text = entry.key_digest },
        .{ .text = entry.result_json },
        .{ .text = entry.meta_json },
        .{ .integer = @intCast(entry.created_at_ms) },
        .{ .text = entry.recorded_by.run_id },
        .{ .integer = @intCast(entry.recorded_by.event_seq) },
    };
    if (record) {
        const n = try tx.execute(
            "INSERT INTO flows_step_cache_recorded " ++ insertion ++ "ON CONFLICT (key_digest, recorded_run_id, recorded_event_seq) DO NOTHING",
            &args,
            null,
        );
        if (n == 0) {
            var check: Compare = .{ .entry = entry, .recorded = true };
            _ = try tx.execute(
                "SELECT result_json, meta_json, created_at_ms FROM flows_step_cache_recorded WHERE " ++ identity,
                &refArgs(entry.key_digest, entry.recorded_by),
                .{ .context = &check, .row = Compare.read },
            );
            if (!(check.equal orelse return job.refuse(.provenance_vanished))) return .conflict;
        }
    }

    const n = try tx.execute("INSERT INTO flows_step_cache " ++ insertion ++ "ON CONFLICT (key_digest) DO NOTHING", &args, null);
    if (n != 0) return .inserted;
    var check: Compare = .{ .entry = entry };
    _ = try tx.execute(
        "SELECT result_json FROM flows_step_cache WHERE key_digest = ?1",
        &.{.{ .text = entry.key_digest }},
        .{ .context = &check, .row = Compare.read },
    );
    return if (check.equal orelse return job.refuse(.entry_vanished)) .existing_same else .conflict;
}

const Compare = struct {
    entry: model.Record,
    recorded: bool = false,
    equal: ?bool = null,

    fn read(raw: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const check: *Compare = @ptrCast(@alignCast(raw orelse return error.InvalidStatement));
        if (check.equal != null or fields.len != @as(usize, if (check.recorded) 3 else 1)) return error.InvalidStatement;
        if (fields[0].value != .text) return error.InvalidStatement;
        if (!check.recorded) {
            check.equal = std.mem.eql(u8, fields[0].value.text, check.entry.result_json);
            return;
        }
        if (fields[1].value != .text or fields[2].value != .integer or fields[2].value.integer < 0)
            return error.InvalidStatement;
        const record: model.Record = .{
            .key_digest = check.entry.key_digest,
            .result_json = fields[0].value.text,
            .meta_json = fields[1].value.text,
            .created_at_ms = @intCast(fields[2].value.integer),
            .recorded_by = check.entry.recorded_by,
        };
        check.equal = record.sameProvenanceContent(check.entry);
    }
};

fn rebuild(tx: *db.Transaction, candidates: []const model.RecordedRef) SqlError!usize {
    _ = try tx.execute("DELETE FROM flows_step_cache", &.{}, null);
    var count: usize = 0;
    for (candidates) |candidate| {
        const inserted = try tx.execute(
            "INSERT INTO flows_step_cache (" ++ columns ++ ") SELECT " ++ columns ++
                " FROM flows_step_cache_recorded WHERE " ++ identity,
            &refArgs(candidate.key_digest, candidate.recorded_by),
            null,
        );
        if (inserted > 1) return error.Unknown;
        count += @intCast(inserted);
    }
    return count;
}

fn sweep(job: *Job, tx: *db.Transaction, floor: i64, reclaim: ?model.Reclaim) SqlError!usize {
    const heads = try tx.execute("DELETE FROM flows_step_cache WHERE created_at_ms < ?1", &.{.{ .integer = floor }}, null);
    const count = std.math.cast(usize, heads) orelse return error.Unknown;
    const policy = reclaim orelse return count;
    var arena: std.heap.ArenaAllocator = .init(job.allocator);
    defer arena.deinit();
    var cursor: Cursor = .{};
    while (true) {
        defer _ = arena.reset(.retain_capacity);
        var page: Page = .{ .allocator = arena.allocator() };
        _ = tx.execute(
            \\SELECT key_digest, recorded_run_id, recorded_event_seq FROM flows_step_cache_recorded
            \\WHERE (key_digest, recorded_run_id, recorded_event_seq) > (?1, ?2, ?3) AND created_at_ms < ?4
            \\ORDER BY key_digest, recorded_run_id, recorded_event_seq LIMIT 100
        , &.{
            .{ .text = cursor.key[0..cursor.key_len] },
            .{ .text = cursor.run[0..cursor.run_len] },
            .{ .integer = @intCast(cursor.event_seq) },
            .{ .integer = floor },
        }, .{ .context = &page, .row = Page.read }) catch |err| {
            if (page.invalid) return job.refuse(.stored_row);
            return err;
        };
        if (page.items.items.len == 0) return count;
        for (page.items.items) |entry| {
            const allowed = policy.allowed_fn(policy.context, job.io, entry) catch |err| {
                job.failure = err;
                return err;
            };
            if (!allowed) continue;
            const args = refArgs(entry.key_digest, entry.recorded_by) ++ [1]db.Value{.{ .integer = floor }};
            _ = try tx.execute("DELETE FROM flows_step_cache_recorded WHERE " ++ identity ++ " AND created_at_ms < ?4", &args, null);
        }
        cursor.advance(page.items.items[page.items.items.len - 1]);
    }
}

const Cursor = struct {
    key: [model.maximum_key_digest_length]u8 = undefined,
    key_len: usize = 0,
    run: [3 * model.maximum_recorded_run_id_length]u8 = undefined,
    run_len: usize = 0,
    event_seq: u64 = 0,

    fn advance(cursor: *Cursor, entry: model.RecordedRef) void {
        cursor.key_len = entry.key_digest.len;
        cursor.run_len = entry.recorded_by.run_id.len;
        @memcpy(cursor.key[0..cursor.key_len], entry.key_digest);
        @memcpy(cursor.run[0..cursor.run_len], entry.recorded_by.run_id);
        cursor.event_seq = entry.recorded_by.event_seq;
    }
};

const Page = struct {
    allocator: Allocator,
    items: std.ArrayList(model.RecordedRef) = .empty,
    invalid: bool = false,

    fn read(raw: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const page: *Page = @ptrCast(@alignCast(raw orelse return error.InvalidStatement));
        const entry = decode(fields) catch {
            page.invalid = true;
            return error.InvalidStatement;
        };
        try page.items.append(page.allocator, try cloneRef(page.allocator, entry));
    }

    fn decode(fields: []const db.Field) Error!model.RecordedRef {
        if (fields.len != 3) return error.DecodeFailed;
        const key = try text(fields[0].value);
        const by: model.RecordedBy = .{ .run_id = try text(fields[1].value), .event_seq = try natural(fields[2].value) };
        try model.validateKey(key);
        try model.validateRecordedBy(by);
        return .{ .key_digest = key, .recorded_by = by };
    }
};

fn cloneRef(allocator: Allocator, entry: model.RecordedRef) Allocator.Error!model.RecordedRef {
    const key = try allocator.dupe(u8, entry.key_digest);
    errdefer allocator.free(key);
    return .{
        .key_digest = key,
        .recorded_by = .{ .run_id = try allocator.dupe(u8, entry.recorded_by.run_id), .event_seq = entry.recorded_by.event_seq },
    };
}

fn refArgs(key: []const u8, by: model.RecordedBy) [3]db.Value {
    return .{ .{ .text = key }, .{ .text = by.run_id }, .{ .integer = @intCast(by.event_seq) } };
}

fn text(value: db.Value) Error![]const u8 {
    if (value != .text) return error.DecodeFailed;
    return value.text;
}

fn natural(value: db.Value) Error!u64 {
    if (value != .integer or value.integer < 0 or value.integer > model.maximum_safe_integer) return error.DecodeFailed;
    return @intCast(value.integer);
}
