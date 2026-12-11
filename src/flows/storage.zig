//! Migrates and composes the native durable stores over one injected writer.
const std = @import("std");
const database = @import("../database.zig");
const migrations = @import("../migrations.zig");
const snapshot = @import("../engine_store.zig");
const sql = @import("../engine_store_sql.zig");
const journal = @import("../journal.zig");
const runs = @import("../run_store.zig");
const attempts = @import("../attempt_store.zig");
const plans = @import("../plan_store.zig");
const cache = @import("../step_cache.zig");
const crypto = @import("../crypto.zig");

pub const RuntimeConfigurationError = error{InvalidRuntimeConfiguration};
pub const Diagnostic = struct { field: ?[]const u8 = null };
pub const Error = RuntimeConfigurationError || migrations.MigrationError || snapshot.StoreError || journal.JournalError || attempts.AttemptStoreError || cache.CacheStoreError;

pub const Phase = enum { migrations, stores, engine, registry, registration, recovered };
pub const PhaseEvent = struct { phase: Phase, duration_ms: u64, registrations: ?usize = null };
pub const Observer = struct {
    context: ?*anyopaque,
    completed: *const fn (?*anyopaque, PhaseEvent) void,

    pub fn record(observer: Observer, io: std.Io, phase: Phase, start: std.Io.Timestamp, registrations: ?usize) void {
        const now = monotonic(io);
        const duration = @max(now.toMilliseconds() -| start.toMilliseconds(), 0);
        observer.completed(observer.context, .{ .phase = phase, .duration_ms = @intCast(duration), .registrations = registrations });
    }
};

pub fn monotonic(io: std.Io) std.Io.Timestamp {
    return std.Io.Clock.awake.now(io);
}

pub const Options = struct {
    writer: *database.DurableWriter,
    digest: crypto.Digest,
    run_clock: runs.Clock,
    cache_clock: cache.Clock,
    redactor: journal.Redactor,
    journal_poll_interval_ms: u32 = 1000,
    max_state_bytes: usize = 32 * 1024 * 1024,
    attempt_options: attempts.Options = .{},
    cache_backend: enum { snapshots, indexed_sqlite } = .snapshots,
};

pub const Storage = struct {
    writer: *database.DurableWriter,
    snapshot_adapter: sql.SqlStore,
    journal_consensus: journal.NativeConsensus,
    journal_adapter: journal.SqliteStore,
    attempt_fence: attempts.NativeRunFence,
    attempt_store: attempts.AttemptStore,
    run_store: runs.RunStore,
    plan_store: plans.PlanStore,
    cache_adapter: cache.SnapshotStore,
    indexed_cache: ?cache.SqliteStore,
    redactor: journal.Redactor,

    /// The caller keeps the injected writer and its connection alive through deinit.
    pub fn make(options: Options, sets: []const migrations.MigrationSet, observer: Observer, detail: ?*Diagnostic) Error!*Storage {
        if (detail) |diagnostic| diagnostic.* = .{};
        try validate(options, detail);
        const writer = options.writer;
        const allocator = writer.allocator;
        const io = writer.io;
        const started = monotonic(io);
        var applied = try migrations.run(allocator, writer, sets);
        defer applied.deinit();
        observer.record(io, .migrations, started, null);

        const started_stores = monotonic(io);
        const result = try allocator.create(Storage);
        errdefer allocator.destroy(result);
        result.writer = writer;
        result.redactor = options.redactor;
        result.snapshot_adapter = .{ .writer = writer, .max_bytes = options.max_state_bytes };
        try result.snapshot_adapter.initialize();
        result.journal_consensus = .{ .digest = options.digest, .max_row_bytes = options.max_state_bytes };
        result.journal_adapter = .{
            .writer = writer,
            .consensus = result.journal_consensus.service(),
            .poll_interval_ms = options.journal_poll_interval_ms,
        };
        try result.journal_adapter.initialize();
        result.attempt_fence = .{ .digest = options.digest };
        result.attempt_store = try attempts.AttemptStore.init(writer, result.attempt_fence.service(), options.attempt_options);
        errdefer result.attempt_store.deinit();
        try result.attempt_store.initialize();

        const backend = result.snapshot_adapter.service();
        result.run_store = .{ .allocator = allocator, .io = io, .backend = backend, .digest = options.digest, .clock = options.run_clock };
        result.plan_store = .{ .storage = backend, .digest = options.digest };
        result.cache_adapter = .{ .storage = backend, .namespace = "flows/runtime-cache/v1", .clock = options.cache_clock };
        result.indexed_cache = if (options.cache_backend == .indexed_sqlite) .{ .writer = writer, .clock = options.cache_clock } else null;
        if (result.indexed_cache) |*indexed| try indexed.initialize();
        observer.record(io, .stores, started_stores, null);
        return result;
    }

    pub fn journalService(storage: *Storage) journal.Journal {
        return .{
            .io = storage.writer.io,
            .store = storage.journal_adapter.service(),
            .redactor = storage.redactor,
            .digest = storage.run_store.digest,
        };
    }

    pub fn cacheService(storage: *const Storage) cache.CacheStore {
        if (storage.indexed_cache) |*indexed| return indexed.service();
        return storage.cache_adapter.service();
    }

    /// A live journal follower keeps this scope open so its store remains valid.
    pub fn deinit(storage: *Storage) journal.JournalError!void {
        try storage.journal_adapter.deinit();
        storage.attempt_store.deinit();
        storage.writer.allocator.destroy(storage);
    }
};

pub fn validate(options: Options, detail: ?*Diagnostic) RuntimeConfigurationError!void {
    if (options.writer.client.dialect != .sqlite or options.writer.client.read_only) return invalid(detail, "sqlClient");
    if (options.journal_poll_interval_ms == 0) return invalid(detail, "journalPollIntervalMs");
    if (options.max_state_bytes == 0) return invalid(detail, "maxStateBytes");
}

pub fn invalid(detail: ?*Diagnostic, field: []const u8) RuntimeConfigurationError {
    if (detail) |out| out.field = field;
    return error.InvalidRuntimeConfiguration;
}
