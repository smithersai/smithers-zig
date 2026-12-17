//! Bind post-commit compaction to the pinned SQLite and PostgreSQL schema.
const std = @import("std");
const database = @import("../database.zig");
const crypto = @import("../crypto.zig");
const policy = @import("../journal/compaction_policy.zig");
const model = @import("../journal/model.zig");
const native = @import("../journal_upstream_store.zig");
const maintenance = @import("maintenance.zig");

/// Direct stores retire through SQL and the reader registry. A writer that
/// shares a lossy queue uses Queue.coordinatedStore to drain local admissions
/// before automatic retirement. Unfenced wake notifications from the queue
/// cannot initiate retirement.
pub const Options = struct {
    policy: *policy.Policy,
    readers: *native.ReaderRegistry,
    clock: native.Clock,
    digest: crypto.Digest,
    commit: ?Commit = null,
};

pub const Commit = struct {
    context: *anyopaque,
    run: *const fn (*anyopaque, std.mem.Allocator, model.CheckpointOptions, model.OwnerId, native.CompactServices, *native.ReaderRegistry) policy.Error!void,
    retain: *const fn (*anyopaque, std.Io) bool,
    release: *const fn (*anyopaque, std.Io) void,
};

const Target = struct {
    store: native.Store,
    options: Options,

    fn count(context: *const anyopaque, id: model.RunId) model.JournalError!u64 {
        const target: *const Target = @ptrCast(@alignCast(context));
        return maintenance.count(target.store.writer, id);
    }

    fn candidate(context: *const anyopaque, id: model.RunId, limit: u32) model.JournalError!?model.Seq {
        const target: *const Target = @ptrCast(@alignCast(context));
        const seq = (try maintenance.candidate(target.store.writer, id, limit)) orelse return null;
        var lease = try target.options.readers.guardCompaction(id);
        defer lease.close();
        const guard = lease.readerGuard();
        const ready = guard.check(guard.context, target.store.writer.io, id, seq) catch |err| return maintenance.mapWriteError(err);
        if (!ready) return error.ReaderBehind;
        return seq;
    }

    fn commit(context: *const anyopaque, allocator: std.mem.Allocator, snapshot: model.CheckpointOptions, owner: model.OwnerId) policy.Error!void {
        const target: *const Target = @ptrCast(@alignCast(context));
        try target.store.validateCompaction(snapshot, owner);
        var services: native.CompactServices = .{
            .clock = target.options.clock,
            .readers = .none,
            .digest = target.options.digest,
            .max_events = target.options.policy.options.max_retired_rows,
        };
        if (target.options.commit) |service| return service.run(service.context, allocator, snapshot, owner, services, target.options.readers);
        var lease = try target.options.readers.guardCompaction(snapshot.run_id);
        defer lease.close();
        services.readers = lease.readerGuard();
        maintenance.checkpointAndCompact(target.store.writer, null, snapshot, owner, target.store.consensus, try target.store.timestamp(services.clock), target.store.retirement(allocator, services)) catch |err| return maintenance.mapWriteError(err);
    }
};

pub fn notify(store: native.Store, id: model.RunId, count: u64, fence: model.Fence) void {
    notifyCancellable(store, id, count, fence) catch store.writer.io.recancel();
}

pub fn notifyCancellable(store: native.Store, id: model.RunId, count: u64, fence: model.Fence) std.Io.Cancelable!void {
    if (store.wakes) |hub| hub.notify(id);
    const options = store.compaction orelse return;
    if (options.commit) |commit| if (!commit.retain(commit.context, store.writer.io)) return;
    defer if (options.commit) |commit| commit.release(commit.context, store.writer.io);
    const target: Target = .{ .store = store, .options = options };
    try options.policy.noteCancellable(.{ .context = &target, .io = store.writer.io, .count = Target.count, .candidate = Target.candidate, .commit = Target.commit }, id, count, fence);
}

/// The caller registers inside the same savepoint as the receipt it reports.
pub fn register(context: *const anyopaque, tx: *database.Transaction, id: model.RunId, fence: model.Fence) database.DatabaseError!void {
    const store: *const native.Store = @ptrCast(@alignCast(context));
    var observed = store.*;
    var retained: ?Commit = null;
    if (observed.compaction) |options| {
        if (options.commit) |commit| {
            if (commit.retain(commit.context, tx.writer.io)) {
                retained = commit;
            } else {
                observed.compaction = null;
            }
        }
    }
    if (!observed.observesCommits()) return;
    var arena: std.heap.ArenaAllocator = .init(tx.writer.allocator);
    var attached = false;
    errdefer if (!attached) {
        if (retained) |commit| commit.release(commit.context, tx.writer.io);
        arena.deinit();
    };
    const allocator = arena.allocator();
    const notice = try allocator.create(Notice);
    const run = try allocator.dupe(u8, id);
    const detached: model.Fence = switch (fence) {
        .unfenced => .unfenced,
        .owned => |owner| .{ .owned = .{
            .host_id = try allocator.dupe(u8, owner.host_id),
            .pid = owner.pid,
            .nonce = try allocator.dupe(u8, owner.nonce),
        } },
    };
    notice.* = .{ .arena = arena, .store = observed, .run = run, .fence = detached, .retained = retained };
    try tx.afterRollback(.{ .context = notice, .run = Notice.rollback });
    attached = true;
    try tx.afterCommit(.{ .context = notice, .run = Notice.commit, .cancellable = true });
}

const Notice = struct {
    arena: std.heap.ArenaAllocator,
    store: native.Store,
    run: model.RunId,
    fence: model.Fence,
    retained: ?Commit,

    fn commit(context: ?*anyopaque, io: std.Io) database.DatabaseError!void {
        const notice: *Notice = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        defer notice.release(io);
        try notifyCancellable(notice.store, notice.run, 1, notice.fence);
    }

    fn rollback(context: ?*anyopaque, io: std.Io) database.DatabaseError!void {
        const notice: *Notice = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        notice.release(io);
    }

    fn release(notice: *Notice, io: std.Io) void {
        if (notice.retained) |service| service.release(service.context, io);
        var arena = notice.arena;
        arena.deinit();
    }
};
