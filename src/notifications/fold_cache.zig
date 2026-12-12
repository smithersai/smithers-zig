//! Scan-resistant retention for committed, generation-qualified queue folds.
const std = @import("std");
const journal = @import("../journal/model.zig");
const fold = @import("fold.zig");
const store = @import("store.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const maximum_runs = 64;
pub const default_retained_bytes = 1024 * 1024;
const maximum_key_bytes = journal.max_identifier_length * 3;

pub const Snapshot = struct {
    arena: std.heap.ArenaAllocator,
    stamp: store.History,
    state: fold.State = .{},

    pub fn init(allocator: Allocator, stamp: store.History) Snapshot {
        return .{ .arena = .init(allocator), .stamp = stamp };
    }

    pub fn deinit(snapshot: *Snapshot) void {
        snapshot.arena.deinit();
        snapshot.* = undefined;
    }

    fn progress(snapshot: Snapshot) Progress {
        return .{ .stamp = snapshot.stamp, .cursor = snapshot.state.cursor };
    }
};

const Progress = struct {
    stamp: store.History,
    cursor: ?journal.Seq,

    fn precedes(a: Progress, b: Progress) bool {
        if (a.stamp.generation != b.stamp.generation) return a.stamp.generation < b.stamp.generation;
        return before(a.stamp.compacted, b.stamp.compacted) or
            (a.stamp.compacted == b.stamp.compacted and before(a.cursor, b.cursor));
    }

    fn before(a: ?journal.Seq, b: ?journal.Seq) bool {
        const later = b orelse return false;
        return if (a) |earlier| earlier < later else true;
    }
};

const Entry = struct {
    key: [maximum_key_bytes]u8 = undefined,
    len: usize,
    reused: bool = false,
    progress: Progress,
    value: ?Snapshot,
};

pub const Cache = struct {
    allocator: Allocator,
    io: Io,
    service: store.Store,
    slots: []Entry,
    len: usize = 0,
    retained_bytes: usize,
    gate: Io.Mutex = .init,

    pub fn init(allocator: Allocator, io: Io, service: store.Store, runs: usize, retained_bytes: usize) Allocator.Error!Cache {
        return .{
            .allocator = allocator,
            .io = io,
            .service = service,
            .slots = try allocator.alloc(Entry, @min(runs, maximum_runs)),
            .retained_bytes = retained_bytes,
        };
    }

    /// Call after every queue using the cache has stopped.
    pub fn deinit(cache: *Cache) void {
        for (cache.slots[0..cache.len]) |*entry| {
            if (entry.value) |*snapshot| snapshot.deinit();
        }
        cache.allocator.free(cache.slots);
        cache.* = undefined;
    }

    pub fn serves(cache: *const Cache, backend: store.Store) bool {
        return backend.commits_outermost and backend.context == cache.service.context and
            backend.transact == cache.service.transact and cache.slots.len != 0;
    }

    /// A checkout moves the fold into one transaction. Concurrent misses can
    /// refold independently and cannot observe a provisional mutation.
    pub fn take(cache: *Cache, run_id: []const u8, stamp: store.History) ?Snapshot {
        cache.gate.lockUncancelable(cache.io);
        defer cache.gate.unlock(cache.io);
        const entry = cache.find(run_id) orelse return null;
        if (!entry.progress.stamp.eql(stamp)) return null;
        const value = entry.value orelse return null;
        entry.reused = true;
        entry.value = null;
        return value;
    }

    /// Consumes an owned fold after the outermost transaction commits. An
    /// older publication can never displace a newer committed cursor.
    pub fn publish(cache: *Cache, run_id: []const u8, snapshot: Snapshot) void {
        var transfer = snapshot;
        var retained = false;
        defer if (!retained) transfer.deinit();
        if (run_id.len > maximum_key_bytes or cache.slots.len == 0 or
            snapshot.state.cursor == null or snapshot.arena.queryCapacity() > cache.retained_bytes) return;
        cache.gate.lockUncancelable(cache.io);
        defer cache.gate.unlock(cache.io);
        const progress = snapshot.progress();
        if (cache.find(run_id)) |entry| {
            if (progress.precedes(entry.progress)) return;
            if (entry.value) |*prior| prior.deinit();
            entry.progress = progress;
            entry.value = snapshot;
            retained = true;
            return;
        }
        if (cache.len == cache.slots.len) cache.evict();
        const entry = &cache.slots[cache.len];
        entry.* = .{ .len = run_id.len, .progress = progress, .value = snapshot };
        @memcpy(entry.key[0..run_id.len], run_id);
        cache.len += 1;
        retained = true;
    }

    fn find(cache: *Cache, run_id: []const u8) ?*Entry {
        for (cache.slots[0..cache.len]) |*entry| {
            if (std.mem.eql(u8, entry.key[0..entry.len], run_id)) return entry;
        }
        return null;
    }

    fn evict(cache: *Cache) void {
        var selected: ?usize = null;
        for (cache.slots[0..cache.len], 0..) |entry, index| {
            if (!entry.reused) selected = index;
        }
        if (selected == null) {
            for (cache.slots[0..cache.len]) |*entry| entry.reused = false;
        }
        const index = selected orelse 0;
        if (cache.slots[index].value) |*prior| prior.deinit();
        std.mem.copyForwards(Entry, cache.slots[index .. cache.len - 1], cache.slots[index + 1 .. cache.len]);
        cache.len -= 1;
    }
};

test "notification fold cache retains reused folds across wide sweeps and refuses older publications" {
    const Fixture = struct {
        const identity: u8 = 0;
        fn transact(_: *const anyopaque, _: store.Store.Body) @import("model.zig").Error!void {
            return error.NotificationUnavailable;
        }
    };
    const service: store.Store = .{ .context = &Fixture.identity, .transact = Fixture.transact, .commits_outermost = true };
    const allocator = std.testing.allocator;
    var cache = try Cache.init(allocator, std.testing.io, service, 2, default_retained_bytes);
    defer cache.deinit();
    const stamp: store.History = .{};
    var first = Snapshot.init(allocator, stamp);
    first.state.cursor = 7;
    cache.publish("first", first);
    cache.publish("first", cache.take("first", stamp).?);
    var scan = Snapshot.init(allocator, stamp);
    scan.state.cursor = 2;
    cache.publish("scan", scan);
    var next = Snapshot.init(allocator, stamp);
    next.state.cursor = 3;
    cache.publish("next", next);
    try std.testing.expect(cache.take("scan", stamp) == null);
    var newer = Snapshot.init(allocator, .{ .generation = 1 });
    newer.state.cursor = 0;
    cache.publish("first", newer);
    var late = Snapshot.init(allocator, stamp);
    late.state.cursor = 99;
    cache.publish("first", late);
    try std.testing.expect(cache.take("first", stamp) == null);
    var current = cache.take("first", .{ .generation = 1 }).?;
    defer current.deinit();
    try std.testing.expectEqual(@as(?journal.Seq, 0), current.state.cursor);
}
