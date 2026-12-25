//! Counter, joined upload and refusing store fixtures. The counter changes, upload
//! counts and outcomes were produced by ArtifactStoreMetrics.ts, CombinedArtifacts.ts,
//! ImmutableCache.ts, NoopArtifactStore.ts and the local stores in
//! packages/smithers/flows/artifacts/src at 22e35152356d4d1a9f46e8e93a26be620af7a1a6.
const std = @import("std");
const artifacts = @import("../artifacts.zig");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Digest = artifacts.Digest;
const Error = artifacts.ArtifactStoreError;
const metrics = artifacts.metrics;

const allocator = std.testing.allocator;
const io = std.testing.io;
const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const expectError = std.testing.expectError;
const expectEqualStrings = std.testing.expectEqualStrings;

/// Changes of puts, gets, dropped uploads, dropped write-backs and freshen failures.
const Counts = [5]u64;

const Meter = struct {
    registry: metrics.Registry = .init(allocator),
    last: Counts = @splat(0),

    fn runtime(meter: *Meter) artifacts.Runtime {
        var value = artifacts.runtime(io, .standard);
        value.metrics = meter.registry.sink();
        return value;
    }

    fn expectDelta(meter: *Meter, expected: Counts) !void {
        const registry = &meter.registry;
        const now: Counts = .{
            registry.puts,
            registry.gets,
            registry.remote_failures[0],
            registry.remote_failures[1],
            registry.freshen_failures,
        };
        var delta: Counts = undefined;
        for (&delta, now, meter.last) |*change, value, before| change.* = value - before;
        meter.last = now;
        try std.testing.expectEqualSlices(u64, &expected, &delta);
    }

    fn get(meter: *Meter, store: artifacts.Store, address: Digest) !void {
        const read = try store.getAddress(meter.runtime(), allocator, address);
        read.deinit(allocator);
    }
};

test "artifact counters follow the pinned local store traffic" {
    var meter: Meter = .{};
    defer meter.registry.deinit();
    const rt = meter.runtime();
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var files: artifacts.filesystem.FileStore = .{ .root = tmp.dir, .options = .{} };
    var memory: artifacts.memory.MemoryStore = .init(allocator);
    defer memory.deinit();
    const absent = try rt.hash.hash("absent");
    for ([_]artifacts.Store{ memory.store(), files.store() }) |store| {
        const address = try store.put(rt, allocator, "one");
        try meter.expectDelta(.{ 1, 0, 0, 0, 0 });
        _ = try store.put(rt, allocator, "one");
        try meter.expectDelta(.{ 1, 0, 0, 0, 0 });
        try meter.get(store, address);
        try meter.expectDelta(.{ 0, 1, 0, 0, 0 });
        try meter.get(store, absent);
        try expectError(error.InvalidDigest, store.get(rt, allocator, "nope"));
        try expect(try store.has(rt, allocator, &address.text()));
        const missing = try store.findMissing(rt, allocator, &.{&address.text()});
        allocator.free(missing);
        try meter.expectDelta(.{ 0, 0, 0, 0, 0 });
    }
    const name = (try rt.hash.hash("one")).text();
    var buffer: [67]u8 = undefined;
    const path = try std.fmt.bufPrint(&buffer, "{s}/{s}", .{ name[0..2], &name });
    try tmp.dir.writeFile(io, .{ .sub_path = path, .data = "bad" });
    try meter.get(files.store(), try .parse(&name));
    try meter.expectDelta(.{ 0, 0, 0, 0, 0 });

    // A refused freshen keeps the deduplicated blob and is counted beside the put.
    const Refuse = struct {
        fn stamp(_: ?*anyopaque, _: Io.File, _: Io.File.SetTimestampsOptions) Io.File.SetTimestampsError!void {
            return error.AccessDenied;
        }
    };
    _ = try files.store().put(rt, allocator, "two");
    try meter.expectDelta(.{ 1, 0, 0, 0, 0 });
    var refusing = io.vtable.*;
    refusing.fileSetTimestamps = Refuse.stamp;
    var stale = rt;
    stale.io = .{ .userdata = io.userdata, .vtable = &refusing };
    _ = try files.store().put(stale, allocator, "two");
    try meter.expectDelta(.{ 1, 0, 0, 0, 1 });
}

test "artifact counters attribute dropped combined transfers as the pinned tiers do" {
    var meter: Meter = .{};
    defer meter.registry.deinit();
    const rt = meter.runtime();
    const Memory = artifacts.memory.MemoryStore;
    const Combined = artifacts.combined.CombinedStore;
    var local: Memory = .init(allocator);
    defer local.deinit();
    var remote: Memory = .init(allocator);
    defer remote.deinit();
    const shared = try remote.store().put(rt, allocator, "remote only");
    try meter.expectDelta(.{ 1, 0, 0, 0, 0 });

    var both = try Combined.init(.{ .local = local.store(), .remote = remote.store() });
    try meter.get(both.store(), shared);
    try meter.expectDelta(.{ 1, 1, 0, 0, 0 });
    try meter.get(both.store(), shared);
    try meter.expectDelta(.{ 0, 1, 0, 0, 0 });
    _ = try both.store().put(rt, allocator, "two");
    try meter.expectDelta(.{ 2, 0, 0, 0, 0 });

    var refusing: artifacts.noop.NoopStore = .{};
    var down = try Combined.init(.{ .local = local.store(), .remote = refusing.store() });
    _ = try down.store().put(rt, allocator, "three");
    try meter.expectDelta(.{ 1, 0, 1, 0, 0 });
    try expectError(error.Unavailable, down.store().getAddress(rt, allocator, try rt.hash.hash("absent")));
    try meter.expectDelta(.{ 0, 0, 0, 0, 0 });

    var empty: Memory = .init(allocator);
    defer empty.deinit();
    const reads = empty.store();
    var read_only: artifacts.noop.NoopStore = .{ .overrides = .{ .context = reads.context, .get = reads.vtable.get } };
    var guarded = try Combined.init(.{ .local = read_only.store(), .remote = remote.store() });
    try meter.get(guarded.store(), shared);
    try meter.expectDelta(.{ 0, 1, 0, 1, 0 });
    var minimal = try Combined.init(.{ .local = empty.store(), .remote = remote.store(), .download_policy = .minimal });
    try meter.get(minimal.store(), shared);
    try meter.expectDelta(.{ 0, 1, 0, 0, 0 });
}

test "a store without artifact storage refuses every method it was not given" {
    const rt = artifacts.runtime(io, .standard);
    const address = try rt.hash.hash("artifact");
    var noop: artifacts.noop.NoopStore = .{};
    try expectError(error.Unavailable, noop.store().put(rt, allocator, "artifact"));
    try expectError(error.Unavailable, noop.store().getAddress(rt, allocator, address));
    try expectError(error.Unavailable, noop.store().has(rt, allocator, &address.text()));
    try expectError(error.Unavailable, noop.store().findMissing(rt, allocator, &.{&address.text()}));

    var memory: artifacts.memory.MemoryStore = .init(allocator);
    defer memory.deinit();
    _ = try memory.store().put(rt, allocator, "artifact");
    const backing = memory.store();
    noop.overrides = .{ .context = backing.context, .has = backing.vtable.has, .find_missing = backing.vtable.find_missing };
    try expect(try noop.store().has(rt, allocator, &address.text()));
    const missing = try noop.store().findMissing(rt, allocator, &.{&address.text()});
    defer allocator.free(missing);
    try expectEqual(0, missing.len);
    try expectError(error.Unavailable, noop.store().put(rt, allocator, "artifact"));
    try expectError(error.Unavailable, noop.store().getAddress(rt, allocator, address));

    noop.overrides = .{ .context = backing.context, .put = backing.vtable.put, .get = backing.vtable.get };
    _ = try noop.store().put(rt, allocator, "artifact");
    const read = try noop.store().getAddress(rt, allocator, address);
    defer read.deinit(allocator);
    try expectEqualStrings("artifact", read.found);
    try expectError(error.Unavailable, noop.store().has(rt, allocator, &address.text()));
    try expectError(error.Unavailable, noop.store().findMissing(rt, allocator, &.{&address.text()}));
}

/// A shared tier whose uploads wait until the fixture opens the gate.
const Slow = struct {
    calls: std.atomic.Value(usize) = .init(0),
    entered: Io.Event = .unset,
    gate: Io.Event = .unset,
    result: Error!void = {},

    fn store(slow: *Slow) artifacts.noop.NoopStore {
        return .{ .overrides = .{ .context = slow, .put = put } };
    }

    fn put(context: *anyopaque, rt: artifacts.Runtime, _: Allocator, _: Digest, _: []const u8) Error!void {
        const slow: *Slow = @ptrCast(@alignCast(context));
        _ = slow.calls.fetchAdd(1, .acq_rel);
        slow.entered.set(rt.io);
        try slow.gate.wait(rt.io);
        return slow.result;
    }
};

const Joined = struct {
    memory: artifacts.memory.MemoryStore = .init(std.heap.smp_allocator),
    meter: Meter = .{},
    slow: Slow = .{},
    noop: artifacts.noop.NoopStore = undefined,
    combined: artifacts.combined.CombinedStore = undefined,

    fn init(joined: *Joined, timeout_ms: i64) !void {
        joined.* = .{};
        joined.noop = joined.slow.store();
        joined.combined = try .init(.{
            .local = joined.memory.store(),
            .remote = joined.noop.store(),
            .upload_timeout_ms = timeout_ms,
        });
    }

    fn deinit(joined: *Joined) void {
        joined.meter.registry.deinit();
        joined.memory.deinit();
    }

    fn put(joined: *Joined, bytes: []const u8) Error!void {
        _ = try joined.combined.store().put(joined.meter.runtime(), std.heap.smp_allocator, bytes);
    }

    fn waiters(joined: *Joined) usize {
        joined.combined.mutex.lockUncancelable(io);
        defer joined.combined.mutex.unlock(io);
        var count: usize = 0;
        var next = (joined.combined.uploads orelse return 0).waiters;
        while (next) |waiter| : (next = waiter.next) count += 1;
        return count;
    }

    fn expectWaiters(joined: *Joined, count: usize) !void {
        for (0..5_000) |_| {
            if (joined.waiters() == count) return;
            try io.sleep(.fromMilliseconds(1), .awake);
        }
        return error.TestTimeout;
    }
};

test "combined puts of the same bytes share one upload and its outcome" {
    for ([_]Error!void{ {}, error.TransportFailed }) |outcome| {
        var joined: Joined = undefined;
        try joined.init(60_000);
        defer joined.deinit();
        joined.slow.result = outcome;
        var group: Io.Group = .init;
        defer group.cancel(io);
        const Task = struct {
            fn run(owner: *Joined, bytes: []const u8, done: *std.atomic.Value(usize)) Io.Cancelable!void {
                owner.put(bytes) catch return;
                _ = done.fetchAdd(1, .acq_rel);
            }
        };
        var done: std.atomic.Value(usize) = .init(0);
        try group.concurrent(io, Task.run, .{ &joined, "same", &done });
        try joined.slow.entered.wait(io);
        for (0..2) |_| try group.concurrent(io, Task.run, .{ &joined, "same", &done });
        try joined.expectWaiters(2);
        try expectEqual(1, joined.slow.calls.load(.acquire));
        // Other bytes have their own upload.
        try group.concurrent(io, Task.run, .{ &joined, "other", &done });
        while (joined.slow.calls.load(.acquire) < 2) try io.sleep(.fromMilliseconds(1), .awake);
        joined.slow.gate.set(io);
        try group.await(io);
        // Every put answers from the local tier, whatever the shared tier said.
        try expectEqual(4, done.load(.acquire));
        try expectEqual(2, joined.slow.calls.load(.acquire));
        const dropped: u64 = if (outcome) |_| 0 else |_| 4;
        try joined.meter.expectDelta(.{ 4, 0, dropped, 0, 0 });
        // A settled upload is not replayed for a later put.
        try joined.put("same");
        try expectEqual(3, joined.slow.calls.load(.acquire));
        try expectEqual(null, joined.combined.uploads);
    }
}

test "a canceled upload releases its waiters and a canceled waiter leaves the upload" {
    var joined: Joined = undefined;
    try joined.init(60_000);
    defer joined.deinit();
    var uploader = try io.concurrent(Joined.put, .{ &joined, "same" });
    defer uploader.cancel(io) catch {};
    try joined.slow.entered.wait(io);
    var leaver = try io.concurrent(Joined.put, .{ &joined, "same" });
    defer leaver.cancel(io) catch {};
    try joined.expectWaiters(1);
    try expectError(error.Canceled, leaver.cancel(io));
    try joined.expectWaiters(0);
    var waiter = try io.concurrent(Joined.put, .{ &joined, "same" });
    defer waiter.cancel(io) catch {};
    try joined.expectWaiters(1);
    try expectError(error.Canceled, uploader.cancel(io));
    // The canceled upload is only a dropped transfer for the put that joined it.
    try waiter.await(io);
    try expectEqual(1, joined.slow.calls.load(.acquire));
    try joined.meter.expectDelta(.{ 3, 0, 1, 0, 0 });
    try expectEqual(null, joined.combined.uploads);
}

test "a waiter abandons a stalled upload at its own deadline" {
    var joined: Joined = undefined;
    try joined.init(60_000);
    defer joined.deinit();
    var uploader = try io.concurrent(Joined.put, .{ &joined, "same" });
    defer uploader.cancel(io) catch {};
    try joined.slow.entered.wait(io);
    var hurried = joined.meter.runtime();
    hurried.timeout = .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(5) } };
    _ = try joined.combined.store().put(hurried, allocator, "same");
    try joined.meter.expectDelta(.{ 2, 0, 1, 0, 0 });
    try joined.expectWaiters(0);
    joined.slow.gate.set(io);
    try uploader.await(io);
    try expectEqual(1, joined.slow.calls.load(.acquire));
}

test "immutable cache calls are counted by backend, namespace, operation and outcome" {
    var meter: Meter = .{};
    defer meter.registry.deinit();
    const rt = meter.runtime();
    const immutable = artifacts.immutable;
    var backing: immutable.MemoryCache = .init(allocator, .{ .max_entry_bytes = 4 });
    defer backing.deinit();
    const cache = backing.cache();
    const key: immutable.Key = .{ .namespace = "repo.blob", .parts = &.{"secret path"} };
    try expectEqual(null, try cache.get(rt, allocator, key));
    try expectEqual(.stored, try cache.put(rt, allocator, key, .{ .bytes = "abc" }));
    try expectEqual(.too_large, try cache.put(rt, allocator, key, .{ .bytes = "abcde" }));
    const hit = (try cache.get(rt, allocator, key)).?;
    hit.deinit(allocator);
    try expectError(error.InvalidNamespace, cache.get(rt, allocator, .{ .namespace = "Repo", .parts = &.{} }));

    const Broken = struct {
        fn match(context: *anyopaque, _: artifacts.Runtime, _: Allocator, _: []const u8) immutable.ImmutableCacheError!?immutable.OwnedEntry {
            const canceled: *bool = @ptrCast(@alignCast(context));
            return if (canceled.*) error.Canceled else error.CacheFailed;
        }

        fn put(_: *anyopaque, _: artifacts.Runtime, _: []const u8, _: immutable.Entry) immutable.ImmutableCacheError!immutable.PutOutcome {
            return error.CacheFailed;
        }
    };
    var canceled = false;
    const broken: immutable.Cache = .{
        .backend = .{ .context = &canceled, .match = Broken.match, .put = Broken.put },
        .label = "edge",
    };
    try expectError(error.CacheFailed, broken.get(rt, allocator, key));
    canceled = true;
    try expectError(error.Canceled, broken.get(rt, allocator, key));
    try expectError(error.CacheFailed, broken.put(rt, allocator, key, .{ .bytes = "abc" }));

    const points = try meter.registry.snapshot(allocator, io);
    defer allocator.free(points);
    var writer: Io.Writer.Allocating = .init(allocator);
    defer writer.deinit();
    for (points) |point| {
        try writer.writer.print("{s}", .{point.name});
        for (point.labels()) |label| try writer.writer.print(" {s}={s}", .{ label.name, label.value });
        try writer.writer.print(" {d} {}\n", .{ point.value, point.incremental });
    }
    try expectEqualStrings(
        \\flows_artifact_puts 0 false
        \\flows_artifact_gets 0 false
        \\flows_artifact_freshen_failures 0 false
        \\flows_artifact_remote_failures operation=put 0 false
        \\flows_artifact_remote_failures operation=write_back 0 false
        \\immutable_cache_requests backend=memory namespace=repo.blob operation=get outcome=hit 1 true
        \\immutable_cache_requests backend=memory namespace=repo.blob operation=get outcome=miss 1 true
        \\immutable_cache_bytes backend=memory namespace=repo.blob operation=get 3 true
        \\immutable_cache_requests backend=memory namespace=repo.blob operation=put outcome=stored 1 true
        \\immutable_cache_requests backend=memory namespace=repo.blob operation=put outcome=too_large 1 true
        \\immutable_cache_bytes backend=memory namespace=repo.blob operation=put 3 true
        \\immutable_cache_requests backend=edge namespace=repo.blob operation=get outcome=failed 1 true
        \\immutable_cache_requests backend=edge namespace=repo.blob operation=get outcome=interrupted 1 true
        \\immutable_cache_bytes backend=edge namespace=repo.blob operation=get 0 true
        \\immutable_cache_requests backend=edge namespace=repo.blob operation=put outcome=failed 1 true
        \\immutable_cache_bytes backend=edge namespace=repo.blob operation=put 0 true
        \\
    , writer.written());
}

test "artifact counter registry bounds its namespaces and survives failed allocations" {
    const Attempt = struct {
        fn run(failing: Allocator) !void {
            var registry: metrics.Registry = .init(failing);
            defer registry.deinit();
            const sink = registry.sink();
            const call: metrics.ImmutableCall = .{ .backend = "b", .namespace = "n", .operation = .get, .outcome = .miss };
            sink.record(sink.context, io, .{ .immutable = call });
            const points = try registry.snapshot(failing, io);
            defer failing.free(points);
            // A call that no series could hold is tallied and never half recorded.
            try expectEqual(@as(usize, if (registry.dropped == 1) 5 else 7), points.len);
            if (registry.dropped == 1) return error.OutOfMemory;
        }
    };
    try std.testing.checkAllAllocationFailures(allocator, Attempt.run, .{});

    var registry: metrics.Registry = .init(allocator);
    defer registry.deinit();
    const sink = registry.sink();
    for (0..metrics.maximum_namespaces + 3) |index| {
        var buffer: [8]u8 = undefined;
        const namespace = try std.fmt.bufPrint(&buffer, "n{d}", .{index});
        sink.record(sink.context, io, .{ .immutable = .{
            .backend = "b",
            .namespace = namespace,
            .operation = .put,
            .outcome = .stored,
            .bytes = 1,
        } });
    }
    try expectEqual(metrics.maximum_namespaces, registry.immutable.items.len);
    try expectEqual(3, registry.dropped);
}
