//! Fixtures for the pinned backup marker and per-digest lock files. The marker
//! verdicts and the directory layout were produced by
//! packages/smithers/flows/artifacts/src/ArtifactBackupLease.ts at
//! 22e35152356d4d1a9f46e8e93a26be620af7a1a6 under a fixed clock.
const std = @import("std");
const artifacts = @import("../artifacts.zig");
const crypto = @import("../crypto.zig");
const fixture = @import("file_lease_conformance.zig");
const locks = @import("locks.zig");
const Io = std.Io;
const Dir = Io.Dir;
const backup = artifacts.backup_lease;
const FileStore = artifacts.filesystem.FileStore;
const Time = fixture.Time;
const epoch = fixture.epoch;

const allocator = std.testing.allocator;
const io = std.testing.io;
const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const expectError = std.testing.expectError;
const expectEqualStrings = std.testing.expectEqualStrings;

const Seen = struct {
    lost: std.atomic.Value(usize) = .init(0),
    refused: std.atomic.Value(u16) = .init(0),

    fn runtime(seen: *Seen) artifacts.Runtime {
        var value = artifacts.runtime(io, .standard);
        value.observer = .{ .context = seen, .observe = observe };
        return value;
    }

    fn cause(seen: *Seen) anyerror {
        return @errorFromInt(seen.refused.load(.acquire));
    }

    fn observe(context: ?*anyopaque, event: artifacts.Observation) void {
        const seen: *Seen = @ptrCast(@alignCast(context.?));
        switch (event.event) {
            .lease_lost => _ = seen.lost.fetchAdd(1, .acq_rel),
            .storage_failed => seen.refused.store(@intFromError(event.cause), .release),
            else => {},
        }
    }
};

fn note(ran: *bool) error{}!void {
    ran.* = true;
}

test "backup marker fences a sweep until it is past the pinned age" {
    const rt = artifacts.runtime(io, .standard);
    for ([_]struct { i64, bool }{ .{ -5_000, false }, .{ 0, false }, .{ 60_000, false }, .{ 60_001, true } }) |vector| {
        const age, const sweeps = vector;
        var tmp = std.testing.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        var time: Time = .{};
        try fixture.plant(tmp.dir, backup.marker_name, "someone", age);
        var ran = false;
        try expectEqual(sweeps, try backup.unlessActive(rt, tmp.dir, time.clock(), note, .{&ran}));
        try expectEqual(sweeps, ran);
        // A stale marker belongs to a crashed backup and is removed by the sweep.
        if (sweeps) try fixture.expectNames(tmp.dir, &.{".locks"}) else {
            try fixture.expectNames(tmp.dir, &.{ ".backup-lease", ".locks" });
            try expectEqual(null, try backup.tryAcquire(allocator, rt, tmp.dir, time.clock()));
        }
        try expectLocks(tmp.dir, &.{});
    }
}

fn expectLocks(objects: Dir, names: []const []const u8) !void {
    const directory = try objects.openDir(io, ".locks", .{ .iterate = true });
    defer directory.close(io);
    try fixture.expectNames(directory, names);
}

test "backup lease leaves the pinned private layout and releases only its own marker" {
    const rt = artifacts.runtime(io, .standard);
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var time: Time = .{};
    const held = (try backup.tryAcquire(allocator, rt, tmp.dir, time.clock())).?;
    try fixture.expectNames(tmp.dir, &.{ ".backup-lease", ".locks" });
    try expectLocks(tmp.dir, &.{});
    if (@hasDecl(Io.File.Permissions, "toMode")) {
        const marker = try tmp.dir.statFile(io, ".backup-lease", .{});
        try expectEqual(0o600, marker.permissions.toMode() & 0o777);
        const directory = try tmp.dir.statFile(io, ".locks", .{});
        try expectEqual(0o700, directory.permissions.toMode() & 0o777);
    }
    var buffer: [64]u8 = undefined;
    try expect(std.mem.endsWith(u8, try fixture.read(tmp.dir, ".backup-lease", &buffer), "-1700000000000"));
    held.release();
    try fixture.expectNames(tmp.dir, &.{".locks"});

    const next = (try backup.tryAcquire(allocator, rt, tmp.dir, time.clock())).?;
    try fixture.plant(tmp.dir, ".backup-lease", "successor", 0);
    next.release();
    try expectEqualStrings("successor", try fixture.read(tmp.dir, ".backup-lease", &buffer));
    try expectLocks(tmp.dir, &.{});
}

test "backup lease renews its marker and reports a replaced one before the next copy" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var seen: Seen = .{};
    var time: Time = .{};
    const held = (try backup.tryAcquire(allocator, seen.runtime(), tmp.dir, time.clock())).?;
    defer held.release();
    time.wall.store(epoch + 49_999, .release);
    try held.check();
    time.beats.post(io);
    for (0..5_000) |_| {
        if (held.protected_until.load(.acquire) == epoch + 99_999) break;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    time.wall.store(epoch + 99_998, .release);
    try held.check();
    try expectEqual(epoch + 49_999, (try artifacts.file_lease.modifiedMs(io, tmp.dir, ".backup-lease")).?);

    try fixture.plant(tmp.dir, ".backup-lease", "successor", 0);
    for (0..5_000) |_| {
        held.protection.check() catch break;
        // The gate's own heartbeat can take a permit too.
        time.beats.post(io);
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    try expectError(error.LeaseLost, held.check());
    try expectEqual(1, seen.lost.load(.acquire));
}

test "backup lease expires ten seconds before a sweep may ignore its marker" {
    const Work = struct {
        fn run(time: *Time, stopped: *bool) !void {
            time.wall.store(epoch + 50_000, .release);
            time.deadlines.post(io);
            var never: Io.Event = .unset;
            // The bound only makes a lost cancelation fail instead of hang.
            never.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } }) catch |err| {
                stopped.* = err == error.Canceled;
                return err;
            };
        }
    };
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var seen: Seen = .{};
    {
        var time: Time = .{};
        const held = (try backup.tryAcquire(allocator, seen.runtime(), tmp.dir, time.clock())).?;
        defer held.release();
        time.wall.store(epoch + 49_999, .release);
        try held.check();
        time.wall.store(epoch + 50_000, .release);
        try expectError(error.LeaseExpired, held.check());
        var ran = false;
        try expect(!try backup.unlessActive(seen.runtime(), tmp.dir, time.clock(), note, .{&ran}));
        try expect(!ran);
    }

    var other: Time = .{};
    var stopped = false;
    try expectError(error.LeaseExpired, backup.withLease(allocator, seen.runtime(), tmp.dir, other.clock(), Work.run, .{
        &other, &stopped,
    }));
    try expect(stopped);
    try fixture.expectNames(tmp.dir, &.{".locks"});
}

const Shared = struct {
    fn options(time: *Time) artifacts.filesystem.Options {
        return .{ .lock_files = .{ .allocator = allocator, .clock = time.clock() } };
    }

    fn lockPath(buffer: *[80]u8, address: artifacts.Digest) ![]const u8 {
        return std.fmt.bufPrint(buffer, ".locks/{s}.lock", .{&address.text()});
    }
};

test "filesystem CAS waits for the lock file of the same digest only when configured" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var seen: Seen = .{};
    const rt = seen.runtime();
    var time: Time = .{};
    var native: FileStore = .{ .root = tmp.dir, .options = .{} };
    const first = try native.store().put(rt, allocator, "native");
    try expectError(error.FileNotFound, tmp.dir.statFile(io, ".locks", .{}));

    var files: FileStore = .{ .root = tmp.dir, .options = Shared.options(&time) };
    const address = try rt.hash.hash("artifact");
    try tmp.dir.createDir(io, ".locks", .default_dir);
    var buffer: [80]u8 = undefined;
    const path = try Shared.lockPath(&buffer, address);
    try fixture.plant(tmp.dir, path, "a TypeScript writer", 0);
    try expectError(error.Unavailable, files.store().put(rt, allocator, "artifact"));
    try expectEqual(error.LeaseTimeout, seen.cause());
    try expectEqual(120_000, time.awake.load(.acquire));
    try expect(!try files.store().has(rt, allocator, &address.text()));
    // Another digest has another lock.
    try expect((try files.deleteIfOlder(rt, first, .zero)) == .retained);
    _ = try files.store().put(rt, allocator, "other");

    // A caller's deadline shortens the wait.
    var hurried = rt;
    hurried.timeout = .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(40) } };
    const before = time.awake.load(.acquire);
    try expectError(error.Unavailable, files.store().put(hurried, allocator, "artifact"));
    try expectEqual(40, time.awake.load(.acquire) - before);

    // The writer crashed: its lock goes stale and this store recovers it.
    time.wall.store(epoch + 60_001, .release);
    try expect(address.eql(try files.store().put(rt, allocator, "artifact")));
    try expect(try files.store().has(rt, allocator, &address.text()));
    try expectLocks(tmp.dir, &.{});
}

test "filesystem CAS sweep and backup honor the marker of the other runtime" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const rt = artifacts.runtime(io, .standard);
    var time: Time = .{};
    var files: FileStore = .{ .root = tmp.dir, .options = Shared.options(&time) };
    const address = try files.store().put(rt, allocator, "artifact");
    const listed = try files.list(rt, allocator);
    defer allocator.free(listed);
    try expectEqual(1, listed.len);
    const age = listed[0].last_modified;

    try fixture.plant(tmp.dir, ".backup-lease", "a TypeScript backup", 0);
    try expect((try files.deleteIfOlder(rt, address, age)) == .backup_active);
    try expectEqual(null, try files.tryBackupLease(rt));
    time.wall.store(epoch + 60_001, .release);
    const lease = (try files.tryBackupLease(rt)).?;
    try lease.check(rt);
    try expect((try files.deleteIfOlder(rt, address, age)) == .backup_active);
    try expectEqual(null, try files.tryBackupLease(rt));
    try expect(try files.store().has(rt, allocator, &address.text()));

    // A holder that stalls past its protection must discard the backup.
    time.wall.store(epoch + 200_000, .release);
    try expectError(error.Unavailable, lease.check(rt));
    lease.release(rt);
    try expect((try files.deleteIfOlder(rt, address, .zero)) == .retained);
    try expect((try files.deleteIfOlder(rt, address, age)) == .removed);
    try expect((try files.deleteIfOlder(rt, address, age)) == .missing);
    try expectLocks(tmp.dir, &.{});

    // Without lock files the native lease keeps its earlier behavior.
    const native: FileStore = .{ .root = tmp.dir, .options = .{} };
    const plain = (try native.tryBackupLease(rt)).?;
    try plain.check(rt);
    try expectError(error.FileNotFound, tmp.dir.statFile(io, ".backup-lease", .{}));
    plain.release(rt);
}

test "filesystem CAS stops before publishing once its digest lock is replaced" {
    const Hash = struct {
        dir: Dir,
        corrupt: bool = false,

        /// The store measures the occupant while it holds the lock.
        fn hash(context: ?*anyopaque, bytes: []const u8) error{DigestFailed}![32]u8 {
            const state: *@This() = @ptrCast(@alignCast(context.?));
            if (std.mem.eql(u8, bytes, "corrupt")) {
                const address: artifacts.Digest = .{ .bytes = try crypto.Digest.standard.hash("artifact") };
                var buffer: [80]u8 = undefined;
                const path = Shared.lockPath(&buffer, address) catch return error.DigestFailed;
                fixture.plant(state.dir, path, "successor", 0) catch return error.DigestFailed;
                state.corrupt = true;
            }
            return crypto.Digest.standard.hash(bytes);
        }
    };
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var state: Hash = .{ .dir = tmp.dir };
    var seen: Seen = .{};
    var rt = seen.runtime();
    rt.hash = .{ .context = &state, .hash_fn = Hash.hash };
    const address = try rt.hash.hash("artifact");
    const name = address.text();
    try tmp.dir.createDir(io, name[0..2], .default_dir);
    var buffer: [67]u8 = undefined;
    const path = try std.fmt.bufPrint(&buffer, "{s}/{s}", .{ name[0..2], &name });
    try fixture.plant(tmp.dir, path, "corrupt", 0);
    var time: Time = .{};
    var files: FileStore = .{ .root = tmp.dir, .options = Shared.options(&time) };
    try expectError(error.Unavailable, files.store().put(rt, allocator, "artifact"));
    try expect(state.corrupt);
    try expectEqual(1, seen.lost.load(.acquire));
    var content: [16]u8 = undefined;
    try expectEqualStrings("corrupt", try fixture.read(tmp.dir, path, &content));
}

test "a replaced lock directory refuses the holder's release instead of removing elsewhere" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var seen: Seen = .{};
    var time: Time = .{};
    var lock: locks.Lock = undefined;
    try lock.acquire(seen.runtime(), tmp.dir, "digest", time.clock());
    try tmp.dir.rename(".locks", tmp.dir, "moved", io);
    try tmp.dir.createDir(io, ".locks", .default_dir);
    try fixture.plant(tmp.dir, ".locks/digest.lock", "successor", 0);
    try expectError(error.LeaseRefused, lock.release());
    try expectEqual(error.LockDirectoryReplaced, seen.cause());
    var buffer: [16]u8 = undefined;
    try expectEqualStrings("successor", try fixture.read(tmp.dir, ".locks/digest.lock", &buffer));

    try tmp.dir.symLink(io, "moved", "linked", .{ .is_directory = true });
    const linked = try tmp.dir.createDirPathOpen(io, "objects", .{});
    defer linked.close(io);
    try linked.symLink(io, "../moved", ".locks", .{ .is_directory = true });
    try expectError(error.LeaseRefused, lock.acquire(seen.runtime(), linked, "digest", time.clock()));
}

test "filesystem CAS reclaims only the leftovers that the pinned store removes" {
    // The pinned FileSystemArtifactStore.ts chose the same names at that commit.
    const minute = 60 * 1000;
    const leftovers = [_]struct { []const u8, i64, bool }{
        .{ "ab/old.tmp-1", 61 * minute, true },
        .{ "ab/young.tmp-1", 59 * minute, false },
        .{ "ab/old.stale-1", 61 * minute, false },
        .{ "ab/plain", 61 * minute, false },
        .{ ".locks/old.stale-1", 61 * minute, true },
        .{ ".locks/young.stale-1", 59 * minute, false },
        .{ ".locks/old.lock", 61 * minute, false },
        .{ ".locks/old.lock.reclaim-1", 61 * minute, false },
        .{ ".locks/old.tmp-1", 61 * minute, true },
        .{ "zz/old.tmp-1", 61 * minute, false },
        .{ "abc/old.tmp-1", 61 * minute, false },
        .{ "old.tmp-1", 61 * minute, false },
        .{ "ab/dir.tmp-1/x", 61 * minute, false },
    };
    const rt = artifacts.runtime(io, .standard);
    const now = Io.Clock.real.now(io).toMilliseconds();
    for ([_]bool{ false, true }) |enabled| {
        var tmp = std.testing.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        var seeded: FileStore = .{ .root = tmp.dir, .options = .{} };
        _ = try seeded.store().put(rt, allocator, "one");
        for (leftovers) |leftover| {
            const path, const age, _ = leftover;
            try tmp.dir.createDirPath(io, std.fs.path.dirnamePosix(path) orelse ".");
            try fixture.plant(tmp.dir, path, "x", epoch - now + age);
        }
        try tmp.dir.symLink(io, "plain", "ab/link.tmp-1", .{});
        try tmp.dir.setTimestamps(io, "ab/link.tmp-1", .{
            .follow_symlinks = false,
            .modify_timestamp = .{ .new = .zero },
        });
        var files: FileStore = .{ .root = tmp.dir, .options = .{ .reclaim_scratch = enabled } };
        // A deduplicated put writes nothing, so it does not look for leftovers.
        _ = try files.store().put(rt, allocator, "one");
        try expect(try present(tmp.dir, "ab/old.tmp-1"));
        _ = try files.store().put(rt, allocator, "two");
        for (leftovers) |leftover| {
            const path, _, const removed = leftover;
            try expectEqual(!(enabled and removed), try present(tmp.dir, path));
        }
        try expect(try present(tmp.dir, "ab/link.tmp-1"));
        // Later writes of the same store do not look again.
        try fixture.plant(tmp.dir, "ab/later.tmp-1", "x", epoch - now + 61 * minute);
        _ = try files.store().put(rt, allocator, "three");
        try expect(try present(tmp.dir, "ab/later.tmp-1"));
    }
}

fn present(dir: Dir, path: []const u8) !bool {
    _ = dir.statFile(io, path, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => return err,
    };
    return true;
}

test "backup lease frees its state after every failed allocation" {
    const Attempt = struct {
        fn run(failing: std.mem.Allocator, objects: Dir) !void {
            const rt = artifacts.runtime(io, .standard);
            var files: FileStore = .{ .root = objects, .options = .{ .lock_files = .{ .allocator = failing } } };
            const address = try files.store().put(rt, failing, "artifact");
            const lease = (try files.tryBackupLease(rt)).?;
            defer lease.release(rt);
            try expect((try files.deleteIfOlder(rt, address, .zero)) == .backup_active);
        }
    };
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try std.testing.checkAllAllocationFailures(allocator, Attempt.run, .{tmp.dir});
    try expectLocks(tmp.dir, &.{});
    try expectError(error.FileNotFound, tmp.dir.statFile(io, ".backup-lease", .{}));
}
