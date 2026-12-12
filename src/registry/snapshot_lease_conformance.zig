//! Native directory fixtures for lease acquisition, exclusion, and safe recovery.
const std = @import("std");
const builtin = @import("builtin");
const files = @import("snapshot_lease_files.zig");
const artifact = @import("../artifacts.zig");
const descriptor = @import("descriptor.zig");
const publication = @import("execution_snapshot_publish.zig");
const snapshot = @import("snapshot_lease.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;
const lock = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.lock";
const foreign_owner = "2gq58fu257-31p361mz1-1700000000000";
const native_owner = "1y2p0ij32e8e8-za-1700000000000";
const epoch = 1_700_000_000_000;

fn requireNative() !void {
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
}

fn read(dir: std.Io.Dir, name: []const u8, buffer: []u8) ![]const u8 {
    const opened = try dir.openFile(io, name, .{ .follow_symlinks = false });
    defer opened.close(io);
    return buffer[0..try opened.readPositionalAll(io, buffer, 0)];
}

fn seed(dir: std.Io.Dir, value: []const u8, wall_ms: u64) !void {
    const file = try dir.createFile(io, lock, .{ .exclusive = true, .read = true });
    defer file.close(io);
    try file.writeStreamingAll(io, value);
    try files.stamp(io, file, wall_ms);
}

const Time = struct {
    wall_time: std.atomic.Value(u64) = .init(epoch),
    elapsed_time: std.atomic.Value(u64) = .init(0),
    waiter: std.Io.Event = .unset,
    beat_wait: std.Io.Event = .unset,
    permit_beat: std.Io.Event = .unset,
    beat_done: std.Io.Event = .unset,
    beat_sleeps: std.atomic.Value(usize) = .init(0),
    hold_retry: bool = false,
    schedule_beat: bool = false,
    wait_while_canceled: std.Io.Event = .unset,

    fn clock(time: *Time) snapshot.Clock {
        return .{ .context = time, .wall_ms = wall, .elapsed_ms = elapsed, .sleep = sleep };
    }

    fn get(context: ?*anyopaque) *Time {
        return @ptrCast(@alignCast(context.?));
    }

    fn wall(context: ?*anyopaque, host_io: std.Io) (std.Io.Cancelable || error{InvalidLeaseClock})!u64 {
        try host_io.checkCancel();
        return get(context).wall_time.load(.acquire);
    }

    fn elapsed(context: ?*anyopaque, host_io: std.Io) (std.Io.Cancelable || error{InvalidLeaseClock})!u64 {
        try host_io.checkCancel();
        return get(context).elapsed_time.load(.acquire);
    }

    fn sleep(context: ?*anyopaque, host_io: std.Io, ms: u32) std.Io.Cancelable!void {
        const time = get(context);
        if (ms == 10_000) {
            const beat = time.beat_sleeps.fetchAdd(1, .acq_rel);
            if (beat == 0 and time.schedule_beat) {
                time.beat_wait.set(host_io);
                return time.permit_beat.wait(host_io);
            }
            time.beat_done.set(host_io);
            return time.wait_while_canceled.wait(host_io);
        }
        time.waiter.set(host_io);
        if (time.hold_retry) return time.wait_while_canceled.wait(host_io);
        _ = time.elapsed_time.fetchAdd(ms, .acq_rel);
        try host_io.checkCancel();
    }
};

fn attempt(service: *const snapshot.Service) snapshot.Error!void {
    const held = try service.acquire(allocator, io, lock);
    defer held.release();
    try held.check();
}

fn wait(event: *std.Io.Event) !void {
    try event.waitTimeout(io, .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(3) } });
}

test "execution snapshot lease adapter owns only the authorized root and cleans up exact native evidence" {
    try requireNative();
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    var time: Time = .{};
    var service: snapshot.Service = .{ .root = scratch.dir, .clock = time.clock(), .entropy = .system };
    const adapter = service.asPublisherLease();
    const invalid = adapter.acquire(adapter.context, allocator, io, scratch.dir, "../lease.lock");
    try std.testing.expectError(error.UnsafeLease, invalid);
    try scratch.dir.createDir(io, "other", .default_dir);
    const other = try scratch.dir.openDir(io, "other", .{ .follow_symlinks = false });
    defer other.close(io);
    try std.testing.expectError(error.InvalidLeaseScope, adapter.acquire(adapter.context, allocator, io, other, lock));
    const owner = try adapter.acquire(adapter.context, allocator, io, scratch.dir, lock);
    var released = false;
    defer if (!released) owner.release(owner.context, io);
    try owner.check(owner.context, io);
    var buffer: [96]u8 = undefined;
    const token = try read(scratch.dir, lock, &buffer);
    try std.testing.expect(std.mem.endsWith(u8, token, "-1700000000000"));
    const observed = try files.observe(io, scratch.dir, lock);
    try std.testing.expect(observed.owner.token.native());
    owner.release(owner.context, io);
    released = true;
    try std.testing.expect((try files.observe(io, scratch.dir, lock)) == .missing);
}

test "execution snapshot lease waits concurrently and cancellation preserves the active owner" {
    try requireNative();
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    var holder_clock: Time = .{};
    var contender_clock: Time = .{ .hold_retry = true };
    const holder: snapshot.Service = .{ .root = scratch.dir, .clock = holder_clock.clock(), .entropy = .system };
    const contender: snapshot.Service = .{ .root = scratch.dir, .clock = contender_clock.clock(), .entropy = .system };
    const held = try holder.acquire(allocator, io, lock);
    var released = false;
    defer if (!released) held.release();
    var before: [96]u8 = undefined;
    const previous = try read(scratch.dir, lock, &before);
    var task = try io.concurrent(attempt, .{&contender});
    var ended = false;
    defer if (!ended) task.cancel(io) catch |err| {
        if (err != error.Canceled) std.log.warn("unexpected lease fixture error: {s}", .{@errorName(err)});
    };
    try wait(&contender_clock.waiter);
    try std.testing.expectError(error.Canceled, task.cancel(io));
    ended = true;
    var after: [96]u8 = undefined;
    try std.testing.expectEqualStrings(previous, try read(scratch.dir, lock, &after));
    try held.check();
    held.release();
    released = true;
    try attempt(&contender);
}

test "execution snapshot lease heartbeats the pinned inode and refuses a successor on release" {
    try requireNative();
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    var time: Time = .{ .schedule_beat = true };
    const service: snapshot.Service = .{ .root = scratch.dir, .clock = time.clock(), .entropy = .system };
    const held = try service.acquire(allocator, io, lock);
    var released = false;
    defer if (!released) held.release();
    try wait(&time.beat_wait);
    const before = (try files.observe(io, scratch.dir, lock)).owner;
    time.wall_time.store(epoch + 10_000, .release);
    time.permit_beat.set(io);
    try wait(&time.beat_done);
    const after = (try files.observe(io, scratch.dir, lock)).owner;
    try std.testing.expect(before.same(&after));
    try std.testing.expectEqual(@as(i96, epoch + 10_000) * std.time.ns_per_ms, after.stat.mtime.nanoseconds);

    try scratch.dir.rename(lock, scratch.dir, "displaced", io);
    try seed(scratch.dir, foreign_owner, epoch + 11_000);
    try std.testing.expectError(error.LeaseLost, held.check());
    held.release();
    released = true;
    var buffer: [96]u8 = undefined;
    try std.testing.expectEqualStrings(foreign_owner, try read(scratch.dir, lock, &buffer));
    try std.testing.expectEqualStrings(after.token.text(), try read(scratch.dir, "displaced", &buffer));
}

test "execution snapshot lease reclaims an abandoned marked inode and preserves a foreign stale owner" {
    try requireNative();
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    var time: Time = .{};
    const service: snapshot.Service = .{
        .root = scratch.dir,
        .clock = time.clock(),
        .entropy = .system,
        .options = .{ .acquire_within_ms = 125 },
    };
    try seed(scratch.dir, native_owner, epoch - 60_001);
    const observed = (try files.observe(io, scratch.dir, lock)).owner;
    try std.testing.expect(observed.token.native());
    const recovered = try service.acquire(allocator, io, lock);
    var released = false;
    defer if (!released) recovered.release();
    const fresh = (try files.observe(io, scratch.dir, lock)).owner;
    try std.testing.expect(!observed.same(&fresh));
    recovered.release();
    released = true;
    try std.testing.expect((try files.observe(io, scratch.dir, lock)) == .missing);
    try seed(scratch.dir, foreign_owner, epoch - 60_001);
    try std.testing.expectError(error.LeaseTimeout, service.acquire(allocator, io, lock));
    var buffer: [96]u8 = undefined;
    try std.testing.expectEqualStrings(foreign_owner, try read(scratch.dir, lock, &buffer));
}

test "execution snapshot lease leaves stale live descriptors and abandoned generation claims alone" {
    try requireNative();
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    var holder_clock: Time = .{};
    var contender_clock: Time = .{};
    const service: snapshot.Service = .{ .root = scratch.dir, .clock = holder_clock.clock(), .entropy = .system };
    var contender = service;
    contender.options.acquire_within_ms = 125;
    contender.clock = contender_clock.clock();
    const held = try service.acquire(allocator, io, lock);
    var released = false;
    defer if (!released) held.release();
    const prior = (try files.observe(io, scratch.dir, lock)).owner;
    contender_clock.wall_time.store(epoch + 60_001, .release);
    try std.testing.expectError(error.LeaseTimeout, contender.acquire(allocator, io, lock));
    const current = (try files.observe(io, scratch.dir, lock)).owner;
    try std.testing.expect(prior.same(&current));
    const claim = try files.mutationName(lock, .claim, &prior.token);
    try scratch.dir.writeFile(io, .{ .sub_path = claim.text(), .data = foreign_owner });
    held.release();
    released = true;
    // Release and reclamation must both leave this generation with a claim.
    try std.testing.expectError(error.LeaseTimeout, contender.acquire(allocator, io, lock));
    try std.testing.expect(prior.same(&(try files.observe(io, scratch.dir, lock)).owner));
    var buffer: [96]u8 = undefined;
    try std.testing.expectEqualStrings(foreign_owner, try read(scratch.dir, claim.text(), &buffer));
}

test "execution snapshot lease refuses symlink evidence and treats legacy directories as contention" {
    try requireNative();
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    var time: Time = .{};
    const service: snapshot.Service = .{ .root = scratch.dir, .clock = time.clock(), .entropy = .system, .options = .{ .acquire_within_ms = 100 } };
    try scratch.dir.writeFile(io, .{ .sub_path = "elsewhere", .data = "unchanged" });
    try scratch.dir.symLink(io, "elsewhere", lock, .{});
    try std.testing.expectError(error.UnsafeLease, service.acquire(allocator, io, lock));
    var buffer: [96]u8 = undefined;
    try std.testing.expectEqualStrings("unchanged", try read(scratch.dir, "elsewhere", &buffer));
    try scratch.dir.deleteFile(io, lock);
    try scratch.dir.createDir(io, lock, .default_dir);
    try std.testing.expectError(error.LeaseTimeout, service.acquire(allocator, io, lock));
    const retained = try scratch.dir.statFile(io, lock, .{ .follow_symlinks = false });
    try std.testing.expect(retained.kind == .directory);
}

test "execution snapshot lease guards real publisher and CAS through a successful retry" {
    try requireNative();
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    try scratch.dir.createDir(io, "executions", .default_dir);
    const indexes = try scratch.dir.openDir(io, "executions", .{ .follow_symlinks = false });
    defer indexes.close(io);
    const runtime = artifact.runtime(io, .standard);
    var store = try artifact.filesystem.FileStore.open(runtime, scratch.dir, "objects", .{});
    defer store.deinit(runtime);
    var service: snapshot.Service = .{ .root = indexes, .entropy = .system };
    const Evidence = struct {
        fn locks(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io) anyerror![64]u8 {
            return "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945".*;
        }
        fn verify(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: descriptor.Descriptor, path: []const u8, modules: []const publication.Module) anyerror!void {
            if (!std.mem.eql(u8, path, "/fixture/task/flow.mdx") or modules.len != 1 or
                !std.mem.eql(u8, modules[0].bytes, modules[0].source) or modules[0].links.len != 0) return error.CompilationChanged;
        }
    };
    const publisher: publication.Publisher = .{
        .executions = indexes,
        .store = store.store(),
        .runtime = runtime,
        .digest = .standard,
        .lockfiles = .{ .context = null, .measure = Evidence.locks },
        .validator = .{ .context = null, .verify = Evidence.verify },
        .lease = service.asPublisherLease(),
        .random = .system,
    };
    const wire =
        \\{"name":"task","description":"Fixture","path":"/fixture/task/flow.mdx",
        \\ "body":{"_tag":"Markdown","path":"/fixture/task/flow.mdx","baseDirectory":"/fixture/task",
        \\         "contentDigest":"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"},
        \\ "input":{"_tag":"MarkdownArgs"},"output":{"_tag":"MarkdownOutput"},"model":{"_tag":"None"},"placement":{"_tag":"None"},
        \\ "flows":[],"capabilities":[],"effects":{"reads":[],"writes":[],"mode":"hermetic","onConflict":"serialize","tier":"sealed"},
        \\ "modelInvocable":true,"frontmatter":{},"provenance":{"root":"/fixture","source":"project"}}
    ;
    var json = try std.json.parseFromSlice(std.json.Value, allocator, wire, .{});
    defer json.deinit();
    const closure: publication.Closure = .{
        .descriptor = json.value,
        .entry = "/fixture/task/flow.mdx",
        .entry_bytes = "hello",
        .modules = &.{.{ .path = "/fixture/task/flow.mdx", .source = "hello", .bytes = "hello" }},
    };
    const first = (try publisher.pin(allocator, closure)).ok;
    try std.testing.expect(first.outcome == .published);
    const second = (try publisher.pin(allocator, closure)).ok;
    try std.testing.expect(second.outcome == .retained and first.manifest.eql(second.manifest));
    var buffer: [69]u8 = undefined;
    const name = try std.fmt.bufPrint(&buffer, "{s}.lock", .{&first.execution});
    try std.testing.expect((try files.observe(io, indexes, name)) == .missing);
}
