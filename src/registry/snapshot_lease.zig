//! Scoped execution-snapshot lease with compatible on-disk owner evidence.
const std = @import("std");
const crypto = @import("../crypto.zig");
const publication = @import("execution_snapshot_publish.zig");
const files = @import("snapshot_lease_files.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;

pub const Error = Allocator.Error || Io.ConcurrentError || files.Error || error{
    InvalidLeaseOptions,
    InvalidLeaseClock,
    InvalidLeaseScope,
    LeaseTimeout,
    LeaseLost,
    LeaseExpired,
};

pub const Clock = struct {
    context: ?*anyopaque = null,
    wall_ms: *const fn (?*anyopaque, Io) (Io.Cancelable || error{InvalidLeaseClock})!u64 = wall,
    elapsed_ms: *const fn (?*anyopaque, Io) (Io.Cancelable || error{InvalidLeaseClock})!u64 = elapsed,
    sleep: *const fn (?*anyopaque, Io, u32) Io.Cancelable!void = sleepAwake,

    fn wall(_: ?*anyopaque, io: Io) (Io.Cancelable || error{InvalidLeaseClock})!u64 {
        return milliseconds(io, .real);
    }

    fn elapsed(_: ?*anyopaque, io: Io) (Io.Cancelable || error{InvalidLeaseClock})!u64 {
        return milliseconds(io, .awake);
    }

    fn milliseconds(io: Io, clock: Io.Clock) (Io.Cancelable || error{InvalidLeaseClock})!u64 {
        try io.checkCancel();
        const granularity = clock.resolution(io) catch return error.InvalidLeaseClock;
        if (granularity.nanoseconds <= 0) return error.InvalidLeaseClock;
        return std.math.cast(u64, @divTrunc(clock.now(io).nanoseconds, std.time.ns_per_ms)) orelse error.InvalidLeaseClock;
    }

    fn sleepAwake(_: ?*anyopaque, io: Io, duration: u32) Io.Cancelable!void {
        try io.sleep(.fromMilliseconds(duration), .awake);
    }
};

pub const Options = struct {
    heartbeat_ms: u32 = 10_000,
    stale_after_ms: u32 = 60_000,
    acquire_within_ms: u32 = 120_000,
    retry_ms: u32 = 25,
    /// Enable only on a shared filesystem where advisory locks fence every
    /// native owner. Older, unmarked owners are never reclaimed by this port.
    reclaim_native: bool = true,

    fn validate(options: Options) Error!void {
        if (options.heartbeat_ms == 0 or options.heartbeat_ms >= options.stale_after_ms or
            options.acquire_within_ms == 0 or options.retry_ms == 0) return error.InvalidLeaseOptions;
    }
};

pub const Observer = struct {
    context: ?*anyopaque,
    observe: *const fn (?*anyopaque, Stage, anyerror) void,

    pub const Stage = enum { heartbeat, release, claim_cleanup, staging_cleanup, stale_recovery };
};

pub const Service = struct {
    /// Borrow the trusted pinned directory through every lease and finalizer.
    root: Dir,
    clock: Clock = .{},
    entropy: crypto.host.SecureRandom,
    options: Options = .{},
    observer: ?Observer = null,

    pub fn asPublisherLease(service: *Service) publication.Lease {
        return .{ .context = service, .acquire = acquireForPublisher };
    }

    pub fn acquire(service: *const Service, allocator: Allocator, io: Io, basename: []const u8) Error!*Held {
        try io.checkCancel();
        try service.options.validate();
        const name = try files.lockName(basename);
        const entered = try service.clock.elapsed_ms(service.clock.context, io);
        const deadline = @as(u128, entered) + service.options.acquire_within_ms;
        const token = try files.Token.mint(io, service.entropy, try service.clock.wall_ms(service.clock.context, io));
        const held = try allocator.create(Held);
        errdefer allocator.destroy(held);
        while (true) {
            try io.checkCancel();
            _ = try service.remaining(io, entered, deadline);
            switch (try files.observe(io, service.root, &name)) {
                .missing => if (try service.createOwner(io, &name, token)) |owned| {
                    held.* = .{
                        .service = service,
                        .allocator = allocator,
                        .io = io,
                        .name = name,
                        .file = owned.file,
                        .record = owned.record,
                    };
                    errdefer held.finish();
                    _ = try service.remaining(io, entered, deadline);
                    // Install the scope before exposing a usable guard. If
                    // concurrency is unavailable we release the new owner.
                    try held.beating.concurrent(io, Held.heartbeat, .{held});
                    try held.check();
                    return held;
                },
                .owner => |record| {
                    if (service.options.reclaim_native and record.token.native() and try service.stale(io, &record)) {
                        const removed = service.reclaim(io, &name, &record, &token) catch |err| switch (err) {
                            error.LeaseChanged => unchanged: {
                                service.report(.stale_recovery, err);
                                break :unchanged false;
                            },
                            else => return err,
                        };
                        if (removed) continue;
                    }
                },
                .busy => {},
            }
            const left = try service.remaining(io, entered, deadline);
            try service.clock.sleep(service.clock.context, io, @intCast(@min(left, service.options.retry_ms)));
        }
    }

    fn acquireForPublisher(context: ?*anyopaque, allocator: Allocator, io: Io, root: Dir, name: []const u8) anyerror!publication.Lease.Guard {
        const service: *const Service = @ptrCast(@alignCast(context orelse return error.InvalidLeaseScope));
        if (service.root.handle != root.handle) return error.InvalidLeaseScope;
        const held = try service.acquire(allocator, io, name);
        return .{ .context = held, .check = Held.guardCheck, .release = Held.guardRelease };
    }

    fn remaining(service: *const Service, io: Io, entered: u64, deadline: u128) Error!u64 {
        const now = try service.clock.elapsed_ms(service.clock.context, io);
        if (now < entered) return error.InvalidLeaseClock;
        if (now >= deadline) return error.LeaseTimeout;
        return @intCast(deadline - now);
    }

    fn stale(service: *const Service, io: Io, record: *const files.Record) Error!bool {
        const now = try service.clock.wall_ms(service.clock.context, io);
        const then = @divFloor(record.stat.mtime.nanoseconds, std.time.ns_per_ms);
        return @as(i128, now) - then > service.options.stale_after_ms;
    }

    fn createOwner(service: *const Service, io: Io, name: *const files.LockName, token: files.Token) Error!?files.OpenOwner {
        try io.checkCancel();
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        const stage = try files.mutationName(name, .stage, &token);
        const file = (try files.create(io, service.root, stage.text())) orelse return error.MutationNameOccupied;
        var transferred = false;
        defer if (!transferred) file.close(io);
        var needs_cleanup = true;
        defer if (needs_cleanup) service.clean(io, stage.text(), file, .staging_cleanup);
        if (!try files.tryLock(io, file)) return error.LeaseLockUnavailable;
        try files.write(io, file, &token);
        try files.stamp(io, file, try service.clock.wall_ms(service.clock.context, io));
        const staged = try files.record(io, file, token);
        if (!try files.link(io, service.root, stage.text(), name, &staged)) return null;
        // Linking changes the staged inode's metadata. Refresh only through
        // our held descriptor before attempting to remove its temporary name.
        const linked = file.stat(io) catch |err| return files.fileError(err);
        try files.removePrivate(io, service.root, stage.text(), linked);
        needs_cleanup = false;
        if (!try files.matches(io, service.root, name, &staged)) return error.LeaseChanged;
        transferred = true;
        return .{ .file = file, .record = staged };
    }

    fn claim(service: *const Service, io: Io, lock: *const files.LockName, observed: *const files.Token, actor: files.Token) Error!?Claim {
        try io.checkCancel();
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        const name = try files.mutationName(lock, .claim, observed);
        const file = (try files.create(io, service.root, name.text())) orelse return null;
        defer file.close(io);
        errdefer service.clean(io, name.text(), file, .claim_cleanup);
        try files.write(io, file, &actor);
        return .{ .name = name, .record = try files.record(io, file, actor) };
    }

    fn reclaim(service: *const Service, io: Io, name: *const files.LockName, stale_owner: *const files.Record, actor: *const files.Token) Error!bool {
        const acquired = (try service.claim(io, name, &stale_owner.token, actor.*)) orelse return false;
        defer acquired.close(service, io);
        const owner = (try files.reopen(io, service.root, name, stale_owner)) orelse return false;
        defer owner.file.close(io);
        // The generation-named claim interoperates with TypeScript release.
        // Flock adds proof the native writer has actually closed its inode.
        if (!try files.tryLock(io, owner.file)) return false;
        const current = switch (try files.observe(io, service.root, name)) {
            .owner => |observed| observed,
            else => return false,
        };
        if (!current.same(stale_owner) or !try service.stale(io, &current)) return false;
        return files.retire(io, service.root, name, &current, actor);
    }

    fn clean(service: *const Service, io: Io, name: []const u8, file: File, stage: Observer.Stage) void {
        const known = file.stat(io) catch |err| {
            service.report(stage, err);
            return;
        };
        files.removePrivate(io, service.root, name, known) catch |err| service.report(stage, err);
    }

    fn report(service: *const Service, stage: Observer.Stage, err: anyerror) void {
        if (service.observer) |observer| observer.observe(observer.context, stage, err);
    }
};

const Claim = struct {
    name: files.MutationName,
    record: files.Record,

    fn close(claim: Claim, service: *const Service, io: Io) void {
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        const exact = files.matches(io, service.root, claim.name.text(), &claim.record) catch |err| {
            service.report(.claim_cleanup, err);
            return;
        };
        if (!exact) return;
        files.removePrivate(io, service.root, claim.name.text(), claim.record.stat) catch |err| service.report(.claim_cleanup, err);
    }
};

pub const Held = struct {
    service: *const Service,
    allocator: Allocator,
    io: Io,
    name: files.LockName,
    file: File,
    record: files.Record,
    beating: Io.Group = .init,
    lost: std.atomic.Value(bool) = .init(false),

    pub fn check(held: *Held) Error!void {
        try held.io.checkCancel();
        if (held.lost.load(.acquire)) return error.LeaseLost;
        const live = try held.current();
        if (try held.service.stale(held.io, &live)) return error.LeaseExpired;
    }

    pub fn release(held: *Held) void {
        const allocator = held.allocator;
        held.finish();
        allocator.destroy(held);
    }

    fn guardCheck(context: ?*anyopaque, io: Io) anyerror!void {
        const held: *Held = @ptrCast(@alignCast(context orelse return error.InvalidLeaseScope));
        if (held.io.vtable != io.vtable or held.io.userdata != io.userdata) return error.InvalidLeaseScope;
        return held.check();
    }

    fn guardRelease(context: ?*anyopaque, _: Io) void {
        const held: *Held = @ptrCast(@alignCast(context orelse return));
        held.release();
    }

    fn current(held: *Held) Error!files.Record {
        const seen = try files.observe(held.io, held.service.root, &held.name);
        if (seen != .owner or !seen.owner.same(&held.record)) {
            held.lost.store(true, .release);
            return error.LeaseLost;
        }
        return seen.owner;
    }

    fn heartbeat(held: *Held) Io.Cancelable!void {
        const service = held.service;
        while (true) {
            try service.clock.sleep(service.clock.context, held.io, service.options.heartbeat_ms);
            held.beat() catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                error.LeaseLost, error.UnsafeLease => {
                    held.lost.store(true, .release);
                    service.report(.heartbeat, err);
                    return;
                },
                else => service.report(.heartbeat, err),
            };
        }
    }

    fn beat(held: *Held) Error!void {
        _ = try held.current();
        const service = held.service;
        const acquired = (try service.claim(held.io, &held.name, &held.record.token, held.record.token)) orelse return;
        defer acquired.close(service, held.io);
        const live = try held.current();
        const now = try service.clock.wall_ms(service.clock.context, held.io);
        if (@as(i96, now) * std.time.ns_per_ms < live.stat.mtime.nanoseconds) return error.InvalidLeaseClock;
        try files.stamp(held.io, held.file, now);
    }

    fn finish(held: *Held) void {
        const io = held.io;
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        defer held.file.close(io);
        held.beating.cancel(io);
        held.disown() catch |err| held.service.report(.release, err);
    }

    fn disown(held: *Held) Error!void {
        const service = held.service;
        const acquired = (try service.claim(held.io, &held.name, &held.record.token, held.record.token)) orelse return;
        defer acquired.close(service, held.io);
        const present = switch (try files.observe(held.io, service.root, &held.name)) {
            .owner => |owner| owner,
            else => return,
        };
        if (!present.same(&held.record)) return;
        _ = try files.retire(held.io, service.root, &held.name, &present, &held.record.token);
    }
};

test {
    _ = @import("snapshot_lease_conformance.zig");
}
