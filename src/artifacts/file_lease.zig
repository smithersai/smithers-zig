//! A cross-process lease on one lock file, sharing the pinned FileLease protocol
//! so that native and TypeScript processes exclude each other.
//!
//! The lock file holds its owner's token. The holder refreshes the modification
//! time, and a contender may move a generation aside once that time is stale. It
//! must first create the claim file named after the generation. Release takes the
//! same claim, so neither can remove a lock that the other has just replaced.
//! Claims never expire: an abandoned one needs recovery with every holder stopped.
const std = @import("std");
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;

pub const default_heartbeat_every_ms = 10_000;
pub const default_stale_after_ms = 60_000;
pub const default_acquire_within_ms = 120_000;
pub const default_retry_every_ms = 25;

/// Host refusals reach the observer with their cause and the caller as LeaseRefused.
pub const Error = Io.Cancelable || Io.ConcurrentError || Loss || error{
    InvalidLeaseOptions,
    LeaseTimeout,
    LeaseRefused,
};

pub const Loss = error{ LeaseLost, LeaseExpired };

const max_owner_bytes = 4096;
const max_claim_units = 96;
const max_leaf_bytes = Dir.max_name_bytes;
const legacy_directory = "legacy-directory";
const private: File.Permissions = if (@hasDecl(File.Permissions, "fromMode")) .fromMode(0o600) else .default_file;

pub const Clock = struct {
    context: ?*anyopaque = null,
    /// Milliseconds since the epoch, compared with lock file ages.
    wall_ms: *const fn (?*anyopaque, Io) i64 = realTime,
    /// Monotonic milliseconds, which bound the wait.
    awake_ms: *const fn (?*anyopaque, Io) i64 = awakeTime,
    sleep_ms: *const fn (?*anyopaque, Io, i64) Io.Cancelable!void = sleepAwake,

    pub fn wall(clock: Clock, io: Io) i64 {
        return clock.wall_ms(clock.context, io);
    }

    pub fn awake(clock: Clock, io: Io) i64 {
        return clock.awake_ms(clock.context, io);
    }

    pub fn sleep(clock: Clock, io: Io, ms: i64) Io.Cancelable!void {
        return clock.sleep_ms(clock.context, io, ms);
    }

    fn realTime(_: ?*anyopaque, io: Io) i64 {
        return Io.Clock.real.now(io).toMilliseconds();
    }

    fn awakeTime(_: ?*anyopaque, io: Io) i64 {
        return Io.Clock.awake.now(io).toMilliseconds();
    }

    fn sleepAwake(_: ?*anyopaque, io: Io, ms: i64) Io.Cancelable!void {
        return io.sleep(.fromMilliseconds(ms), .awake);
    }
};

/// Runs before every create, refresh, rename and removal, on the caller's task or
/// the heartbeat's. A failure refuses that step, so a caller can notice that the
/// lock directory was replaced.
pub const Guard = struct {
    context: ?*anyopaque,
    check: *const fn (?*anyopaque, Io) anyerror!void,
};

pub const Observer = struct {
    context: ?*anyopaque,
    observe: *const fn (?*anyopaque, Event, anyerror) void,

    pub const Event = enum { host_refused, ownership_lost, cleanup_failed };
};

pub const Options = struct {
    heartbeat_every_ms: u32 = default_heartbeat_every_ms,
    stale_after_ms: u32 = default_stale_after_ms,
    /// Null leaves the deadline to a caller that already bounds a wider wait.
    acquire_within_ms: ?u32 = default_acquire_within_ms,
    retry_every_ms: u32 = default_retry_every_ms,
    clock: Clock = .{},
    guard: ?Guard = null,
    observer: ?Observer = null,

    fn valid(options: Options) bool {
        return options.heartbeat_every_ms > 0 and options.heartbeat_every_ms < options.stale_after_ms;
    }
};

/// The pinned owner text: two random safe integers in base 36 and the wall time.
pub const Token = struct {
    buffer: [48]u8 = undefined,
    len: usize,

    pub fn mint(io: Io, wall_ms: i64) Token {
        var token: Token = .{ .len = 0 };
        var writer: Io.Writer = .fixed(&token.buffer);
        for (0..2) |_| {
            var seed: [8]u8 = undefined;
            io.random(&seed);
            const drawn = std.mem.readInt(u64, &seed, .little) % ((1 << 53) - 1);
            writer.printIntAny(drawn, 36, .lower, .{}) catch unreachable;
            writer.writeByte('-') catch unreachable;
        }
        // Two 11-digit draws, two separators and any i64 fit the buffer.
        writer.print("{d}", .{wall_ms}) catch unreachable;
        token.len = writer.end;
        return token;
    }

    pub fn text(token: *const Token) []const u8 {
        return token.buffer[0..token.len];
    }
};

/// Whether protected work may continue. The first of completion and loss wins.
pub const Protection = struct {
    state: std.atomic.Value(State) = .init(.active),
    settled: Io.Event = .unset,

    const State = enum(u8) { active, finished, lost, expired };

    pub fn check(protection: *const Protection) Loss!void {
        return switch (protection.state.load(.acquire)) {
            .active, .finished => {},
            .lost => error.LeaseLost,
            .expired => error.LeaseExpired,
        };
    }

    /// Answers whether this call ended the protection.
    pub fn fail(protection: *Protection, io: Io, loss: Loss) bool {
        return protection.settle(io, switch (loss) {
            error.LeaseLost => .lost,
            error.LeaseExpired => .expired,
        });
    }

    fn settle(protection: *Protection, io: Io, state: State) bool {
        if (protection.state.cmpxchgStrong(.active, state, .acq_rel, .acquire) != null) return false;
        protection.settled.set(io);
        return true;
    }

    fn Result(comptime Function: type) type {
        const result = @typeInfo(@typeInfo(Function).@"fn".return_type.?).error_union;
        // A canceled function has nowhere to hand back an owned result.
        if (result.payload != void) @compileError("protected work must return an error union of void");
        return (Error || result.error_set)!void;
    }

    /// Runs `function` in its own task and cancels it when the protection is lost.
    pub fn run(
        protection: *Protection,
        io: Io,
        function: anytype,
        args: std.meta.ArgsTuple(@TypeOf(function)),
    ) Result(@TypeOf(function)) {
        const Work = struct {
            fn start(owner: *Protection, host: Io, inputs: @TypeOf(args)) @typeInfo(@TypeOf(function)).@"fn".return_type.? {
                defer _ = owner.settle(host, .finished);
                return @call(.auto, function, inputs);
            }
        };
        var work = try io.concurrent(Work.start, .{ protection, io, args });
        protection.settled.wait(io) catch |canceled| {
            // The work may have settled first. Keep its result, and let the
            // caller observe the cancelation at its next blocking call.
            const result = work.cancel(io);
            if (result) |_| {
                io.recancel();
                return;
            } else |err| {
                if (@as(anyerror, err) == error.Canceled) return canceled;
                io.recancel();
                return err;
            }
        };
        protection.check() catch |loss| {
            work.cancel(io) catch {}; // The loss is the reported failure.
            return loss;
        };
        return work.await(io);
    }
};

/// Runs `function` while holding the lease at `name` in `dir`. Losing the lease
/// cancels the function and fails the call. The acquisition deadline never
/// bounds the function or the release.
pub fn withLease(
    io: Io,
    dir: Dir,
    name: []const u8,
    options: Options,
    function: anytype,
    args: std.meta.ArgsTuple(@TypeOf(function)),
) Protection.Result(@TypeOf(function)) {
    var lease: Lease = undefined;
    try lease.acquire(io, dir, name, options);
    const result = lease.protection.run(io, function, args);
    const released = lease.release();
    try result;
    return released;
}

/// The heartbeat borrows this storage from `acquire` until `release` returns.
pub const Lease = struct {
    io: Io,
    dir: Dir,
    options: Options,
    owner: Token,
    leaf: [max_leaf_bytes]u8 = undefined,
    leaf_len: usize,
    protection: Protection = .{},
    beating: Io.Group = .init,

    pub fn acquire(lease: *Lease, io: Io, dir: Dir, name: []const u8, options: Options) Error!void {
        if (!options.valid() or !isLeaf(name)) return error.InvalidLeaseOptions;
        const clock = options.clock;
        lease.* = .{
            .io = io,
            .dir = dir,
            .options = options,
            .owner = .mint(io, clock.wall(io)),
            .leaf_len = name.len,
        };
        @memcpy(lease.leaf[0..name.len], name);
        const entered = clock.awake(io);
        while (true) {
            try io.checkCancel();
            if (try lease.create()) break;
            // The owner is read before the age, so a stale verdict always
            // belongs to the generation that this read named.
            const moved = if (try lease.observe(lease.lockName())) |generation|
                try lease.stale() and try lease.reclaim(&generation)
            else
                true;
            var pause: i64 = options.retry_every_ms;
            if (options.acquire_within_ms) |limit| {
                const left = @as(i64, limit) - (clock.awake(io) - entered);
                if (left <= 0) return error.LeaseTimeout;
                pause = @min(pause, left);
            }
            if (!moved) try clock.sleep(io, pause);
        }
        errdefer lease.release() catch |err| lease.report(.cleanup_failed, err);
        try lease.beating.concurrent(io, heartbeat, .{lease});
    }

    /// Confirms that the lock file still names this owner. Call it before a
    /// change that a successor must not see.
    pub fn check(lease: *Lease) Error!void {
        try lease.protection.check();
        const found = try lease.observe(lease.lockName());
        if (found == null or !found.?.ownedBy(&lease.owner)) return lease.lose();
    }

    /// Removes the lock only while it still holds this owner's token. A
    /// contender that has claimed the generation completes the removal instead.
    pub fn release(lease: *Lease) Error!void {
        const io = lease.io;
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        lease.beating.cancel(io);
        const claim = lease.sibling(".reclaim-", lease.owner.text());
        if (!try lease.createOwned(claim.text(), lease.owner.text())) return;
        defer lease.dropClaim(claim.text());
        const found = (try lease.observe(lease.lockName())) orelse return;
        if (found == .directory) return lease.refused(error.IsDir);
        if (!found.ownedBy(&lease.owner)) return;
        try lease.guard();
        lease.dir.deleteFile(io, lease.lockName()) catch |err| switch (err) {
            error.FileNotFound => {},
            else => return lease.refused(err),
        };
    }

    fn lockName(lease: *const Lease) []const u8 {
        return lease.leaf[0..lease.leaf_len];
    }

    /// The caller owes a release as soon as the file exists, so cancelation may
    /// not strike between the creation and the answer.
    fn create(lease: *Lease) Error!bool {
        const protection = lease.io.swapCancelProtection(.blocked);
        defer _ = lease.io.swapCancelProtection(protection);
        return lease.createOwned(lease.lockName(), lease.owner.text());
    }

    fn createOwned(lease: *Lease, name: []const u8, owner: []const u8) Error!bool {
        try lease.guard();
        return createOwner(lease.io, lease.dir, name, owner) catch |err| lease.refused(err);
    }

    fn observe(lease: *Lease, name: []const u8) Error!?Generation {
        return readGeneration(lease.io, lease.dir, name) catch |err| lease.refused(err);
    }

    fn stale(lease: *Lease) Error!bool {
        const modified = (modifiedMs(lease.io, lease.dir, lease.lockName()) catch |err| return lease.refused(err)) orelse
            return false;
        return lease.options.clock.wall(lease.io) - modified > lease.options.stale_after_ms;
    }

    /// Moves the stale generation aside, at most once. False means that another
    /// contender holds its claim.
    fn reclaim(lease: *Lease, seen: *const Generation) Error!bool {
        const io = lease.io;
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        const lock = lease.lockName();
        var units: [max_claim_units]u8 = undefined;
        const claim = lease.sibling(".reclaim-", seen.claimText(&units));
        if (!try lease.createOwned(claim.text(), lease.owner.text())) return false;
        defer lease.dropClaim(claim.text());
        const current = (try lease.observe(lock)) orelse return true;
        if (!current.same(seen) or !try lease.stale()) return true;
        const tombstone = lease.sibling(".stale-", lease.owner.text());
        try lease.guard();
        Dir.rename(lease.dir, lock, lease.dir, tombstone.text(), io) catch |err| switch (err) {
            error.FileNotFound => return true,
            else => return lease.refused(err),
        };
        // A stalled owner can release, and a new one acquire, between the
        // re-read and the rename. Hand a live lock back with an exclusive
        // create, which cannot displace an owner that arrived since.
        const displaced = (try lease.observe(tombstone.text())) orelse return true;
        if (displaced == .file and !displaced.same(seen)) {
            _ = lease.createOwned(lock, displaced.file.text()) catch |err| lease.report(.cleanup_failed, err);
        }
        lease.discard(tombstone.text(), displaced) catch |err| lease.report(.cleanup_failed, err);
        return true;
    }

    fn discard(lease: *Lease, name: []const u8, generation: Generation) !void {
        try lease.guard();
        switch (generation) {
            .directory => try lease.dir.deleteTree(lease.io, name),
            .file => try lease.dir.deleteFile(lease.io, name),
        }
    }

    fn dropClaim(lease: *Lease, name: []const u8) void {
        const found = (lease.observe(name) catch |err| return lease.report(.cleanup_failed, err)) orelse return;
        if (!found.ownedBy(&lease.owner)) return;
        lease.discard(name, found) catch |err| lease.report(.cleanup_failed, err);
    }

    fn heartbeat(lease: *Lease) Io.Cancelable!void {
        while (true) {
            try lease.options.clock.sleep(lease.io, lease.options.heartbeat_every_ms);
            // A refused beat is no evidence of loss. Ending here would let the
            // lock go stale while its holder still runs.
            const owned = lease.refresh() catch |err| {
                if (lease.refused(err) == error.Canceled) return error.Canceled;
                continue;
            };
            if (!owned) {
                _ = lease.lose() == error.LeaseLost; // The protection carries the loss.
                return;
            }
        }
    }

    /// Reads and stamps one open file, so that a lock which replaced ours is
    /// never kept fresh on a stranger's behalf.
    fn refresh(lease: *Lease) !bool {
        const io = lease.io;
        const file = lease.dir.openFile(io, lease.lockName(), .{
            .mode = .read_write,
            .follow_symlinks = false,
            .allow_directory = false,
        }) catch |err| switch (err) {
            error.FileNotFound => return false,
            else => return err,
        };
        defer file.close(io);
        const found = try Content.read(io, file);
        if (!std.mem.eql(u8, found.text(), lease.owner.text())) return false;
        try lease.guard();
        try stamp(io, file, lease.options.clock.wall(io));
        return true;
    }

    fn lose(lease: *Lease) error{LeaseLost} {
        if (lease.protection.fail(lease.io, error.LeaseLost)) lease.report(.ownership_lost, error.LeaseLost);
        return error.LeaseLost;
    }

    fn guard(lease: *Lease) Error!void {
        const service = lease.options.guard orelse return;
        service.check(service.context, lease.io) catch |err| return lease.refused(err);
    }

    fn refused(lease: *Lease, cause: anyerror) Error {
        return refusal(lease.options.observer, cause);
    }

    fn report(lease: *Lease, event: Observer.Event, cause: anyerror) void {
        if (lease.options.observer) |observer| observer.observe(observer.context, event, cause);
    }

    fn sibling(lease: *const Lease, comptime middle: []const u8, suffix: []const u8) Sibling {
        var result: Sibling = .{ .len = 0 };
        var writer: Io.Writer = .fixed(&result.buffer);
        writer.print("{s}" ++ middle ++ "{s}", .{ lease.lockName(), suffix }) catch unreachable;
        result.len = writer.end;
        return result;
    }
};

const Sibling = struct {
    buffer: [max_leaf_bytes + ".reclaim-".len + max_claim_units]u8 = undefined,
    len: usize,

    fn text(name: *const Sibling) []const u8 {
        return name.buffer[0..name.len];
    }
};

const Content = struct {
    buffer: [max_owner_bytes]u8 = undefined,
    len: usize,

    fn read(io: Io, file: File) !Content {
        var content: Content = .{ .len = 0 };
        content.len = try file.readPositionalAll(io, &content.buffer, 0);
        if (content.len == max_owner_bytes) return error.LeaseOwnerTooLong;
        return content;
    }

    fn text(content: *const Content) []const u8 {
        return content.buffer[0..content.len];
    }
};

/// What occupies a lock name. An older release used an exclusive directory,
/// which has no owner to read and is aged like any other generation.
const Generation = union(enum) {
    directory,
    file: Content,

    fn same(left: *const Generation, right: *const Generation) bool {
        if (left.* == .directory or right.* == .directory) return left.* == .directory and right.* == .directory;
        return std.mem.eql(u8, left.file.text(), right.file.text());
    }

    fn ownedBy(generation: *const Generation, owner: *const Token) bool {
        return generation.* == .file and std.mem.eql(u8, generation.file.text(), owner.text());
    }

    /// The pinned claim suffix: one underscore for each UTF-16 unit outside
    /// [0-9A-Za-z-] of the decoded owner, bounded to 96 units.
    fn claimText(generation: *const Generation, buffer: *[max_claim_units]u8) []const u8 {
        if (generation.* == .directory) return legacy_directory;
        var source = generation.file.text();
        if (std.mem.startsWith(u8, source, "\xef\xbb\xbf")) source = source[3..];
        var len: usize = 0;
        while (source.len > 0 and len < buffer.len) {
            const c = source[0];
            if (c < 0x80) {
                buffer[len] = if (std.ascii.isAlphanumeric(c) or c == '-') c else '_';
                len += 1;
                source = source[1..];
                continue;
            }
            const sequence = scalarLength(source);
            const units: usize = if (sequence == 4 and std.unicode.utf8ValidateSlice(source[0..4])) 2 else 1;
            for (0..@min(units, buffer.len - len)) |_| {
                buffer[len] = '_';
                len += 1;
            }
            source = source[sequence..];
        }
        return buffer[0..len];
    }
};

/// The bytes that a replacing UTF-8 decoder consumes for one scalar or for one
/// maximal ill-formed subpart. The first byte is not ASCII.
fn scalarLength(bytes: []const u8) usize {
    const wanted = std.unicode.utf8ByteSequenceLength(bytes[0]) catch return 1;
    if (bytes.len < 2) return 1;
    const second: struct { u8, u8 } = switch (bytes[0]) {
        0xc2...0xdf, 0xe1...0xec, 0xee...0xef, 0xf1...0xf3 => .{ 0x80, 0xbf },
        0xe0 => .{ 0xa0, 0xbf },
        0xed => .{ 0x80, 0x9f },
        0xf0 => .{ 0x90, 0xbf },
        0xf4 => .{ 0x80, 0x8f },
        else => return 1,
    };
    if (bytes[1] < second[0] or bytes[1] > second[1]) return 1;
    var len: usize = 2;
    while (len < wanted and len < bytes.len and bytes[len] & 0xc0 == 0x80) len += 1;
    return len;
}

/// Creates `name` exclusively with its owner text. False means it was occupied.
pub fn createOwner(io: Io, dir: Dir, name: []const u8, owner: []const u8) !bool {
    const file = dir.createFile(io, name, .{ .exclusive = true, .permissions = private }) catch |err| switch (err) {
        error.PathAlreadyExists => return false,
        else => return err,
    };
    defer file.close(io);
    file.writeStreamingAll(io, owner) catch |err| {
        // Nobody can judge this file stale yet, so the name is still ours.
        dir.deleteFile(io, name) catch {};
        return err;
    };
    return true;
}

fn readGeneration(io: Io, dir: Dir, name: []const u8) !?Generation {
    const stat = dir.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    switch (stat.kind) {
        .directory => return .directory,
        .file => {},
        else => return error.LeaseNotAFile,
    }
    const file = dir.openFile(io, name, .{ .follow_symlinks = false, .allow_directory = false }) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    defer file.close(io);
    return .{ .file = try .read(io, file) };
}

/// Whether `name` holds exactly `owner`. Null means that nothing is there.
pub fn holdsOwner(io: Io, dir: Dir, name: []const u8, owner: *const Token) !?bool {
    const found = (try readGeneration(io, dir, name)) orelse return null;
    if (found == .directory) return error.IsDir;
    return found.ownedBy(owner);
}

/// Node rounds a modification time to the nearest millisecond.
pub fn modifiedMs(io: Io, dir: Dir, name: []const u8) !?i64 {
    const stat = dir.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    return @intCast(@divFloor(stat.mtime.nanoseconds + std.time.ns_per_ms / 2, std.time.ns_per_ms));
}

pub fn stamp(io: Io, file: File, wall_ms: i64) !void {
    const time: Io.Timestamp = .fromNanoseconds(@as(i96, wall_ms) * std.time.ns_per_ms);
    try file.setTimestamps(io, .{ .access_timestamp = .{ .new = time }, .modify_timestamp = .{ .new = time } });
}

/// Reports the host's cause once and folds it into the bounded lease errors.
pub fn refusal(observer: ?Observer, cause: anyerror) Error {
    switch (cause) {
        error.Canceled => return error.Canceled,
        // Both were reported where they happened.
        error.LeaseRefused => return error.LeaseRefused,
        error.LeaseLost => return error.LeaseLost,
        else => {},
    }
    if (observer) |service| service.observe(service.context, .host_refused, cause);
    return error.LeaseRefused;
}

fn isLeaf(name: []const u8) bool {
    if (name.len == 0 or name.len > max_leaf_bytes) return false;
    if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return false;
    return std.mem.findAny(u8, name, "/\\\x00") == null;
}
