//! In-flight and settled projection digests for one immutable result scope.
const std = @import("std");
const keys = @import("../keys.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const Error = keys.KeyDerivationError || Io.Cancelable || error{DigestMemoFull};
pub const Compute = struct {
    context: ?*anyopaque,
    run: *const fn (?*anyopaque, Io) Error!keys.StoredKey,

    fn evaluate(compute: Compute, io: Io) Error!keys.StoredKey {
        try io.checkCancel();
        const key = try compute.run(compute.context, io);
        try io.checkCancel();
        return key;
    }
};

const Entry = struct {
    address: []const u8,
    ready: Io.Condition = .init,
    users: usize = 1,
    result: ?Error!keys.StoredKey = null,
    retained: bool = true,
};

pub const DigestMemo = struct {
    allocator: Allocator,
    io: Io,
    gate: Io.Mutex = .init,
    entries: std.StringHashMapUnmanaged(*Entry) = .empty,

    pub fn init(allocator: Allocator, io: Io) DigestMemo {
        return .{ .allocator = allocator, .io = io };
    }

    /// Join all callers before destroying the memo. Its entries are valid only
    /// while the associated settled values remain immutable.
    pub fn deinit(memo: *DigestMemo) void {
        var entries = memo.entries.valueIterator();
        while (entries.next()) |slot| memo.destroy(slot.*);
        memo.entries.deinit(memo.allocator);
        memo.* = undefined;
    }

    pub fn digest(memo: *DigestMemo, from: []const u8, path: []const []const u8, compute: Compute) Error!keys.StoredKey {
        const address = encoded: {
            try memo.gate.lock(memo.io);
            defer memo.gate.unlock(memo.io);
            break :encoded try std.json.Stringify.valueAlloc(memo.allocator, .{ from, path }, .{});
        };
        var carry_address = true;
        defer if (carry_address) {
            memo.gate.lockUncancelable(memo.io);
            defer memo.gate.unlock(memo.io);
            memo.allocator.free(address);
        };

        while (true) {
            const entry = acquired: {
                try memo.gate.lock(memo.io);
                defer memo.gate.unlock(memo.io);
                try memo.io.checkCancel();
                if (memo.entries.get(address)) |active| {
                    if (active.result) |result| return result;
                    if (active.users == std.math.maxInt(u16)) return error.DigestMemoFull;
                    active.users += 1;
                    defer memo.release(active);
                    while (active.result == null) try active.ready.wait(memo.io, &memo.gate);
                    if (active.result.?) |key| return key else |err| {
                        if (err == error.Canceled) continue;
                        return err;
                    }
                }
                const created = try memo.allocator.create(Entry);
                errdefer memo.allocator.destroy(created);
                created.* = .{ .address = address };
                try memo.entries.put(memo.allocator, address, created);
                carry_address = false;
                break :acquired created;
            };

            // The leader always publishes an exit, including an interruption
            // observed before its computation starts.
            const result = compute.evaluate(memo.io);
            memo.gate.lockUncancelable(memo.io);
            defer memo.gate.unlock(memo.io);
            if (result) |_| {} else |_| {
                _ = memo.entries.remove(entry.address);
                entry.retained = false;
            }
            entry.result = result;
            entry.ready.broadcast(memo.io);
            memo.release(entry);
            return result;
        }
    }

    fn release(memo: *DigestMemo, entry: *Entry) void {
        entry.users -= 1;
        if (!entry.retained and entry.users == 0) memo.destroy(entry);
    }

    fn destroy(memo: *DigestMemo, entry: *Entry) void {
        memo.allocator.free(entry.address);
        memo.allocator.destroy(entry);
    }
};

test "a parked digest waiter replaces its canceled leader and retains the new success" {
    if (@import("builtin").single_threaded) return error.SkipZigTest;
    const Setup = struct {
        started: Io.Event = .unset,
        blocked: Io.Event = .unset,

        fn pause(context: ?*anyopaque, io: Io) Error!keys.StoredKey {
            const setup: *@This() = @ptrCast(@alignCast(context.?));
            setup.started.set(io);
            try setup.blocked.wait(io);
            return .{ .hash = @splat('a') };
        }

        fn success(_: ?*anyopaque, _: Io) Error!keys.StoredKey {
            return .{ .hash = @splat('b') };
        }

        fn unused(_: ?*anyopaque, _: Io) Error!keys.StoredKey {
            return error.DigestFailed;
        }
    };
    const io = std.testing.io;
    var memo = DigestMemo.init(std.testing.allocator, io);
    defer memo.deinit();
    var setup: Setup = .{};
    const first: Compute = .{ .context = &setup, .run = Setup.pause };
    const retry: Compute = .{ .context = null, .run = Setup.success };
    var leader = try io.concurrent(DigestMemo.digest, .{ &memo, "root", &.{"path"}, first });
    defer cancelTest(&leader, io);
    try setup.started.wait(io);
    var waiter = try io.concurrent(DigestMemo.digest, .{ &memo, "root", &.{"path"}, retry });
    defer cancelTest(&waiter, io);
    try expectWaiter(&memo, "[\"root\",[\"path\"]]");
    try std.testing.expectError(error.Canceled, leader.cancel(io));
    try std.testing.expectEqual(@as(keys.StoredKey, .{ .hash = @splat('b') }), try waiter.await(io));
    const stored = try memo.digest("root", &.{"path"}, .{ .context = null, .run = Setup.unused });
    try std.testing.expectEqual(@as(keys.StoredKey, .{ .hash = @splat('b') }), stored);
}

test "a failed digest reaches waiting peers but leaves its own address retryable" {
    if (@import("builtin").single_threaded) return error.SkipZigTest;
    const Setup = struct {
        started: Io.Event = .unset,
        release: Io.Event = .unset,

        fn refuse(context: ?*anyopaque, io: Io) Error!keys.StoredKey {
            const setup: *@This() = @ptrCast(@alignCast(context.?));
            setup.started.set(io);
            try setup.release.wait(io);
            return error.CanonicalizationFailed;
        }

        fn success(_: ?*anyopaque, _: Io) Error!keys.StoredKey {
            return .{ .hash = @splat('c') };
        }
    };
    const io = std.testing.io;
    var memo = DigestMemo.init(std.testing.allocator, io);
    defer memo.deinit();
    var setup: Setup = .{};
    const first: Compute = .{ .context = &setup, .run = Setup.refuse };
    const retry: Compute = .{ .context = null, .run = Setup.success };
    var leader = try io.concurrent(DigestMemo.digest, .{ &memo, "root", &.{"a.b"}, first });
    defer cancelTest(&leader, io);
    try setup.started.wait(io);
    var waiter = try io.concurrent(DigestMemo.digest, .{ &memo, "root", &.{"a.b"}, retry });
    defer cancelTest(&waiter, io);
    try expectWaiter(&memo, "[\"root\",[\"a.b\"]]");
    const different = try memo.digest("root", &.{ "a", "b" }, retry);
    setup.release.set(io);
    try std.testing.expectError(error.CanonicalizationFailed, leader.await(io));
    try std.testing.expectError(error.CanonicalizationFailed, waiter.await(io));
    try std.testing.expectEqual(different, try memo.digest("root", &.{"a.b"}, retry));
}

fn expectWaiter(memo: *DigestMemo, address: []const u8) !void {
    const io = memo.io;
    for (0..2000) |_| {
        const joined = ready: {
            memo.gate.lockUncancelable(io);
            defer memo.gate.unlock(io);
            const entry = memo.entries.get(address) orelse break :ready false;
            break :ready entry.users > 1;
        };
        if (joined) return;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    return error.TestExpectedEqual;
}

fn cancelTest(task: *Io.Future(Error!keys.StoredKey), io: Io) void {
    if (task.any_future == null) return;
    if (task.cancel(io)) |_| {} else |err| {
        if (err != error.Canceled) std.log.warn("digest memo test cleanup: {t}", .{err});
    }
}
