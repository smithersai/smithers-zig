//! Fixture-backed VFS, storage, lock, and broadcast contracts.
const std = @import("std");
const browser = @import("../platform_browser.zig");
const wal = browser.wal;
const pending = browser.pending_snapshot;
const locks = browser.web_lock;
const tabs = browser.tab_channel;
const persistence = browser.storage_persistence;

const Allocator = std.mem.Allocator;
const Text = []const u8;

const Disk = struct {
    const Operation = enum { open, write, read, sync, size, truncate, close, remove, dispose };
    const Record = struct { op: Operation, file: u32, offset: u64, length: usize };
    operations: [64]Record = undefined,
    calls: usize = 0,
    sample: [32]u8 = @splat(0),
    next_write: wal.Code = .ok,
    next_sync: wal.Code = .ok,
    refuse_open: bool = false,

    fn from(ctx: ?*anyopaque) *Disk {
        return @ptrCast(@alignCast(ctx orelse unreachable));
    }

    fn record(disk: *Disk, op: Operation, file: u32, offset: u64, length: usize) wal.HostError!void {
        if (disk.calls == disk.operations.len) return error.VfsFailure;
        disk.operations[disk.calls] = .{ .op = op, .file = file, .offset = offset, .length = length };
        disk.calls += 1;
    }

    fn open(ctx: ?*anyopaque, _: std.Io, _: ?Text, file: u32, flags: u32, out: *u32) wal.HostError!wal.Code {
        const disk = from(ctx);
        try disk.record(.open, file, 0, 0);
        if (disk.refuse_open) return .io_error;
        out.* = flags;
        return .ok;
    }

    fn write(ctx: ?*anyopaque, _: std.Io, file: u32, data: Text, offset: u64) wal.HostError!wal.Code {
        const disk = from(ctx);
        try disk.record(.write, file, offset, data.len);
        const copied = @min(disk.sample.len, data.len);
        @memcpy(disk.sample[0..copied], data[0..copied]);
        const result = disk.next_write;
        disk.next_write = .ok;
        return result;
    }

    fn read(ctx: ?*anyopaque, _: std.Io, file: u32, data: []u8, offset: u64) wal.HostError!wal.Code {
        try from(ctx).record(.read, file, offset, data.len);
        @memset(data, 0);
        return .ok;
    }

    fn sync(ctx: ?*anyopaque, _: std.Io, file: u32, flags: u32) wal.HostError!wal.Code {
        const disk = from(ctx);
        try disk.record(.sync, file, flags, 0);
        return disk.next_sync;
    }

    fn size(ctx: ?*anyopaque, _: std.Io, file: u32, out: *u64) wal.HostError!wal.Code {
        try from(ctx).record(.size, file, 0, 0);
        out.* = 777;
        return .ok;
    }

    fn truncate(ctx: ?*anyopaque, _: std.Io, file: u32, length: u64) wal.HostError!wal.Code {
        try from(ctx).record(.truncate, file, length, 0);
        return .ok;
    }

    fn close(ctx: ?*anyopaque, _: std.Io, file: u32) wal.HostError!wal.Code {
        try from(ctx).record(.close, file, 0, 0);
        return .ok;
    }

    fn remove(ctx: ?*anyopaque, _: std.Io, _: Text, _: bool) wal.HostError!wal.Code {
        try from(ctx).record(.remove, 0, 0, 0);
        return .ok;
    }

    fn dispose(ctx: ?*anyopaque, _: std.Io) wal.HostError!void {
        try from(ctx).record(.dispose, 0, 0, 0);
    }

    fn host(disk: *Disk) wal.Vfs {
        return .{
            .context = disk,
            .open = open,
            .write = write,
            .read = read,
            .sync = sync,
            .size = size,
            .truncate = truncate,
            .close = close,
            .remove = remove,
            .dispose = dispose,
        };
    }
};

test "WAL copies reused views and coalesces adjacent bytes before every visibility boundary" {
    var disk: Disk = .{};
    var buffer = wal.Buffer.init(std.testing.allocator, std.testing.io, disk.host(), 2);
    errdefer buffer.dispose() catch |failure| std.debug.panic("fixture disposal: {s}", .{@errorName(failure)});
    var flags: u32 = 0;
    try std.testing.expectEqual(.ok, try buffer.open("test.db-wal", 1, wal.open_wal, &flags));
    try std.testing.expectEqual(.ok, try buffer.open("test.db", 2, 0, &flags));
    var scratch = "AB".*;
    try std.testing.expectEqual(.ok, try buffer.write(1, &scratch, 0));
    scratch = "CD".*;
    try std.testing.expectEqual(.ok, try buffer.write(1, &scratch, 2));
    scratch = "XX".*;
    try std.testing.expectEqual(@as(usize, 2), disk.calls);
    try std.testing.expectEqual(.ok, try buffer.write(2, "base", 0));
    try std.testing.expectEqual(@as(u32, 2), disk.operations[2].file);
    try std.testing.expectEqual(.ok, try buffer.sync(1, 5));
    try std.testing.expectEqualStrings("ABCD", disk.sample[0..4]);
    try std.testing.expectEqual(Disk.Operation.write, disk.operations[3].op);
    try std.testing.expectEqual(Disk.Operation.sync, disk.operations[4].op);
    try std.testing.expectEqual(.ok, try buffer.sync(1, 9));
    try std.testing.expectEqual(Disk.Operation.sync, disk.operations[5].op);
    try std.testing.expectEqual(@as(u64, 9), disk.operations[5].offset);

    try std.testing.expectEqual(.ok, try buffer.write(1, "r", 4));
    var output: [1]u8 = undefined;
    try std.testing.expectEqual(.ok, try buffer.read(1, &output, 4));
    try std.testing.expectEqual(Disk.Operation.write, disk.operations[6].op);
    try std.testing.expectEqual(Disk.Operation.read, disk.operations[7].op);
    try std.testing.expectEqual(.ok, try buffer.write(1, "s", 5));
    var length: u64 = 0;
    try std.testing.expectEqual(.ok, try buffer.size(1, &length));
    try std.testing.expectEqual(@as(u64, 777), length);
    try std.testing.expectEqual(Disk.Operation.write, disk.operations[8].op);
    try std.testing.expectEqual(Disk.Operation.size, disk.operations[9].op);
    try std.testing.expectEqual(.ok, try buffer.write(1, "t", 6));
    try std.testing.expectEqual(.ok, try buffer.truncate(1, 7));
    try std.testing.expectEqual(Disk.Operation.write, disk.operations[10].op);
    try std.testing.expectEqual(Disk.Operation.truncate, disk.operations[11].op);
    try std.testing.expectEqual(.ok, try buffer.write(1, "u", 7));
    try std.testing.expectEqual(.ok, try buffer.remove("unrelated", false));
    try std.testing.expectEqual(Disk.Operation.write, disk.operations[12].op);
    try std.testing.expectEqual(Disk.Operation.remove, disk.operations[13].op);
    try std.testing.expectEqual(.ok, try buffer.close(1));
    try buffer.dispose();
}

test "WAL forwards gaps and oversized writes, poisons a failed handle, and discards unsynced tails" {
    const allocator = std.testing.allocator;
    var disk: Disk = .{};
    var buffer = wal.Buffer.init(allocator, std.testing.io, disk.host(), 2);
    errdefer buffer.dispose() catch |failure| std.debug.panic("fixture disposal: {s}", .{@errorName(failure)});
    var flags: u32 = 0;
    disk.refuse_open = true;
    try std.testing.expectEqual(.io_error, try buffer.open("test.db-wal", 1, wal.open_wal, &flags));
    disk.refuse_open = false;
    try std.testing.expectEqual(.ok, try buffer.open("test.db-wal", 1, wal.open_wal, &flags));
    try std.testing.expectEqual(.ok, try buffer.open("another.db-wal", 2, wal.open_wal, &flags));
    try std.testing.expectError(error.TooManyWalFiles, buffer.open("third.db-wal", 3, wal.open_wal, &flags));
    try std.testing.expectEqual(.ok, try buffer.write(1, "ab", 0));
    try std.testing.expectEqual(.ok, try buffer.write(1, "cd", 10));
    try std.testing.expectEqual(@as(u64, 0), disk.operations[3].offset);
    const large = try allocator.alloc(u8, wal.capacity + 1);
    defer allocator.free(large);
    @memset(large, 0);
    try std.testing.expectEqual(.ok, try buffer.write(1, large, 12));
    try std.testing.expectEqual(@as(u64, 10), disk.operations[4].offset);
    try std.testing.expectEqual(@as(usize, wal.capacity + 1), disk.operations[5].length);

    try std.testing.expectEqual(.ok, try buffer.write(1, "poison", 0));
    try std.testing.expectEqual(.ok, try buffer.write(2, "unsynced", 0));
    const failed_code: wal.Code = @fromBackingInt(@intCast(778));
    disk.next_write = failed_code;
    try std.testing.expectEqual(failed_code, try buffer.sync(1, 0));
    try std.testing.expectEqual(failed_code, try buffer.write(1, "retry", 6));
    try std.testing.expectEqual(failed_code, try buffer.remove("not touched", false));
    try std.testing.expectEqual(failed_code, try buffer.close(1));
    try std.testing.expectEqual(Disk.Operation.close, disk.operations[7].op);
    try buffer.dispose();
    try std.testing.expectEqual(Disk.Operation.dispose, disk.operations[8].op);
    try std.testing.expectEqual(@as(usize, 9), disk.calls);
}

const Device = struct {
    allocator: Allocator,
    value: ?[]u8 = null,
    owner: ?Text = "account-a",
    refused: bool = false,
    seed: u8 = 0,

    fn from(ctx: ?*anyopaque) *@This() {
        return @ptrCast(@alignCast(ctx orelse unreachable));
    }

    fn read(ctx: ?*anyopaque, allocator: Allocator, _: std.Io, key: Text, maximum: usize) pending.StorageError!?Text {
        const self = from(ctx);
        if (self.refused or !std.mem.eql(u8, key, "tab-1")) return error.Refused;
        if (self.value) |value| {
            if (value.len > maximum) return error.ValueTooLarge;
            return try allocator.dupe(u8, value);
        }
        return null;
    }

    fn write(ctx: ?*anyopaque, _: std.Io, key: Text, value: Text) pending.StorageError!void {
        const self = from(ctx);
        if (self.refused or !std.mem.eql(u8, key, "tab-1")) return error.Refused;
        const copy = try self.allocator.dupe(u8, value);
        if (self.value) |previous| self.allocator.free(previous);
        self.value = copy;
    }

    fn remove(ctx: ?*anyopaque, io: std.Io, key: Text, exact: Text) pending.StorageError!bool {
        const self = from(ctx);
        if (self.refused or !std.mem.eql(u8, key, "tab-1")) return error.Refused;
        if (self.value) |value| {
            if (std.mem.eql(u8, value, exact)) {
                try clear(ctx, io, key);
                return true;
            }
        }
        return false;
    }

    fn clear(ctx: ?*anyopaque, _: std.Io, key: Text) pending.StorageError!void {
        const self = from(ctx);
        if (self.refused or !std.mem.eql(u8, key, "tab-1")) return error.Refused;
        if (self.value) |value| self.allocator.free(value);
        self.value = null;
    }

    fn current(ctx: ?*anyopaque, _: std.Io) std.Io.Cancelable!?Text {
        return from(ctx).owner;
    }

    fn fill(ctx: ?*anyopaque, _: std.Io, seed: *[16]u8) (std.Io.Cancelable || error{Unavailable})!void {
        const self = from(ctx);
        self.seed +%= 1;
        @memset(seed, self.seed);
    }

    fn service(self: *Device, scoped: bool) pending.Error!pending.Service {
        return pending.Service.init(
            .{ .context = self, .read = read, .write = write, .remove_exact = remove, .clear = clear },
            std.testing.io,
            "tab-1",
            if (scoped) .{ .context = self, .current = current } else null,
            .{ .context = self, .fill = fill },
            pending.default_max_bytes,
        );
    }
};

test "pending snapshot fences identical edits and only restores the verified tab owner" {
    const allocator = std.testing.allocator;
    var device: Device = .{ .allocator = allocator };
    defer if (device.value) |bytes| allocator.free(bytes);
    const service = try device.service(true);
    var old = (try service.stage(allocator, .{ .string = "same text" })).?;
    defer old.deinit();
    var latest = (try service.stage(allocator, .{ .string = "same text" })).?;
    defer latest.deinit();
    try std.testing.expect(!std.mem.eql(u8, old.bytes, latest.bytes));
    try std.testing.expect(!try service.acknowledge(old));
    try std.testing.expect(std.mem.endsWith(u8, latest.bytes, "{\"owner\":\"account-a\",\"value\":\"same text\"}"));

    const reloaded = try device.service(true);
    var restored = (try reloaded.read(allocator)).?;
    defer restored.deinit();
    try std.testing.expectEqualStrings("same text", restored.value.string);
    try std.testing.expectEqualStrings(latest.bytes, restored.token.bytes);

    device.owner = null;
    try std.testing.expect((try reloaded.read(allocator)) == null);
    try std.testing.expect((try reloaded.stage(allocator, .null)) == null);
    device.owner = "account-b";
    try std.testing.expect((try reloaded.read(allocator)) == null);
    try std.testing.expect(try reloaded.acknowledge(latest));
    try std.testing.expect(device.value == null);
}

test "pending snapshot reads legacy JSON, ignores corrupt envelopes and preserves refused writes" {
    const allocator = std.testing.allocator;
    var device: Device = .{ .allocator = allocator };
    defer if (device.value) |bytes| allocator.free(bytes);
    const service = try device.service(false);
    const legacy = "{\"owner\":\"contained text\",\"value\":42}";
    try Device.write(&device, std.testing.io, "tab-1", legacy);
    var loaded = (try service.read(allocator)).?;
    defer loaded.deinit();
    try std.testing.expectEqualStrings(legacy, loaded.token.bytes);
    try std.testing.expectEqual(@as(i64, 42), loaded.value.object.get("value").?.integer);

    device.refused = true;
    try std.testing.expect((try service.stage(allocator, .null)) == null);
    try std.testing.expect(!try service.clear());
    try std.testing.expect((try service.read(allocator)) == null);
    try std.testing.expectEqualStrings(legacy, device.value.?);
    device.refused = false;
    try Device.write(&device, std.testing.io, "tab-1", "v1:invalid-identity:{}");
    try std.testing.expect((try service.read(allocator)) == null);
}

test "persistent storage distinguishes an absent API from a classified refusal" {
    const Fixture = struct {
        called: bool = false,
        reason: ?persistence.NativeError = null,

        fn ask(ctx: ?*anyopaque, _: std.Io) (std.Io.Cancelable || persistence.NativeError)!bool {
            const self: *@This() = @ptrCast(@alignCast(ctx orelse return error.UnknownError));
            self.called = true;
            return error.NotAllowedError;
        }

        fn observe(ctx: ?*anyopaque, reason: persistence.NativeError) void {
            const self: *@This() = @ptrCast(@alignCast(ctx orelse return));
            self.reason = reason;
        }
    };
    var fixture: Fixture = .{};
    try std.testing.expect(!try persistence.persist(std.testing.io, null, null));
    try std.testing.expect(!fixture.called);
    try std.testing.expect(!try persistence.persist(
        std.testing.io,
        .{ .context = &fixture, .persist = Fixture.ask },
        .{ .context = &fixture, .refused = Fixture.observe },
    ));
    try std.testing.expect(fixture.called);
    try std.testing.expectEqual(error.NotAllowedError, fixture.reason.?);
}

const LockFixture = struct {
    const Slot = struct { owner: *LockFixture, lost: std.Io.Event = .unset };
    holder: ?*Slot = null,
    entries: [8]Slot = undefined,
    issued: usize = 0,
    released: usize = 0,

    fn request(ctx: ?*anyopaque, io: std.Io, name: Text, mode: locks.Mode) locks.HostError!?locks.Ticket {
        const fake: *@This() = @ptrCast(@alignCast(ctx orelse return error.LockManagerUnavailable));
        if (!std.mem.eql(u8, name, "engine/lock")) return error.LockManagerRefused;
        if (fake.holder) |current| {
            switch (mode) {
                .if_available => return null,
                .wait => return error.LockManagerRefused,
                .steal => current.lost.set(io),
            }
        }
        if (fake.issued >= fake.entries.len) return error.LockManagerRefused;
        const slot = &fake.entries[fake.issued];
        fake.issued += 1;
        slot.* = .{ .owner = fake };
        fake.holder = slot;
        return .{ .context = slot, .await_lost = lost, .release = release };
    }

    fn lost(ctx: ?*anyopaque, io: std.Io) std.Io.Cancelable!void {
        const slot: *Slot = @ptrCast(@alignCast(ctx orelse return error.Canceled));
        return slot.lost.wait(io);
    }

    fn release(ctx: ?*anyopaque, _: std.Io) void {
        const slot: *Slot = @ptrCast(@alignCast(ctx orelse return));
        const fake = slot.owner;
        if (fake.holder == slot) fake.holder = null;
        fake.released += 1;
    }
};

test "WebLock try-hold, steal and scoped failure preserve exclusive ownership" {
    const Callback = struct {
        fn use(context: *usize, _: *const locks.Held) anyerror!void {
            context.* += 1;
            return error.BodyFailed;
        }
    };
    var fixture: LockFixture = .{};
    const service: locks.Service = .{ .manager = .{ .context = &fixture, .request = LockFixture.request }, .io = std.testing.io };
    var first = (try service.tryHold("engine/lock")).?;
    defer first.deinit();
    try std.testing.expect((try service.tryHold("engine/lock")) == null);
    var next = try service.hold("engine/lock", true);
    defer next.deinit();
    try first.lost();
    first.deinit();
    try std.testing.expect((try service.tryHold("engine/lock")) == null);
    next.deinit();
    var calls: usize = 0;
    try std.testing.expectError(error.BodyFailed, service.withHeld("engine/lock", false, &calls, void, Callback.use));
    try std.testing.expectEqual(@as(usize, 1), calls);
    try std.testing.expectEqual(@as(usize, 3), fixture.released);
    try std.testing.expect(fixture.holder == null);
}

const Bus = struct {
    const Endpoint = struct {
        bus: *Bus,
        label: Text,
        receiver: tabs.Receiver,
        active: bool = true,
    };
    endpoints: [4]Endpoint = undefined,
    count: usize = 0,
    overflow_count: usize = 0,

    fn open(ctx: ?*anyopaque, _: std.Io, label: Text, receiver: tabs.Receiver) tabs.TransportError!tabs.Connection {
        const bus: *Bus = @ptrCast(@alignCast(ctx orelse return error.ChannelUnavailable));
        if (bus.count >= bus.endpoints.len) return error.ChannelUnavailable;
        const slot = &bus.endpoints[bus.count];
        bus.count += 1;
        slot.* = .{ .bus = bus, .label = label, .receiver = receiver };
        return .{ .context = slot, .post = post, .close = close };
    }

    fn post(ctx: ?*anyopaque, _: std.Io, bytes: Text) tabs.TransportError!void {
        const from: *Endpoint = @ptrCast(@alignCast(ctx orelse return error.ChannelUnavailable));
        for (from.bus.endpoints[0..from.bus.count]) |*peer| {
            if (peer == from or !peer.active or !std.mem.eql(u8, from.label, peer.label)) continue;
            peer.receiver.accept(peer.receiver.context, bytes);
        }
    }

    fn close(ctx: ?*anyopaque, _: std.Io) void {
        const endpoint: *Endpoint = @ptrCast(@alignCast(ctx orelse return));
        endpoint.active = false;
    }

    fn overflow(ctx: ?*anyopaque, label: Text, capacity: usize, count: usize) void {
        const bus: *Bus = @ptrCast(@alignCast(ctx orelse return));
        if (std.mem.eql(u8, label, "engine") and capacity == 2) bus.overflow_count += count;
    }
};

test "tab overflow drains held messages and leaves the fast subscriber and sender isolated" {
    var bus: Bus = .{};
    const transport: tabs.Transport = .{ .context = &bus, .open = Bus.open };
    const observer: tabs.Observer = .{ .context = &bus, .overflow = Bus.overflow };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const sender = try tabs.Port.open(allocator, io, transport, "engine", .{}, null);
    defer sender.close();
    const its_own = try sender.subscribe();
    defer its_own.destroy();

    const other = try tabs.Port.open(allocator, io, transport, "engine", .{ .capacity = 2 }, observer);
    var other_open = true;
    defer if (other_open) other.close();
    const slow = try other.subscribe();
    defer slow.destroy();
    const fast = try other.subscribe();
    defer fast.destroy();

    var bytes = "0".*;
    for ([_]u8{ '0', '1', '2', '3' }) |digit| {
        bytes[0] = digit;
        try sender.post(&bytes);
        var next = try fast.take();
        defer next.deinit();
        try std.testing.expectEqual(digit, next.bytes[0]);
    }
    for ([_]u8{ '0', '1' }) |digit| {
        var delayed = try slow.take();
        defer delayed.deinit();
        try std.testing.expectEqual(digit, delayed.bytes[0]);
    }
    try std.testing.expectError(error.TabChannelOverflow, slow.tryTake());
    try std.testing.expectEqual(@as(usize, 1), bus.overflow_count);
    try std.testing.expect((try its_own.tryTake()) == null);
    other.close();
    other_open = false;
    try std.testing.expectError(error.ChannelClosed, fast.tryTake());
}

test "a canceled tab subscription wait leaves later messages available" {
    const Waiting = struct {
        fn take(queue: *tabs.Subscription, io: std.Io, started: *std.Io.Event) tabs.Error!tabs.Message {
            started.set(io);
            return queue.take();
        }
    };
    var bus: Bus = .{};
    const transport: tabs.Transport = .{ .context = &bus, .open = Bus.open };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const sender = try tabs.Port.open(allocator, io, transport, "cancellation", .{}, null);
    defer sender.close();
    const peer = try tabs.Port.open(allocator, io, transport, "cancellation", .{}, null);
    defer peer.close();
    const queue = try peer.subscribe();
    defer queue.destroy();
    var started: std.Io.Event = .unset;
    var future = try io.concurrent(Waiting.take, .{ queue, io, &started });
    var joined = false;
    defer if (!joined) {
        if (future.cancel(io)) |arrived| {
            var message = arrived;
            message.deinit();
        } else |failure| {
            std.log.warn("tab wait ended during fixture cleanup: {s}", .{@errorName(failure)});
        }
    };
    try started.wait(io);
    const canceled = future.cancel(io);
    joined = true;
    try std.testing.expectError(error.Canceled, canceled);
    try sender.post("after");
    var message = try queue.take();
    defer message.deinit();
    try std.testing.expectEqualStrings("after", message.bytes);
}
