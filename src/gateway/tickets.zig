//! Single-use WebSocket tickets backed by an injected clock and entropy source.
const std = @import("std");

pub const default_millis: u64 = 30_000;
pub const max_outstanding = 1024;
pub const Key = [32]u8;
pub const Text = [64]u8;
pub const Error = std.mem.Allocator.Error || error{ Canceled, EntropyUnavailable, ResourceLimit };

pub const Sources = struct {
    context: ?*anyopaque,
    now: *const fn (?*anyopaque, std.Io) error{Canceled}!u64,
    random: *const fn (?*anyopaque, std.Io, *Key) error{ Canceled, EntropyUnavailable }!void,
};

const Entry = struct {
    key: Key,
    authorization: []u8,
    expires_at: u64,
};

pub const Store = struct {
    allocator: std.mem.Allocator,
    sources: Sources,
    mutex: std.Io.Mutex = .init,
    entries: std.ArrayList(Entry) = .empty,

    pub fn init(allocator: std.mem.Allocator, sources: Sources) Store {
        return .{ .allocator = allocator, .sources = sources };
    }

    /// Destroy the store after the last request has completed.
    pub fn deinit(store: *Store) void {
        for (store.entries.items) |entry| store.release(entry.authorization);
        store.entries.deinit(store.allocator);
        store.* = undefined;
    }

    pub fn issue(store: *Store, io: std.Io, authorization: []const u8, millis: u64) Error!Text {
        var key: Key = undefined;
        try store.sources.random(store.sources.context, io, &key);

        try store.mutex.lock(io);
        defer store.mutex.unlock(io);
        const now = try store.sources.now(store.sources.context, io);
        const expires_at = std.math.add(u64, now, millis) catch return error.ResourceLimit;
        if (expires_at <= now) return error.ResourceLimit;
        var index: usize = 0;
        while (index < store.entries.items.len) {
            const entry = store.entries.items[index];
            if (entry.expires_at <= now) {
                store.release(store.entries.orderedRemove(index).authorization);
                continue;
            }
            if (std.crypto.timing_safe.eql(Key, key, entry.key)) return error.EntropyUnavailable;
            index += 1;
        }

        const persisted = try store.allocator.dupe(u8, authorization);
        errdefer store.release(persisted);
        if (store.entries.items.len == max_outstanding) {
            store.release(store.entries.orderedRemove(0).authorization);
        }
        try store.entries.append(store.allocator, .{
            .key = key,
            .authorization = persisted,
            .expires_at = expires_at,
        });
        return std.fmt.bytesToHex(key, .lower);
    }

    /// The first redemption consumes the ticket even if its authorization is
    /// refused by the destination. Caller zeroes and frees returned bytes.
    pub fn redeem(store: *Store, allocator: std.mem.Allocator, io: std.Io, key: Key) Error!?[]u8 {
        try store.mutex.lock(io);
        defer store.mutex.unlock(io);
        const now = try store.sources.now(store.sources.context, io);
        for (store.entries.items, 0..) |entry, i| {
            if (!std.crypto.timing_safe.eql(Key, key, entry.key)) continue;
            _ = store.entries.orderedRemove(i);
            defer store.release(entry.authorization);
            if (entry.expires_at <= now) return null;
            return try allocator.dupe(u8, entry.authorization);
        }
        return null;
    }

    fn release(store: *Store, bytes: []u8) void {
        std.crypto.secureZero(u8, bytes);
        store.allocator.free(bytes);
    }
};

/// Reads the first query parameter named `ticket` using form URL decoding.
pub fn presented(target: []const u8) ?Key {
    const fragment = std.mem.findScalar(u8, target, '#') orelse target.len;
    const url = target[0..fragment];
    const index = std.mem.findScalar(u8, url, '?') orelse return null;
    var pairs = std.mem.splitScalar(u8, url[index + 1 ..], '&');
    while (pairs.next()) |pair| {
        const name, const value = std.mem.cutScalar(u8, pair, '=') orelse .{ pair, "" };
        var decoded_name: [6]u8 = undefined;
        const label = formDecode(&decoded_name, name) orelse continue;
        if (!std.mem.eql(u8, label, "ticket")) continue;
        var text: Text = undefined;
        const hex = formDecode(&text, value) orelse return null;
        if (hex.len != text.len) return null;
        for (hex) |c| if (!std.ascii.isHex(c) or std.ascii.isUpper(c)) return null;
        var key: Key = undefined;
        _ = std.fmt.hexToBytes(&key, hex) catch return null;
        return key;
    }
    return null;
}

fn formDecode(out: []u8, input: []const u8) ?[]const u8 {
    var i: usize = 0;
    var n: usize = 0;
    while (i < input.len) : (i += 1) {
        if (n == out.len) return null;
        out[n] = switch (input[i]) {
            '%' => byte: {
                if (input.len - i < 3) return null;
                const high = std.fmt.charToDigit(input[i + 1], 16) catch return null;
                const low = std.fmt.charToDigit(input[i + 2], 16) catch return null;
                i += 2;
                break :byte (high << 4) | low;
            },
            '+' => ' ',
            else => input[i],
        };
        n += 1;
    }
    return out[0..n];
}

test "tickets consume once and expire at the injected deadline" {
    const Fixture = struct {
        now_ms: u64 = 1,
        next: u8 = 9,

        fn now(ctx: ?*anyopaque, _: std.Io) error{Canceled}!u64 {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            return self.now_ms;
        }

        fn random(ctx: ?*anyopaque, _: std.Io, key: *Key) error{ Canceled, EntropyUnavailable }!void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            key.* = @splat(self.next);
            self.next += 1;
        }
    };
    var fixture: Fixture = .{};
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var store: Store = .init(allocator, .{ .context = &fixture, .now = Fixture.now, .random = Fixture.random });
    defer store.deinit();

    const ticket = try store.issue(io, "Bearer inert-fixture", 30);
    const target = try std.fmt.allocPrint(allocator, "/rpc/ws?tick%65t={s}", .{&ticket});
    defer allocator.free(target);
    const key = presented(target).?;
    const authorization = (try store.redeem(allocator, io, key)).?;
    defer allocator.free(authorization);
    defer std.crypto.secureZero(u8, authorization);
    try std.testing.expectEqualStrings("Bearer inert-fixture", authorization);
    try std.testing.expect(try store.redeem(allocator, io, key) == null);

    _ = try store.issue(io, "Bearer inert-fixture", 30);
    fixture.now_ms += 30;
    try std.testing.expect(try store.redeem(allocator, io, @splat(10)) == null);
}

test "only one concurrent redemption obtains the ticket authorization" {
    const Fixture = struct {
        fn now(_: ?*anyopaque, _: std.Io) error{Canceled}!u64 {
            return 100;
        }

        fn random(_: ?*anyopaque, _: std.Io, key: *Key) error{ Canceled, EntropyUnavailable }!void {
            key.* = @splat(21);
        }

        fn redeem(store: *Store, io: std.Io) !bool {
            const allocator = std.heap.smp_allocator;
            const authorization = (try store.redeem(allocator, io, @splat(21))) orelse return false;
            defer allocator.free(authorization);
            defer std.crypto.secureZero(u8, authorization);
            try std.testing.expectEqualStrings("Bearer inert-fixture", authorization);
            return true;
        }
    };
    const io = std.testing.io;
    var store: Store = .init(std.testing.allocator, .{ .context = null, .now = Fixture.now, .random = Fixture.random });
    defer store.deinit();
    _ = try store.issue(io, "Bearer inert-fixture", default_millis);
    var first = try io.concurrent(Fixture.redeem, .{ &store, io });
    var second = io.concurrent(Fixture.redeem, .{ &store, io }) catch |err| {
        _ = try first.await(io);
        return err;
    };
    const a = first.await(io);
    const b = second.await(io);
    try std.testing.expect((try a) != (try b));
}
