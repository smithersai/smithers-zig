//! Private provider affinity over an injected conversation store.
const std = @import("std");
const route = @import("route.zig");
const Io = std.Io;
const Allocator = std.mem.Allocator;

pub const codex_header = "x-codex-turn-state";
pub const Key = [32]u8;
pub const Error = Allocator.Error || Io.Cancelable;
pub const max_token_bytes = 4096;
pub const max_conversations = 1024;

pub const Store = struct {
    context: ?*anyopaque,
    /// Returns an owned mutable copy, wiped by the caller after use.
    load: *const fn (?*anyopaque, Allocator, Io, Key) Error!?[]u8,
    /// The confidential token is borrowed through this call.
    remember: *const fn (?*anyopaque, Io, Key, []const u8) Error!void,
};

pub fn validToken(token: []const u8) bool {
    if (token.len == 0 or token.len > max_token_bytes) return false;
    for (token) |byte| if (byte <= 0x20 or byte >= 0x7f) return false;
    return true;
}

pub fn returned(headers: []const route.Header, name: []const u8) ?[]const u8 {
    var token: ?[]const u8 = null;
    for (headers) |header| {
        if (!std.ascii.eqlIgnoreCase(header.name, name)) continue;
        if (token != null or !validToken(header.value)) return null;
        token = header.value;
    }
    return token;
}

pub fn wipe(allocator: Allocator, token: []u8) void {
    std.crypto.secureZero(u8, token);
    allocator.free(token);
}

pub const Memory = struct {
    allocator: Allocator,
    mutex: Io.Mutex = .init,
    tokens: std.AutoArrayHashMapUnmanaged(Key, []u8) = .empty,

    /// The owner joins all users before teardown.
    pub fn deinit(memory: *Memory) void {
        for (memory.tokens.values()) |token| wipe(memory.allocator, token);
        memory.tokens.deinit(memory.allocator);
        memory.* = undefined;
    }

    pub fn service(memory: *Memory) Store {
        return .{ .context = memory, .load = load, .remember = remember };
    }

    fn load(context: ?*anyopaque, allocator: Allocator, io: Io, key: Key) Error!?[]u8 {
        const memory: *Memory = @ptrCast(@alignCast(context orelse return null));
        try memory.mutex.lock(io);
        defer memory.mutex.unlock(io);
        return if (memory.tokens.get(key)) |token| try allocator.dupe(u8, token) else null;
    }

    fn remember(context: ?*anyopaque, io: Io, key: Key, token: []const u8) Error!void {
        const memory: *Memory = @ptrCast(@alignCast(context orelse return));
        if (!validToken(token)) return;
        try memory.mutex.lock(io);
        defer memory.mutex.unlock(io);
        const copy = try memory.allocator.dupe(u8, token);
        errdefer wipe(memory.allocator, copy);
        try memory.tokens.ensureUnusedCapacity(memory.allocator, 1);
        if (memory.tokens.getIndex(key)) |index| memory.remove(index);
        if (memory.tokens.count() == max_conversations) memory.remove(0);
        memory.tokens.putAssumeCapacityNoClobber(key, copy);
    }

    fn remove(memory: *Memory, index: usize) void {
        wipe(memory.allocator, memory.tokens.values()[index]);
        memory.tokens.orderedRemoveAt(index);
    }
};

/// Public fields the signer repeats unchanged are excluded from the credential digest.
pub fn keyFor(allocator: Allocator, prepared: *const route.PreparedRequest, signed: []const route.Header, cache_key: []const u8, header_name: []const u8) Allocator.Error!?Key {
    var changed: std.ArrayList(route.Header) = .empty;
    defer changed.deinit(allocator);
    for (signed) |header| {
        if (std.ascii.eqlIgnoreCase(header.name, header_name)) return null;
        if (!contains(prepared.publicHeaders, header)) try changed.append(allocator, header);
    }
    // Credentials attached out of band cannot be fingerprinted here.
    if (changed.items.len == 0) return null;
    std.mem.sortUnstable(route.Header, changed.items, {}, ordered);
    var digest = std.crypto.hash.Blake3.init(.{});
    defer std.crypto.secureZero(u8, std.mem.asBytes(&digest));
    digest.update("smithers.provider.affinity\x00");
    hashPart(&digest, prepared.routeId);
    hashPart(&digest, prepared.url);
    for (changed.items) |header| {
        for (header.name) |byte| digest.update(&.{std.ascii.toLower(byte)});
        digest.update("\x00");
        hashPart(&digest, header.value);
    }
    // The empty name is a domain separator between signed headers and the cache key.
    digest.update("\x00");
    hashPart(&digest, cache_key);
    var key: Key = undefined;
    digest.final(&key);
    return key;
}

fn hashPart(digest: *std.crypto.hash.Blake3, bytes: []const u8) void {
    var size: [8]u8 = undefined;
    std.mem.writeInt(u64, &size, bytes.len, .little);
    digest.update(&size);
    digest.update(bytes);
}

fn contains(public: []const route.Header, signed: route.Header) bool {
    for (public) |header| {
        if (std.ascii.eqlIgnoreCase(header.name, signed.name) and std.mem.eql(u8, header.value, signed.value)) return true;
    }
    return false;
}

fn ordered(_: void, left: route.Header, right: route.Header) bool {
    return switch (std.ascii.orderIgnoreCase(left.name, right.name)) {
        .lt => true,
        .gt => false,
        .eq => std.mem.order(u8, left.value, right.value) == .lt,
    };
}

test "affinity cache refreshes entry order and retains an owned token through eviction" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var memory: Memory = .{ .allocator = allocator };
    defer memory.deinit();
    const store = memory.service();
    var key: Key = @splat(0);
    for (0..max_conversations) |index| {
        std.mem.writeInt(u32, key[0..4], @intCast(index), .little);
        try store.remember(store.context, io, key, "old");
    }
    key = @splat(0);
    try store.remember(store.context, io, key, "renewed");
    try store.remember(store.context, io, key, "has a space");
    const owned = (try store.load(store.context, allocator, io, key)).?;
    defer wipe(allocator, owned);
    std.mem.writeInt(u32, key[0..4], max_conversations, .little);
    try store.remember(store.context, io, key, "new");
    std.mem.writeInt(u32, key[0..4], 1, .little);
    try std.testing.expect(try store.load(store.context, allocator, io, key) == null);
    try std.testing.expectEqual(@as(usize, max_conversations), memory.tokens.count());
    try std.testing.expectEqualStrings("renewed", owned);
}
