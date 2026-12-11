//! Tab-scoped staging with exact acknowledgements and owner-bound recovery.
const std = @import("std");
const bounded = @import("../bounded_json.zig");

const Allocator = std.mem.Allocator;
const Text = []const u8;
const Json = std.json.Value;
pub const default_max_bytes = 1024 * 1024;

pub const StorageError = Allocator.Error || std.Io.Cancelable || error{ Unavailable, Refused, ValueTooLarge };
pub const Error = Allocator.Error || std.Io.Cancelable || error{InvalidConfiguration};

pub const Storage = struct {
    context: ?*anyopaque,
    read: *const fn (?*anyopaque, Allocator, std.Io, Text, usize) StorageError!?Text,
    write: *const fn (?*anyopaque, std.Io, Text, Text) StorageError!void,
    /// The equality test and removal happen in the same storage transaction.
    remove_exact: *const fn (?*anyopaque, std.Io, Text, Text) StorageError!bool,
    clear: *const fn (?*anyopaque, std.Io, Text) StorageError!void,
};

pub const Owner = struct {
    context: ?*anyopaque,
    current: *const fn (?*anyopaque, std.Io) std.Io.Cancelable!?Text,
};

pub const Entropy = struct {
    context: ?*anyopaque,
    fill: *const fn (?*anyopaque, std.Io, *[16]u8) (std.Io.Cancelable || error{Unavailable})!void,

    pub const secure: Entropy = .{ .context = null, .fill = random };

    fn random(_: ?*anyopaque, io: std.Io, output: *[16]u8) (std.Io.Cancelable || error{Unavailable})!void {
        io.randomSecure(output) catch |failure| switch (failure) {
            error.Canceled => return error.Canceled,
            else => return error.Unavailable,
        };
    }
};

pub const Token = struct {
    allocator: Allocator,
    bytes: []u8,

    pub fn deinit(token: *Token) void {
        std.crypto.secureZero(u8, token.bytes);
        token.allocator.free(token.bytes);
        token.* = undefined;
    }

    pub fn format(_: Token, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.writeAll("[PENDING SNAPSHOT]");
    }

    pub fn jsonStringify(_: Token, stream: anytype) !void {
        try stream.write("[PENDING SNAPSHOT]");
    }
};

pub const Restored = struct {
    token: Token,
    owned: bounded.Result,
    value: Json,

    pub fn deinit(snapshot: *Restored) void {
        snapshot.owned.deinit();
        snapshot.token.deinit();
        snapshot.* = undefined;
    }
};

pub const Service = struct {
    storage: Storage,
    io: std.Io,
    key: Text,
    owner: ?Owner,
    entropy: Entropy,
    max_bytes: usize,

    /// The key borrows the immutable tab configuration.
    pub fn init(
        storage: Storage,
        io: std.Io,
        key: Text,
        owner: ?Owner,
        entropy: Entropy,
        max_bytes: usize,
    ) Error!Service {
        if (key.len == 0 or key.len > 4096 or !std.unicode.utf8ValidateSlice(key) or max_bytes < 41)
            return error.InvalidConfiguration;
        return .{ .storage = storage, .io = io, .key = key, .owner = owner, .entropy = entropy, .max_bytes = max_bytes };
    }

    pub fn stage(service: Service, allocator: Allocator, value: Json) Error!?Token {
        const scope = try service.currentOwner();
        if (service.owner != null and scope == null) return null;

        var scratch = std.heap.ArenaAllocator.init(allocator);
        defer scratch.deinit();
        const work = scratch.allocator();
        var envelope: Json = value;
        if (scope) |owner| {
            envelope = .{ .object = .empty };
            try envelope.object.put(work, "owner", .{ .string = owner });
            try envelope.object.put(work, "value", value);
        }
        var admitted = try bounded.admit(work, envelope, limits(service.max_bytes - 40), .{});
        defer admitted.deinit();
        if (admitted != .ok) return null;
        const json = try std.json.Stringify.valueAlloc(work, admitted.ok.value, .{});
        if (json.len > service.max_bytes - 40) return null;

        var seed: [16]u8 = undefined;
        service.entropy.fill(service.entropy.context, service.io, &seed) catch |failure| switch (failure) {
            error.Canceled => return error.Canceled,
            error.Unavailable => return null,
        };
        const uid = uuid(seed);
        const token_bytes = try std.mem.concat(allocator, u8, &.{ "v1:", &uid, ":", json });
        var token: Token = .{ .allocator = allocator, .bytes = token_bytes };
        var keep = false;
        defer if (!keep) token.deinit();
        service.storage.write(service.storage.context, service.io, service.key, token_bytes) catch |failure| switch (failure) {
            error.Canceled => return error.Canceled,
            error.OutOfMemory => return error.OutOfMemory,
            else => return null,
        };
        keep = true;
        return token;
    }

    pub fn read(service: Service, allocator: Allocator) Error!?Restored {
        const scope = try service.currentOwner();
        if (service.owner != null and scope == null) return null;
        var scratch = std.heap.ArenaAllocator.init(allocator);
        defer scratch.deinit();
        const work = scratch.allocator();
        const stored = service.storage.read(service.storage.context, work, service.io, service.key, service.max_bytes) catch |failure|
            switch (failure) {
                error.Canceled => return error.Canceled,
                error.OutOfMemory => return error.OutOfMemory,
                else => return null,
            };
        const token = stored orelse return null;
        if (token.len > service.max_bytes) return null;
        const json = if (std.mem.startsWith(u8, token, "v1:")) blk: {
            if (token.len <= 40 or token[39] != ':' or !validUuid(token[3..39])) return null;
            break :blk token[40..];
        } else token;
        const value = std.json.parseFromSliceLeaky(Json, work, json, .{
            .max_value_len = service.max_bytes,
        }) catch |failure| switch (failure) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return null,
        };
        const payload: Json = if (scope) |owner| blk: {
            if (value != .object) return null;
            const actual = value.object.get("owner") orelse return null;
            if (actual != .string or !std.mem.eql(u8, actual.string, owner)) return null;
            break :blk value.object.get("value") orelse return null;
        } else value;
        var owned = try bounded.admit(allocator, payload, limits(service.max_bytes), .{});
        var keep = false;
        defer if (!keep) owned.deinit();
        if (owned != .ok) return null;
        const copied = try allocator.dupe(u8, token);
        keep = true;
        return .{ .token = .{ .allocator = allocator, .bytes = copied }, .owned = owned, .value = owned.ok.value };
    }

    pub fn acknowledge(service: Service, token: Token) Error!bool {
        if (token.bytes.len == 0 or token.bytes.len > service.max_bytes) return false;
        return service.storage.remove_exact(service.storage.context, service.io, service.key, token.bytes) catch |failure| switch (failure) {
            error.Canceled => error.Canceled,
            error.OutOfMemory => error.OutOfMemory,
            else => false,
        };
    }

    pub fn clear(service: Service) Error!bool {
        service.storage.clear(service.storage.context, service.io, service.key) catch |failure| switch (failure) {
            error.Canceled => return error.Canceled,
            error.OutOfMemory => return error.OutOfMemory,
            else => return false,
        };
        return true;
    }

    fn currentOwner(service: Service) Error!?Text {
        const owner = service.owner orelse return null;
        return owner.current(owner.context, service.io);
    }
};

fn uuid(seed: [16]u8) [36]u8 {
    var shaped = seed;
    shaped[6] = (shaped[6] & 0x0f) | 0x40;
    shaped[8] = (shaped[8] & 0x3f) | 0x80;
    const hex = std.fmt.bytesToHex(shaped, .lower);
    return hex[0..8].* ++ "-".* ++ hex[8..12].* ++ "-".* ++ hex[12..16].* ++
        "-".* ++ hex[16..20].* ++ "-".* ++ hex[20..32].*;
}

fn validUuid(value: Text) bool {
    for (value, 0..) |byte, index| {
        const hyphen = index == 8 or index == 13 or index == 18 or index == 23;
        if (hyphen) {
            if (byte != '-') return false;
        } else if (!std.ascii.isHex(byte)) return false;
    }
    return true;
}

fn limits(maximum: usize) bounded.Limits {
    return .{
        .max_bytes = maximum,
        .max_depth = 64,
        .max_members = 16_384,
        .max_total_members = 32_768,
        .max_nodes = 32_769,
    };
}
