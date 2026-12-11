//! Request correlation and scoped pending changeset identity.
const std = @import("std");
const json = @import("../rpc/json.zig");
const crypto = @import("../crypto.zig");
const protocol = @import("protocol.zig");

const Allocator = protocol.Allocator;
const maximum_bytes = 4096;
const prefix = "smithers.sh.changeset-request.v1:";
pub const Error = protocol.HostError || error{ InvalidInput, EntropyUnavailable, IdentityConflict };
pub const StorageError = protocol.HostError || error{Unavailable};

pub const Entropy = struct {
    context: ?*anyopaque = null,
    bytes: *const fn (?*anyopaque, std.Io, *[16]u8) Error!void,

    pub const system: Entropy = .{ .bytes = random };
    fn random(_: ?*anyopaque, io: std.Io, value: *[16]u8) Error!void {
        io.randomSecure(value) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => return error.EntropyUnavailable,
        };
    }

    fn create(source: Entropy, io: std.Io) Error![36]u8 {
        var uuid: crypto.Uuid = .{ .bytes = undefined };
        try source.bytes(source.context, io, &uuid.bytes);
        uuid.bytes[6] = (uuid.bytes[6] & 0x0f) | 0x40;
        uuid.bytes[8] = (uuid.bytes[8] & 0x3f) | 0x80;
        return uuid.text();
    }
};

/// Keeps the same admitted UUID spelling as the incoming request header.
pub fn requestId(source: Entropy, io: std.Io, header: ?[]const u8) Error![36]u8 {
    if (header) |value| {
        if (value.len == 36) {
            if (crypto.Uuid.parse(value)) |uuid| {
                const version = uuid.bytes[6] >> 4;
                if (version >= 1 and version <= 8 and (uuid.bytes[8] >> 6) == 2) return value[0..36].*;
            } else |_| {
                // Invalid client correlation identifiers are replaced.
            }
        }
    }
    return source.create(io);
}

pub const Input = struct { userId: []const u8, sandboxId: []const u8, title: []const u8 };
pub const Pending = struct {
    userId: []const u8,
    requestId: []const u8,
    sandboxId: []const u8,
    title: []const u8,

    fn matches(entry: Pending, input: Input) bool {
        return protocol.equal(entry.userId, input.userId) and protocol.equal(entry.sandboxId, input.sandboxId) and protocol.equal(entry.title, input.title);
    }
};

pub const Journal = struct {
    context: ?*anyopaque,
    /// Key-value operations are scoped to the authenticated client's own
    /// session store. A successful read owns its returned bytes in arena.
    get: *const fn (?*anyopaque, Allocator, std.Io, []const u8) StorageError!?[]const u8,
    /// CAS compares previously read bytes. Null expected means absent and
    /// null next means remove. Failures leave the old value visible.
    swap: *const fn (?*anyopaque, std.Io, []const u8, ?[]const u8, ?[]const u8) StorageError!bool,
};

pub fn key(allocator: Allocator, input: Input) Error![]u8 {
    if (!protocol.validId(input.userId) or !protocol.validId(input.sandboxId) or input.title.len > maximum_bytes or
        !std.unicode.utf8ValidateSlice(input.title)) return error.InvalidInput;
    var encoded: std.ArrayList(u8) = .empty;
    defer encoded.deinit(allocator);
    try encoded.appendSlice(allocator, prefix);
    try component(allocator, &encoded, input.userId);
    try encoded.append(allocator, ':');
    try component(allocator, &encoded, input.sandboxId);
    try encoded.append(allocator, ':');
    try component(allocator, &encoded, input.title);
    return encoded.toOwnedSlice(allocator);
}

pub fn pending(result: *std.heap.ArenaAllocator, io: std.Io, journal: ?Journal, source: Entropy, input: Input, previous: ?Pending) Error!Pending {
    var scratch: std.heap.ArenaAllocator = .init(result.child_allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const scoped = try key(arena, input);
    if (previous) |entry| {
        if (entry.matches(input) and storedId(entry.requestId)) return copy(result.allocator(), input, entry.requestId);
    }
    const backing = journal orelse return copy(result.allocator(), input, &(try source.create(io)));
    var created: ?[36]u8 = null;
    for (0..8) |_| {
        const old = backing.get(backing.context, arena, io, scoped) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |host| return host,
            error.Unavailable => return fallback(result.allocator(), io, source, input, created),
        };
        if (old) |bytes| {
            if (try decode(arena, bytes)) |id| return copy(result.allocator(), input, id);
        }
        if (created == null) created = try source.create(io);
        const proposed = try copy(arena, input, &created.?);
        const body = try std.json.Stringify.valueAlloc(arena, proposed, .{});
        const saved = backing.swap(backing.context, io, scoped, old, body) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |host| return host,
            error.Unavailable => return copy(result.allocator(), input, &created.?),
        };
        if (saved) return copy(result.allocator(), input, &created.?);
    }
    return error.IdentityConflict;
}

pub fn settle(allocator: Allocator, io: std.Io, journal: Journal, value: Pending) Error!bool {
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const scoped = try key(arena, .{ .userId = value.userId, .sandboxId = value.sandboxId, .title = value.title });
    const raw = journal.get(journal.context, arena, io, scoped) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |host| return host,
        error.Unavailable => return false,
    };
    const encoded = raw orelse return false;
    const current = (try decode(arena, encoded)) orelse return false;
    if (!protocol.equal(value.requestId, current)) return false;
    return journal.swap(journal.context, io, scoped, encoded, null) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |host| host,
        error.Unavailable => false,
    };
}

fn fallback(arena: Allocator, io: std.Io, source: Entropy, input: Input, candidate: ?[36]u8) Error!Pending {
    const value = candidate orelse try source.create(io);
    return copy(arena, input, &value);
}

fn copy(arena: Allocator, input: Input, id: []const u8) Allocator.Error!Pending {
    const user = try arena.dupe(u8, input.userId);
    errdefer arena.free(user);
    const sandbox = try arena.dupe(u8, input.sandboxId);
    errdefer arena.free(sandbox);
    const title = try arena.dupe(u8, input.title);
    errdefer arena.free(title);
    return .{ .userId = user, .requestId = try arena.dupe(u8, id), .sandboxId = sandbox, .title = title };
}

fn decode(arena: Allocator, raw: []const u8) Allocator.Error!?[]const u8 {
    const stored = json.parseTyped(struct { requestId: []const u8 }, arena, raw, .{ .max_frame = maximum_bytes + 2048, .max_tokens = 32, .max_depth = 4 }, true) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    if (!storedId(stored.value.requestId)) {
        stored.deinit();
        return null;
    }
    return stored.value.requestId;
}

fn storedId(value: []const u8) bool {
    if (value.len != 36) return false;
    for (value) |byte| switch (byte) {
        'a'...'f', '0'...'9', '-' => {},
        else => return false,
    };
    return true;
}

fn component(allocator: Allocator, output: *std.ArrayList(u8), text: []const u8) Allocator.Error!void {
    const hex = "0123456789ABCDEF";
    for (text) |byte| {
        if (std.ascii.isAlphanumeric(byte) or std.mem.indexOfScalar(u8, "-_.!~*'()", byte) != null) {
            try output.append(allocator, byte);
        } else {
            try output.appendSlice(allocator, &.{ '%', hex[byte >> 4], hex[byte & 15] });
        }
    }
}
