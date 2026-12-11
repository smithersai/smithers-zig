//! Typed, read-only conversation snapshots and action receipts.
const std = @import("std");
const json = @import("../rpc/json.zig");
const config = @import("config.zig");
const Allocator = std.mem.Allocator;

pub const Health = config.Health;
pub const Entry = struct {
    id: []const u8,
    seq: u64,
    clientId: []const u8,
    inReplyTo: []const u8,
    author: enum { person, agent },
    name: []const u8,
    text: []const u8,
    done: bool,
    @"error": []const u8,
};
pub const ReadSnapshot = struct { seq: u64, entries: []const Entry };
pub const EventIdentity = struct { seq: u64, id: []const u8 };
pub const Step = struct {
    key: []const u8,
    name: []const u8,
    attempt: f64,
    state: enum { running, passed, failed, cancelled, waiting },
    started: f64,
    at: f64,
};
pub const Run = struct {
    id: []const u8,
    flow: []const u8,
    door: enum { button, slash, agent },
    actor: enum { person, agent },
    state: enum { queued, running, passed, failed, cancelled },
    started: f64,
    at: f64,
    result: []const u8,
    steps: []const Step,
};

pub const StoreError = Allocator.Error || std.Io.Cancelable || error{ Unavailable, TooLarge };
pub const Error = Allocator.Error || std.Io.Cancelable || error{ Denied, Unavailable, ActionFailure };
pub const ConversationRead = struct { id: []const u8, after: u64 = 0 };

pub const Resource = union(enum) {
    conversation: ConversationRead,
    run: []const u8,
};

pub const Storage = struct {
    context: ?*anyopaque = null,
    /// Return allocator-owned JSON for a validated key, or null when absent.
    /// A conversation snapshot and its cursor must come from the same read.
    read: *const fn (?*anyopaque, Allocator, std.Io, Resource, usize) StoreError!?[]const u8,
};

pub const Access = struct {
    context: ?*anyopaque = null,
    /// Only the host can resolve the request identity. A missing or failed
    /// identity cannot grant access unless the host deliberately permits guests.
    permits: *const fn (?*anyopaque, std.Io, ?*const anyopaque, Resource) (Allocator.Error || std.Io.Cancelable || error{Unavailable})!bool,
};

pub const Reader = struct {
    storage: Storage,
    access: Access,
    limits: json.Limits = .{},

    pub fn conversation(reader: Reader, allocator: Allocator, io: std.Io, request: ?*const anyopaque, input: ConversationRead) Error!std.json.Parsed(ReadSnapshot) {
        if (!validConversation(input.id) or input.after > json.max_safe_integer) return error.Unavailable;
        const raw = (try reader.read(allocator, io, request, .{ .conversation = input })) orelse return error.Unavailable;
        defer allocator.free(raw);
        return decode(ReadSnapshot, allocator, raw, reader.limits);
    }

    pub fn run(reader: Reader, allocator: Allocator, io: std.Io, request: ?*const anyopaque, id: []const u8) Error!std.json.Parsed(Run) {
        if (!validRunId(id)) return error.ActionFailure;
        const raw = (reader.read(allocator, io, request, .{ .run = id }) catch |err| switch (err) {
            error.Unavailable => return error.ActionFailure,
            else => |other| return other,
        }) orelse return error.ActionFailure;
        defer allocator.free(raw);
        const result = decode(Run, allocator, raw, reader.limits) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Unavailable => return error.ActionFailure,
        };
        errdefer result.deinit();
        if (!std.mem.eql(u8, result.value.id, id)) return error.ActionFailure;
        return result;
    }

    fn read(reader: Reader, allocator: Allocator, io: std.Io, request: ?*const anyopaque, resource: Resource) (Allocator.Error || std.Io.Cancelable || error{ Denied, Unavailable })!?[]const u8 {
        if (!try reader.access.permits(reader.access.context, io, request, resource)) return error.Denied;
        return reader.storage.read(reader.storage.context, allocator, io, resource, reader.limits.max_frame) catch |err| switch (err) {
            error.TooLarge => error.Unavailable,
            else => |other| other,
        };
    }
};

pub fn decodeHealth(allocator: Allocator, body: []const u8) (Allocator.Error || error{Unavailable})!Health {
    const parsed = try decode(Health, allocator, body, .{ .max_frame = 4096, .max_depth = 8, .max_tokens = 128 });
    defer parsed.deinit();
    return parsed.value;
}

fn decode(comptime T: type, allocator: Allocator, raw: []const u8, limits: json.Limits) (Allocator.Error || error{Unavailable})!std.json.Parsed(T) {
    return json.parseTyped(T, allocator, raw, limits, true) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.Unavailable,
    };
}

pub fn validConversation(id: []const u8) bool {
    const len = json.utf16Length(id) orelse return false;
    return len != 0 and len <= 128;
}

pub fn validRunId(id: []const u8) bool {
    if (id.len < 2 or id.len > 65 or id[0] != 'a') return false;
    for (id[1..]) |byte| if (!std.ascii.isAlphanumeric(byte) and byte != '-') return false;
    return true;
}

/// Encodes a conversation id like encodeURIComponent. Storage readers may use
/// the raw id as an opaque key instead.
pub fn conversationPath(allocator: Allocator, id: []const u8) (Allocator.Error || error{Unavailable})![]u8 {
    if (!validConversation(id)) return error.Unavailable;
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    output.writer.writeAll("/api/conversations/") catch return error.OutOfMemory;
    std.Uri.Component.percentEncode(&output.writer, id, componentByte) catch return error.OutOfMemory;
    return output.toOwnedSlice();
}

fn componentByte(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or std.mem.findScalar(u8, "-_.!~*'()", byte) != null;
}

/// Returns current copies of entries touched after the cursor, in stored entry
/// order. The caller owns the returned entry slice and retains input strings.
pub fn selectTouched(allocator: Allocator, current: ReadSnapshot, log: []const EventIdentity, after: u64) Allocator.Error!ReadSnapshot {
    var touched: std.StringHashMapUnmanaged(void) = .empty;
    defer touched.deinit(allocator);
    for (log) |event| if (event.seq > after) try touched.put(allocator, event.id, {});
    var entries: std.ArrayList(Entry) = .empty;
    defer entries.deinit(allocator);
    for (current.entries) |entry| if (touched.contains(entry.id)) try entries.append(allocator, entry);
    return .{ .seq = current.seq, .entries = try entries.toOwnedSlice(allocator) };
}
