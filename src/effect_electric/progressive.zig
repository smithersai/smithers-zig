//! Provisional subset and ordered initial log state for progressive Electric sync.
const std = @import("std");
const json = @import("../rpc/json.zig");
const batch = @import("batch.zig");
const client = @import("client.zig");

const Allocator = std.mem.Allocator;
const Json = batch.Json;
const Text = []const u8;
pub const Error = Allocator.Error || error{ UnreadableSubset, InvalidProgressiveState, ProgressiveLimit, SubsetConflict };

pub const Limits = struct {
    state_bytes: usize = batch.default_body_bytes,
    provisional_rows: usize = batch.max_messages,

    pub fn valid(limits: Limits) bool {
        return limits.state_bytes >= 128 and limits.state_bytes <= 64 * 1024 * 1024 and
            limits.provisional_rows > 0 and limits.provisional_rows <= batch.max_messages;
    }
};

pub const Metadata = struct {
    snapshot_mark: i64,
    database_lsn: []const u8,
    xmin: []const u8,
    xmax: []const u8,
    xip_list: []const []const u8,
};

pub const Subset = struct {
    metadata: Metadata,
    data: []const Json,

    /// Decode Electric fetchSnapshot's object response without taking any root
    /// cursor from that response. Parsed values borrow the input/arena lifetime.
    pub fn parse(allocator: Allocator, body: Text, maximum: usize, max_rows: usize) Error!Subset {
        if (body.len > maximum) return error.ProgressiveLimit;
        json.preflight(allocator, body, .{ .max_frame = maximum, .max_depth = 68, .max_tokens = maximum }) catch |err|
            return if (err == error.OutOfMemory) error.OutOfMemory else error.UnreadableSubset;
        const decoded = std.json.parseFromSliceLeaky(Subset, allocator, body, .{ .ignore_unknown_fields = true }) catch |err|
            return if (err == error.OutOfMemory) error.OutOfMemory else error.UnreadableSubset;
        try decoded.validate(max_rows);
        for (decoded.data) |message| if (try operation(message) != .insert) return error.UnreadableSubset;
        return decoded;
    }

    pub fn validate(subset: Subset, max_rows: usize) Error!void {
        if (subset.data.len > max_rows or subset.metadata.xip_list.len > batch.max_messages)
            return error.ProgressiveLimit;
        const meta = subset.metadata;
        if (meta.snapshot_mark < 0 or meta.snapshot_mark > json.max_safe_integer) return error.UnreadableSubset;
        _ = try decimal(meta.database_lsn);
        if (try decimal(meta.xmin) > try decimal(meta.xmax)) return error.UnreadableSubset;
        for (meta.xip_list) |xid| _ = try decimal(xid);
    }
};

/// A load begins under one shape and initial-sync generation, carried by the
/// host through its scoped subset fetch. Ordinary root turns do not change it.
pub const Ticket = struct { shape_id: Text, schema_version: u32, generation: u64 };
pub const Start = struct { ticket: Ticket, frontier: ?client.Position };
pub const SubsetReceipt = union(enum) { installed: usize, established, stale };
pub const RootReceipt = union(enum) { staged: batch.Info, installed: batch.Info, stale };

pub const Operation = enum { insert, update, delete };

pub fn operation(message: Json) Error!Operation {
    const headers = batch.field(message, "headers") orelse return error.UnreadableSubset;
    const label = batch.string(headers, "operation") orelse return error.UnreadableSubset;
    var info: batch.Info = .{};
    batch.inspect(&info, message) catch return error.UnreadableSubset;
    if (info.changes != 1 or batch.field(headers, "event") != null or batch.field(headers, "control") != null)
        return error.UnreadableSubset;
    return std.meta.stringToEnum(Operation, label) orelse error.UnreadableSubset;
}

fn decimal(text: Text) Error!u64 {
    if (text.len == 0 or text.len > 20) return error.UnreadableSubset;
    for (text) |byte| if (!std.ascii.isDigit(byte)) return error.UnreadableSubset;
    return std.fmt.parseInt(u64, text, 10) catch error.UnreadableSubset;
}

pub const Pending = struct {
    key: Text,
    message: Json,
    /// The first root update consumes this full provisional row. Root inserts
    /// and deletes also discard the promotion evidence without hiding the row.
    available: bool = true,
};
const Presence = struct { key: Text, present: bool };
const Wire = struct {
    version: u8,
    generation: u64,
    frontier: ?client.Position,
    log: []const Json,
    rows: []const Pending,
    presence: []const Presence,
};

pub const Staging = struct {
    generation: u64,
    frontier: ?client.Position = null,
    log: std.ArrayList(Json) = .empty,
    rows: std.StringArrayHashMapUnmanaged(Pending) = .empty,
    presence: std.StringArrayHashMapUnmanaged(bool) = .empty,

    /// Borrow detached stage fields in the transaction arena.
    pub fn decode(allocator: Allocator, input: Text, limits: Limits, messages: usize, key_bytes: usize) Error!Staging {
        json.preflight(allocator, input, .{ .max_frame = limits.state_bytes, .max_depth = 72, .max_tokens = limits.state_bytes }) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.ResourceLimit => error.ProgressiveLimit,
            else => error.InvalidProgressiveState,
        };
        const document = std.json.parseFromSliceLeaky(Wire, allocator, input, .{ .allocate = .alloc_always }) catch |err|
            return if (err == error.OutOfMemory) error.OutOfMemory else error.InvalidProgressiveState;
        if (document.version != 1 or document.log.len > messages or document.rows.len > limits.provisional_rows or
            document.presence.len > document.log.len or (document.frontier == null and document.log.len != 0))
            return error.InvalidProgressiveState;

        var staging: Staging = .{ .generation = document.generation, .frontier = document.frontier };
        try staging.log.appendSlice(allocator, document.log);
        for (document.rows) |row| {
            if (!validKey(row.key, key_bytes) or (operation(row.message) catch return error.InvalidProgressiveState) != .insert)
                return error.InvalidProgressiveState;
            const entry = try staging.rows.getOrPut(allocator, row.key);
            if (entry.found_existing) return error.InvalidProgressiveState;
            entry.value_ptr.* = row;
        }
        for (document.presence) |item| {
            if (!validKey(item.key, key_bytes)) return error.InvalidProgressiveState;
            const entry = try staging.presence.getOrPut(allocator, item.key);
            if (entry.found_existing) return error.InvalidProgressiveState;
            entry.value_ptr.* = item.present;
        }
        return staging;
    }

    pub fn encode(staging: *const Staging, allocator: Allocator, limit: usize) Error![]u8 {
        const presence = try allocator.alloc(Presence, staging.presence.count());
        defer allocator.free(presence);
        for (staging.presence.keys(), staging.presence.values(), presence) |key, present, *entry|
            entry.* = .{ .key = key, .present = present };
        const document: Wire = .{
            .version = 1,
            .generation = staging.generation,
            .frontier = staging.frontier,
            .log = staging.log.items,
            .rows = staging.rows.values(),
            .presence = presence,
        };
        var scratch: [256]u8 = undefined;
        var counter: std.Io.Writer.Discarding = .init(&scratch);
        std.json.Stringify.value(document, .{}, &counter.writer) catch return error.ProgressiveLimit;
        const length = counter.fullCount();
        if (length > limit) return error.ProgressiveLimit;
        const result = try allocator.alloc(u8, @intCast(length));
        errdefer allocator.free(result);
        var writer: std.Io.Writer = .fixed(result);
        std.json.Stringify.value(document, .{}, &writer) catch return error.ProgressiveLimit;
        return result;
    }

    pub fn append(staging: *Staging, allocator: Allocator, maximum: usize, message: Json) Error!void {
        if (staging.log.items.len == maximum) return error.ProgressiveLimit;
        try staging.log.append(allocator, message);
    }

    pub fn appendChange(staging: *Staging, allocator: Allocator, maximum: usize, key: Text, message: Json, op: Operation) Error!void {
        const previous = staging.rows.getPtr(key);
        // The default partial log omits updates for a row whose full baseline
        // is unknown. Pending root deletes override visible subset rows.
        if (op == .update and !(staging.presence.get(key) orelse (previous != null))) return;
        if (previous) |row| {
            if (op == .update and row.available) try staging.append(allocator, maximum, row.message);
            row.available = false;
        }
        const known = try staging.presence.getOrPut(allocator, key);
        known.value_ptr.* = op != .delete;
        try staging.append(allocator, maximum, message);
    }
};

fn validKey(key: Text, limit: usize) bool {
    return key.len != 0 and key.len <= limit and std.unicode.utf8ValidateSlice(key);
}

test "Electric progressive subset envelope keeps unsigned snapshot evidence within the receipt limits" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const valid = "{\"metadata\":{\"snapshot_mark\":5,\"database_lsn\":\"18446744073709551615\",\"xmin\":\"9\",\"xmax\":\"12\",\"xip_list\":[\"10\",\"11\"]},\"data\":[]}";

    const parsed = try Subset.parse(allocator, valid, valid.len, 10);
    try std.testing.expectEqualStrings("18446744073709551615", parsed.metadata.database_lsn);
    try std.testing.expectEqualDeep(@as([]const []const u8, &.{ "10", "11" }), parsed.metadata.xip_list);
    try std.testing.expectError(error.ProgressiveLimit, Subset.parse(allocator, valid, valid.len - 1, 10));
    try std.testing.expectError(error.UnreadableSubset, Subset.parse(allocator, "{\"metadata\":{\"snapshot_mark\":5,\"database_lsn\":\"18446744073709551616\",\"xmin\":\"9\",\"xmax\":\"12\",\"xip_list\":[]},\"data\":[]}", 4096, 10));
    try std.testing.expectError(error.UnreadableSubset, Subset.parse(allocator, "{\"metadata\":{\"snapshot_mark\":5,\"database_lsn\":\"24\",\"xmin\":\"9\",\"xmax\":\"12\",\"xip_list\":[]},\"data\":[{\"headers\":{\"control\":\"subset-end\"}}]}", 4096, 10));
}
