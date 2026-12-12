//! Bounded change evidence staged with an Electric SQLite receipt.
const std = @import("std");
const batch = @import("batch.zig");
const json = @import("../rpc/json.zig");

const Allocator = std.mem.Allocator;
const Json = batch.Json;
pub const Operation = enum { insert, update, delete };
pub const Match = struct { operation: ?Operation = null, value: Json };
pub const max_messages = 1000;
pub const max_bytes = 1024 * 1024;
pub const max_waiters = 128;
pub const Search = union(enum) { txid: u64, match: Match };
pub const Waiter = struct { search: Search, matched: bool = false };

pub fn matches(search: Search, message: Json) bool {
    const headers = batch.field(message, "headers") orelse return false;
    switch (search) {
        .txid => |wanted| {
            if (batch.string(headers, "control")) |control| {
                return std.mem.eql(u8, control, "snapshot-end") and snapshotVisible(headers, wanted);
            }
            const ids = batch.field(headers, "txids") orelse return false;
            if (ids != .array) return false;
            for (ids.array.items) |id| {
                const value = json.integer(id) catch continue;
                if (value >= 0 and @as(u64, @intCast(value)) == wanted) return true;
            }
            return false;
        },
        .match => |wanted| {
            if (wanted.operation) |op| {
                const actual = batch.string(headers, "operation") orelse return false;
                if (!std.mem.eql(u8, actual, @tagName(op))) return false;
            }
            const value = batch.field(message, "value") orelse return false;
            return value == .object and wanted.value == .object and partialObject(value, wanted.value);
        },
    }
}

pub const Window = struct {
    allocator: Allocator,
    entries: [max_messages][]u8 = undefined,
    len: usize = 0,
    oldest: usize = 0,
    bytes: usize = 0,
    waiters: ?*const [max_waiters]?*Waiter = null,
    satisfied: std.StaticBitSet(max_waiters) = .empty,

    pub fn clear(window: *Window) void {
        while (window.len != 0) window.dropOldest();
        window.oldest = 0;
        window.bytes = 0;
        window.satisfied = .empty;
    }

    /// Records messages admitted by the store, preserving batch order.
    pub fn capture(window: *Window, message: Json) Allocator.Error!void {
        if (window.waiters) |waiters| {
            for (waiters, 0..) |maybe, index| {
                const waiter = maybe orelse continue;
                if (waiter.matched or window.satisfied.isSet(index)) continue;
                if (matches(waiter.search, message)) window.satisfied.set(index);
            }
        }
        var count: std.Io.Writer.Discarding = .init(&.{});
        std.json.Stringify.value(message, .{}, &count.writer) catch unreachable;
        if (count.fullCount() > max_bytes) return;
        const bytes = try std.json.Stringify.valueAlloc(window.allocator, message, .{});
        window.append(bytes);
    }

    /// Both windows use the same allocator. Transfer is infallible after COMMIT.
    pub fn take(window: *Window, receipt: *Window) void {
        if (receipt.waiters) |waiters| {
            var settled = receipt.satisfied.iterator(.{});
            while (settled.next()) |index| if (waiters[index]) |waiting| {
                waiting.matched = true;
            };
        }
        for (0..receipt.len) |delta| window.append(receipt.entries[(receipt.oldest + delta) % max_messages]);
        receipt.len = 0;
        receipt.oldest = 0;
        receipt.bytes = 0;
    }

    fn append(window: *Window, bytes: []u8) void {
        while (window.len == max_messages or window.bytes + bytes.len > max_bytes) window.dropOldest();
        window.entries[(window.oldest + window.len) % max_messages] = bytes;
        window.len += 1;
        window.bytes += bytes.len;
    }

    fn dropOldest(window: *Window) void {
        const bytes = window.entries[window.oldest];
        window.bytes -= bytes.len;
        window.release(bytes);
        window.oldest = (window.oldest + 1) % max_messages;
        window.len -= 1;
    }

    fn release(window: *Window, bytes: []u8) void {
        std.crypto.secureZero(u8, bytes);
        window.allocator.free(bytes);
    }

    pub fn contains(window: *const Window, allocator: Allocator, search: Search) (Allocator.Error || error{ReceiptEvidenceCorrupt})!bool {
        var remaining = window.len;
        while (remaining > 0) {
            remaining -= 1;
            var parsed = std.json.parseFromSlice(Json, allocator, window.entries[(window.oldest + remaining) % max_messages], .{}) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.ReceiptEvidenceCorrupt,
            };
            defer parsed.deinit();
            if (matches(search, parsed.value)) return true;
        }
        return false;
    }
};

fn snapshotVisible(headers: Json, xid: u64) bool {
    const xmin = decimal(batch.field(headers, "xmin") orelse return false) orelse return false;
    const xmax = decimal(batch.field(headers, "xmax") orelse return false) orelse return false;
    if (xmax < xmin or xid >= xmax) return false;
    const ongoing = batch.field(headers, "xip_list") orelse return false;
    if (ongoing != .array) return false;
    var found = false;
    for (ongoing.array.items) |item| {
        const current = decimal(item) orelse return false;
        if (current < xmin or current >= xmax) return false;
        if (current == xid) found = true;
    }
    return !found;
}

fn decimal(value: Json) ?u64 {
    if (value != .string or value.string.len == 0 or value.string.len > 20) return null;
    for (value.string) |byte| if (!std.ascii.isDigit(byte)) return null;
    return std.fmt.parseInt(u64, value.string, 10) catch null;
}

fn partialObject(actual: Json, wanted: Json) bool {
    var fields = wanted.object.iterator();
    while (fields.next()) |field| {
        const value = actual.object.get(field.key_ptr.*) orelse return false;
        if (!equal(value, field.value_ptr.*)) return false;
    }
    return true;
}

fn equal(actual: Json, wanted: Json) bool {
    return switch (wanted) {
        .integer => |n| switch (actual) {
            .integer => |value| value == n,
            .float => |value| value == @as(f64, @floatFromInt(n)),
            else => false,
        },
        .float => |n| switch (actual) {
            .integer => |value| n == @as(f64, @floatFromInt(value)),
            .float => |value| n == value,
            else => false,
        },
        .number_string => |n| actual == .number_string and std.mem.eql(u8, actual.number_string, n),
        .string => |value| actual == .string and std.mem.eql(u8, actual.string, value),
        .bool => |value| actual == .bool and actual.bool == value,
        .null => actual == .null,
        .array => |values| blk: {
            if (actual != .array or actual.array.items.len != values.items.len) break :blk false;
            for (actual.array.items, values.items) |left, right| if (!equal(left, right)) break :blk false;
            break :blk true;
        },
        .object => |value| actual == .object and actual.object.count() == value.count() and partialObject(actual, wanted),
    };
}

test "Electric receipt evidence satisfies a registered wait after its entry ages out" {
    const allocator = std.testing.allocator;
    var first = try std.json.parseFromSlice(Json, allocator, "{\"headers\":{\"operation\":\"insert\",\"txids\":[1]},\"value\":{\"n\":1}}", .{});
    defer first.deinit();
    var rest = try std.json.parseFromSlice(Json, allocator, "{\"headers\":{\"operation\":\"update\",\"txids\":[2]},\"value\":{\"n\":2}}", .{});
    defer rest.deinit();
    var pending: Waiter = .{ .search = .{ .txid = 1 } };
    var abandoned: Waiter = .{ .search = .{ .txid = 3 } };
    var waits: [max_waiters]?*Waiter = @splat(null);
    waits[0] = &pending;
    waits[1] = &abandoned;
    var receipt: Window = .{ .allocator = allocator, .waiters = &waits };
    defer receipt.clear();
    var installed: Window = .{ .allocator = allocator };
    defer installed.clear();
    try receipt.capture(first.value);
    for (0..max_messages) |_| try receipt.capture(rest.value);
    try std.testing.expect(!pending.matched);
    installed.take(&receipt);
    try std.testing.expect(pending.matched);
    try std.testing.expect(!abandoned.matched);
    try std.testing.expect(!try installed.contains(allocator, .{ .txid = 1 }));
    try std.testing.expect(try installed.contains(allocator, .{ .txid = 2 }));
    try std.testing.expectEqual(max_messages, installed.len);
}
