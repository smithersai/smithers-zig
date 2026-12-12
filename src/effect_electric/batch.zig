//! Full Electric wire-envelope validation before any cursor is offered to storage.
const std = @import("std");
const bounded = @import("../bounded_json.zig");
const http = @import("http.zig");

const Allocator = http.Allocator;
const Text = http.Text;
pub const Json = std.json.Value;
pub const Error = Allocator.Error || error{ Unreadable, BodyTooLarge };
pub const default_body_bytes = 16 * 1024 * 1024;
pub const max_messages = 100_000;

pub const Info = struct {
    changes: usize = 0,
    up_to_date: bool = false,
    must_refetch: bool = false,
    snapshot_end: bool = false,
    subset_end: bool = false,
};

pub const Batch = struct {
    owned: bounded.Result,
    info: Info,

    pub fn messages(value: *const Batch) []const Json {
        return value.owned.ok.value.array.items;
    }

    pub fn deinit(value: *Batch) void {
        value.owned.deinit();
        value.* = undefined;
    }
};

pub fn parse(allocator: Allocator, raw: Text, maximum: usize) Error!Batch {
    if (raw.len > maximum) return error.BodyTooLarge;
    if (!std.unicode.utf8ValidateSlice(raw)) return error.Unreadable;
    var scratch = std.heap.ArenaAllocator.init(allocator);
    defer scratch.deinit();
    const text = if (std.mem.startsWith(u8, raw, "\xef\xbb\xbf")) raw[3..] else raw;
    const parsed = std.json.parseFromSliceLeaky(Json, scratch.allocator(), text, .{
        .max_value_len = maximum,
    }) catch |failure| switch (failure) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.Unreadable,
    };
    return fromValue(allocator, parsed, maximum);
}

/// Validate and detach a batch assembled by a framed transport.
pub fn fromValue(allocator: Allocator, parsed: Json, maximum: usize) Error!Batch {
    if (parsed != .array or parsed.array.items.len > max_messages) return error.Unreadable;
    var info: Info = .{};
    for (parsed.array.items) |message| try inspect(&info, message);
    var owned = try bounded.admit(allocator, parsed, .{
        .max_bytes = maximum,
        .max_depth = 64,
        .max_members = max_messages,
        .max_total_members = 500_000,
        .max_nodes = 500_001,
    }, .{});
    errdefer owned.deinit();
    if (owned != .ok) return error.Unreadable;
    return .{ .owned = owned, .info = info };
}

pub fn field(value: Json, key: Text) ?Json {
    return if (value == .object) value.object.get(key) else null;
}

pub fn string(value: Json, key: Text) ?Text {
    const item = field(value, key) orelse return null;
    return if (item == .string) item.string else null;
}

const Operation = enum { insert, update, delete };
const Control = enum { @"up-to-date", @"must-refetch", @"snapshot-end", @"subset-end" };

pub fn inspect(info: *Info, message: Json) Error!void {
    if (message != .object) return error.Unreadable;
    const headers = field(message, "headers") orelse return error.Unreadable;
    if (headers != .object) return error.Unreadable;
    if (field(message, "key") != null or field(headers, "operation") != null) {
        const op = string(headers, "operation") orelse return error.Unreadable;
        if (std.meta.stringToEnum(Operation, op) == null or string(message, "key") == null)
            return error.Unreadable;
        const values = field(message, "value") orelse return error.Unreadable;
        if (values != .object or !optional(message, "old_value", isObject)) return error.Unreadable;
        if (!optional(headers, "txids", naturals) or !optional(headers, "lsn", decimal) or
            !optional(headers, "tags", strings) or !optional(headers, "removed_tags", strings) or
            !optional(headers, "active_conditions", booleans)) return error.Unreadable;
        info.changes += 1;
        return;
    }
    if (field(headers, "control") != null) {
        const label = string(headers, "control") orelse return error.Unreadable;
        const control = std.meta.stringToEnum(Control, label) orelse return error.Unreadable;
        switch (control) {
            .@"up-to-date", .@"must-refetch" => {
                if (!optional(headers, "global_last_seen_lsn", decimal)) return error.Unreadable;
                if (control == .@"up-to-date") info.up_to_date = true else info.must_refetch = true;
            },
            .@"snapshot-end" => {
                if (!required(headers, "xmin", decimal) or !required(headers, "xmax", decimal) or
                    !required(headers, "xip_list", decimals)) return error.Unreadable;
                info.snapshot_end = true;
            },
            .@"subset-end" => info.subset_end = true,
        }
        return;
    }
    const event = string(headers, "event") orelse return error.Unreadable;
    if (!http.equal(event, "move-out") and !http.equal(event, "move-in")) return error.Unreadable;
    const patterns = field(headers, "patterns") orelse return error.Unreadable;
    if (patterns != .array) return error.Unreadable;
    for (patterns.array.items) |entry| {
        if (!required(entry, "pos", natural) or string(entry, "value") == null) return error.Unreadable;
    }
}

fn required(value: Json, key: Text, comptime validate: fn (Json) bool) bool {
    return validate(field(value, key) orelse return false);
}

fn optional(value: Json, key: Text, comptime validate: fn (Json) bool) bool {
    return validate(field(value, key) orelse return true);
}

fn isObject(value: Json) bool {
    return value == .object;
}

fn natural(value: Json) bool {
    return switch (value) {
        .integer => |number| number >= 0 and number <= 9_007_199_254_740_991,
        .float => |number| number >= 0 and number <= 9_007_199_254_740_991 and @trunc(number) == number,
        else => false,
    };
}

fn isString(value: Json) bool {
    return value == .string;
}

fn isBool(value: Json) bool {
    return value == .bool;
}

fn decimal(value: Json) bool {
    if (value != .string or value.string.len == 0) return false;
    for (value.string) |byte| if (!std.ascii.isDigit(byte)) return false;
    return true;
}

fn every(value: Json, comptime check: fn (Json) bool) bool {
    if (value != .array) return false;
    for (value.array.items) |item| if (!check(item)) return false;
    return true;
}

fn naturals(value: Json) bool {
    return every(value, natural);
}

fn strings(value: Json) bool {
    return every(value, isString);
}

fn booleans(value: Json) bool {
    return every(value, isBool);
}

fn decimals(value: Json) bool {
    return every(value, decimal);
}
