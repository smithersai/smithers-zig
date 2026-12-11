//! Bounded, detached configuration snapshots and recursive record merges.
const std = @import("std");
const bounded = @import("../bounded_json.zig");
const faults = @import("error.zig");

pub const limits: bounded.StrictLimits = .{
    .max_bytes = 1024 * 1024,
    .max_depth = 64,
    .max_members = 4096,
    .max_nodes = 8192,
    .max_string_bytes = 64 * 1024,
    .max_key_bytes = 1024,
};
pub const empty: bounded.Json = .{ .object = .{} };
pub const Snapshot = struct {
    storage: bounded.Result,

    /// Values borrow this storage. Create a detached copy for plugin code.
    pub fn value(config: *const Snapshot) bounded.Json {
        return config.storage.ok.value;
    }

    pub fn deinit(config: *Snapshot) void {
        config.storage.deinit();
        config.* = undefined;
    }
};
pub const Result = faults.Outcome(Snapshot);

/// Diagnostics borrow `diagnostics`, an arena owned by the caller.
pub fn snapshot(allocator: std.mem.Allocator, diagnostics: *std.heap.ArenaAllocator, input: bounded.Json) std.mem.Allocator.Error!Result {
    var admitted = try bounded.admitStrict(allocator, input, limits, .{ .bounded_text = true });
    var transferred = false;
    defer if (!transferred) admitted.deinit();
    const scratch = diagnostics.allocator();
    if (admitted == .refused) {
        return .{ .fail = try invalid(scratch, admitted.refused.path, admitted.refused.complaint) };
    }
    const root = admitted.ok.value;
    if (root != .object) {
        return .{ .fail = .{ .code = .config_invalid, .message = "plugin configuration must be a JSON record", .path = "$" } };
    }
    for (root.object.keys()) |key| {
        for ([_][]const u8{ "engine", "retry", "store", "plugins" }) |reserved| {
            if (std.mem.eql(u8, key, reserved)) {
                return .{ .fail = .{
                    .code = .config_invalid,
                    .path = try std.fmt.allocPrint(scratch, "$.{s}", .{reserved}),
                    .message = "plugin configuration uses a runtime-policy key that the plugin kernel does not own",
                } };
            }
        }
    }
    transferred = true;
    return .{ .ok = .{ .storage = admitted } };
}

/// Recursively merges records. Array, scalar and null patch members replace a
/// whole previous value. Re-admission bounds the combined tree.
pub fn merge(allocator: std.mem.Allocator, diagnostics: *std.heap.ArenaAllocator, base: *const Snapshot, input: bounded.Json) std.mem.Allocator.Error!Result {
    var patch = switch (try snapshot(allocator, diagnostics, input)) {
        .ok => |value| value,
        .fail => |fault| return .{ .fail = fault },
    };
    defer patch.deinit();
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const merged = try mergeRecord(scratch.allocator(), base.value().object, patch.value().object);
    return snapshot(allocator, diagnostics, .{ .object = merged });
}

fn mergeRecord(allocator: std.mem.Allocator, base: std.json.ObjectMap, patch: std.json.ObjectMap) std.mem.Allocator.Error!std.json.ObjectMap {
    var result = try base.clone(allocator);
    for (patch.keys(), patch.values()) |key, value| {
        const child = result.getPtr(key);
        if (child == null) {
            try result.put(allocator, key, value);
            continue;
        }
        const previous = child.?;
        previous.* = if (previous.* == .object and value == .object)
            .{ .object = try mergeRecord(allocator, previous.object, value.object) }
        else
            value;
    }
    return result;
}

fn invalid(allocator: std.mem.Allocator, path: []const u8, detail: []const u8) std.mem.Allocator.Error!faults.PluginError {
    const limit = @min(path.len, 1020);
    var end = limit;
    if (limit < path.len) {
        while (end > 0 and path[end] & 0xc0 == 0x80) end -= 1;
    }
    return .{
        .code = .config_invalid,
        .path = try std.fmt.allocPrint(allocator, "{s}{s}", .{ path[0..end], if (end == path.len) "" else "..." }),
        .message = try std.fmt.allocPrint(allocator, "plugin configuration {s}", .{detail}),
    };
}

test "plugin configuration merges records, replaces arrays, and rejects runtime policy" {
    const allocator = std.testing.allocator;
    var diagnostics: std.heap.ArenaAllocator = .init(allocator);
    defer diagnostics.deinit();
    var input = try std.json.parseFromSlice(bounded.Json, allocator, "{\"example\":{\"value\":1,\"keep\":true,\"items\":[1,2]}}", .{});
    defer input.deinit();
    var base = (try snapshot(allocator, &diagnostics, input.value)).ok;
    defer base.deinit();
    input.value.object.getPtr("example").?.object.getPtr("keep").?.* = .{ .bool = false };
    const patch = try std.json.parseFromSlice(bounded.Json, allocator, "{\"example\":{\"value\":null,\"items\":[3]}}", .{});
    defer patch.deinit();
    var merged = (try merge(allocator, &diagnostics, &base, patch.value)).ok;
    defer merged.deinit();
    const result = merged.value().object.get("example").?.object;
    try std.testing.expect(result.get("keep").?.bool);
    try std.testing.expectEqual(.null, std.meta.activeTag(result.get("value").?));
    try std.testing.expectEqual(@as(usize, 1), result.get("items").?.array.items.len);
    const invalid_key = try std.json.parseFromSlice(bounded.Json, allocator, "{\"plugins\":[]}", .{});
    defer invalid_key.deinit();
    const rejected = (try snapshot(allocator, &diagnostics, invalid_key.value)).fail;
    try std.testing.expectEqual(.config_invalid, rejected.code);
    try std.testing.expectEqualStrings("$.plugins", rejected.path.?);
}
