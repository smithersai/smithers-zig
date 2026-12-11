//! Iterative structured cloning of native JSON, preserving shared and cyclic containers.
const std = @import("std");
const common = @import("common.zig");
const Allocator = common.Allocator;
const Json = common.Json;

pub const Error = Allocator.Error || error{InvalidData};
const Key = struct { kind: enum { array, object }, address: usize, count: usize };
const Work = struct { from: Json, to: *Json };

/// The caller keeps arena stable for any returning managed JSON arrays.
pub fn copy(arena: Allocator, scratch: Allocator, source: Json) Error!Json {
    var memo: std.AutoHashMapUnmanaged(Key, Json) = .empty;
    defer memo.deinit(scratch);
    var jobs: std.ArrayList(Work) = .empty;
    defer jobs.deinit(scratch);
    var result: Json = .null;
    try jobs.append(scratch, .{ .from = source, .to = &result });
    while (jobs.pop()) |job| switch (job.from) {
        .array => |array| {
            var output = std.json.Array.init(arena);
            if (array.items.len == 0) {
                job.to.* = .{ .array = output };
                continue;
            }
            const key: Key = .{ .kind = .array, .address = @intFromPtr(array.items.ptr), .count = array.items.len };
            const slot = try memo.getOrPut(scratch, key);
            if (slot.found_existing) {
                job.to.* = slot.value_ptr.*;
                continue;
            }
            try output.resize(array.items.len);
            @memset(output.items, .null);
            job.to.* = .{ .array = output };
            slot.value_ptr.* = job.to.*;
            try jobs.ensureUnusedCapacity(scratch, output.items.len);
            for (array.items, output.items) |from, *to| jobs.appendAssumeCapacity(.{ .from = from, .to = to });
        },
        .object => |object| {
            var output: std.json.ObjectMap = .empty;
            if (object.count() == 0) {
                job.to.* = .{ .object = output };
                continue;
            }
            const key: Key = .{ .kind = .object, .address = @intFromPtr(object.keys().ptr), .count = object.count() };
            const slot = try memo.getOrPut(scratch, key);
            if (slot.found_existing) {
                job.to.* = slot.value_ptr.*;
                continue;
            }
            try output.ensureTotalCapacity(arena, object.count());
            for (object.keys()) |name| {
                output.putAssumeCapacity(try copyText(arena, name), .null);
            }
            job.to.* = .{ .object = output };
            slot.value_ptr.* = job.to.*;
            try jobs.ensureUnusedCapacity(scratch, output.count());
            for (object.values(), output.values()) |from, *to| jobs.appendAssumeCapacity(.{ .from = from, .to = to });
        },
        .string => |text| job.to.* = .{ .string = try copyText(arena, text) },
        .number_string => |text| job.to.* = .{ .number_string = try copyText(arena, text) },
        else => job.to.* = job.from,
    };
    return result;
}

fn copyText(arena: Allocator, text: []const u8) Error![]const u8 {
    if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidData;
    return arena.dupe(u8, text);
}
