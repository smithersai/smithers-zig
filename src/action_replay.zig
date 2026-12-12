//! Run-local reuse of successful sealed actions.
const std = @import("std");
const keys = @import("keys.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;

pub const Result = struct {
    key: []const u8,
    index: usize,
};

pub const Codec = struct {
    context: ?*anyopaque,
    validate: *const fn (?*anyopaque, Allocator, Io, Json) @import("engine.zig").RuntimeError!void,
};

pub const JournalDecodeError = struct {
    pub const tag = "JournalDecodeError";

    step_tag: []const u8,
    object_id: []const u8,
    code_version: []const u8,

    pub fn wire(failure: JournalDecodeError, arena: Allocator) Allocator.Error!Json {
        var fields: std.json.ObjectMap = .empty;
        errdefer fields.deinit(arena);
        try fields.put(arena, "_tag", .{ .string = tag });
        try fields.put(arena, "stepTag", .{ .string = failure.step_tag });
        try fields.put(arena, "objectId", .{ .string = failure.object_id });
        try fields.put(arena, "codeVersion", .{ .string = failure.code_version });
        return .{ .object = fields };
    }
};

pub const Diagnostics = struct {
    object_id: []const u8 = "unknown",
    code_version: []const u8 = "unknown",
    observer: ?Observer = null,

    pub const Observer = struct {
        context: ?*anyopaque,
        failed: *const fn (?*anyopaque, JournalDecodeError) void,
    };

    pub fn failure(diagnostics: Diagnostics, step_tag: []const u8) JournalDecodeError {
        const data: JournalDecodeError = .{ .step_tag = step_tag, .object_id = diagnostics.object_id, .code_version = diagnostics.code_version };
        if (diagnostics.observer) |observer| observer.failed(observer.context, data);
        return data;
    }
};

pub fn valid(saved: []const Result, count: usize) bool {
    var previous: ?usize = null;
    for (saved) |entry| {
        if (entry.index >= count) return false;
        if (previous) |index| if (entry.index <= index) return false;
        _ = keys.StoredKey.parse(entry.key) catch return false;
        previous = entry.index;
    }
    return true;
}

pub fn find(saved: []const Result, key: keys.StoredKey) ?usize {
    const text = key.text();
    for (saved) |entry| {
        if (std.mem.eql(u8, entry.key, &text)) return entry.index;
    }
    return null;
}

pub fn append(arena: Allocator, saved: []const Result, key: keys.StoredKey, index: usize) Allocator.Error![]const Result {
    const text = try arena.dupe(u8, &key.text());
    errdefer arena.free(text);
    const results = try arena.alloc(Result, saved.len + 1);
    @memcpy(results[0..saved.len], saved);
    results[saved.len] = .{ .key = text, .index = index };
    return results;
}

test {
    _ = @import("action_replay_conformance.zig");
}
