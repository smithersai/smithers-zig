//! Pinned plan-input JSON and membership validation.
const std = @import("std");
const files = @import("../plan/file_set.zig");
const model = @import("../plan/model.zig");
const nfc = @import("../unicode_nfc.zig");

const Allocator = std.mem.Allocator;
pub const maximum_characters = 16 * 1024 * 1024;
pub const maximum_bytes = 3 * maximum_characters;
pub const Error = Allocator.Error || error{InvalidSnapshot};

pub const Snapshot = struct {
    version: u8,
    generation: u64,
    nodes: []const Node,
    pins: []const Pin,
};

pub const Node = struct {
    id: []const u8,
    key: []const u8,
    reads: []const Read,
};

pub const Pin = struct { path: []const u8, digest: []const u8 };
pub const Read = struct { entry: ReadEntry, sourcePaths: []const []const u8 };
pub const ReadEntry = union(enum) {
    path: []const u8,
    glob: files.Glob,

    pub fn jsonStringify(entry: ReadEntry, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        switch (entry) {
            .path => |path| try stream.write(path),
            .glob => |glob| if (glob.exclude) |exclude|
                try stream.write(.{ ._tag = "Glob", .include = glob.include, .exclude = exclude })
            else
                try stream.write(.{ ._tag = "Glob", .include = glob.include }),
        }
    }

    pub fn jsonParse(allocator: Allocator, source: anytype, options: std.json.ParseOptions) !ReadEntry {
        return switch (try source.peekNextTokenType()) {
            .string => .{ .path = try std.json.innerParse([]const u8, allocator, source, options) },
            .object_begin => entry: {
                const glob = try std.json.innerParse(WireGlob, allocator, source, options);
                break :entry .{ .glob = .{ .include = glob.include, .exclude = glob.exclude.value } };
            },
            else => error.UnexpectedToken,
        };
    }
};

const WireGlob = struct {
    _tag: enum { Glob },
    include: []const []const u8,
    exclude: Exclude = .{},

    const Exclude = struct {
        value: ?[]const []const u8 = null,

        pub fn jsonParse(allocator: Allocator, source: anytype, options: std.json.ParseOptions) !Exclude {
            return .{ .value = try std.json.innerParse([]const []const u8, allocator, source, options) };
        }
    };
};

pub fn encode(arena: Allocator, snapshot: Snapshot, generation: u64) Error![]const u8 {
    // Count before allocating from the caller's transaction lifetime.
    try validate(arena, snapshot, generation);
    var counter: std.Io.Writer.Discarding = .init(&.{});
    std.json.Stringify.value(snapshot, .{}, &counter.writer) catch return error.InvalidSnapshot;
    if (counter.fullCount() > maximum_bytes) return error.InvalidSnapshot;
    const bytes = try std.json.Stringify.valueAlloc(arena, snapshot, .{});
    errdefer arena.free(bytes);
    try checkSize(bytes);
    return bytes;
}

pub fn decode(arena: Allocator, bytes: []const u8, generation: u64) Error!Snapshot {
    try checkSize(bytes);
    const snapshot = std.json.parseFromSliceLeaky(Snapshot, arena, bytes, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidSnapshot,
    };
    try validate(arena, snapshot, generation);
    return snapshot;
}

pub fn checkSize(bytes: []const u8) Error!void {
    if (bytes.len > maximum_bytes) return error.InvalidSnapshot;
    const size = std.unicode.calcUtf16LeLen(bytes) catch return error.InvalidSnapshot;
    if (size > maximum_characters) return error.InvalidSnapshot;
}

fn validate(allocator: Allocator, snapshot: Snapshot, generation: u64) Error!void {
    if (snapshot.version != 1 or snapshot.generation != generation or generation > model.max_safe_integer or
        snapshot.nodes.len > model.maximum_nodes) return error.InvalidSnapshot;
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    defer seen.deinit(allocator);
    for (snapshot.nodes) |node| {
        if (!nonEmpty(node.id) or !nonEmpty(node.key)) return error.InvalidSnapshot;
        try unique(&seen, allocator, node.id);
        for (node.reads) |read| try validateRead(allocator, read);
    }
    seen.clearRetainingCapacity();
    for (snapshot.pins) |pin| {
        if (!files.workspaceRelative(pin.path) or !nonEmpty(pin.digest)) return error.InvalidSnapshot;
        try unique(&seen, allocator, pin.path);
    }
}

pub fn nonEmpty(s: []const u8) bool {
    return s.len != 0 and std.unicode.utf8ValidateSlice(s);
}

fn validateRead(allocator: Allocator, read: Read) Error!void {
    switch (read.entry) {
        .path => |path| if (!files.workspaceRelative(path)) return error.InvalidSnapshot,
        .glob => |glob| {
            if (glob.include.len == 0) return error.InvalidSnapshot;
            for (glob.include) |pattern| if (!files.workspaceRelative(pattern)) return error.InvalidSnapshot;
            for (glob.exclude orelse &.{}) |pattern| if (!files.workspaceRelative(pattern)) return error.InvalidSnapshot;
        },
    }
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    defer seen.deinit(allocator);
    for (read.sourcePaths) |path| {
        if (!files.workspaceRelative(path)) return error.InvalidSnapshot;
        try unique(&seen, allocator, path);
        const matched = switch (read.entry) {
            .path => |exact| std.mem.eql(u8, path, exact),
            .glob => |glob| try matchesGlob(allocator, glob, path),
        };
        if (!matched) return error.InvalidSnapshot;
    }
}

fn unique(seen: *std.StringHashMapUnmanaged(void), allocator: Allocator, key: []const u8) Error!void {
    const entry = try seen.getOrPut(allocator, key);
    if (entry.found_existing) return error.InvalidSnapshot;
}

fn matchesGlob(allocator: Allocator, glob: files.Glob, path: []const u8) Error!bool {
    if (!try matchesAny(allocator, glob.include, path)) return false;
    return !try matchesAny(allocator, glob.exclude orelse &.{}, path);
}

fn matchesAny(allocator: Allocator, patterns: []const []const u8, path: []const u8) Error!bool {
    for (patterns) |pattern| {
        // Source canonicalizes only the pattern. Measured path bytes stay exact.
        const normalized = nfc.normalize(allocator, pattern) catch |err| switch (err) {
            error.InvalidText => return error.InvalidSnapshot,
            error.OutOfMemory => return error.OutOfMemory,
        };
        defer allocator.free(normalized);
        if (try files.matchPattern(allocator, normalized, path, false)) return true;
    }
    return false;
}

test "plan input snapshots encode pinned field order and preserve optional glob excludes" {
    var storage: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer storage.deinit();
    const arena = storage.allocator();
    const document =
        "{\"version\":1,\"generation\":0,\"nodes\":[{\"id\":\"read\",\"key\":\"step\",\"reads\":[" ++
        "{\"entry\":{\"_tag\":\"Glob\",\"include\":[\"é/**/*.zig\"],\"exclude\":[\"**/ignore.zig\"]},\"sourcePaths\":[\"é/a.zig\"]}," ++
        "{\"entry\":\"z.zig\",\"sourcePaths\":[\"z.zig\"]}]}],\"pins\":[{\"path\":\"é/a.zig\",\"digest\":\"abc\"}]}";
    const snapshot = try decode(arena, document, 0);
    try std.testing.expectEqualStrings(document, try encode(arena, snapshot, 0));
    try std.testing.expectError(error.InvalidSnapshot, decode(arena, document, 1));
    try std.testing.expectError(error.InvalidSnapshot, decode(arena, "{\"version\":1,\"generation\":0,\"nodes\":[{\"id\":\"read\",\"key\":\"step\",\"reads\":[" ++
        "{\"entry\":{\"_tag\":\"Glob\",\"include\":[\"**\"],\"exclude\":null},\"sourcePaths\":[]}]}],\"pins\":[]}", 0));
}
