//! Deterministic Bun text-lockfile inventory with confined workspace paths.
const std = @import("std");
const json = @import("../rpc/json.zig");
const utf16 = @import("../bounded_json/encoding.zig");
const order = @import("../capability/resource.zig").utf16Order;
const model = @import("model.zig");

const Allocator = std.mem.Allocator;
const Error = model.PackageManagerError;

pub const Inventory = struct {
    arena: std.heap.ArenaAllocator,
    members: []const []const u8,
    patches: []const []const u8,

    pub fn deinit(inventory: *Inventory) void {
        inventory.arena.deinit();
        inventory.* = undefined;
    }
};

pub fn parse(allocator: Allocator, bytes: []const u8) Error!Inventory {
    if (bytes.len > model.maximum_lockfile_bytes or !std.unicode.utf8ValidateSlice(bytes)) return error.LockfileUnreadable;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const source = try stripJsonComments(scratch.allocator(), bytes);
    const parsed = json.parse(scratch.allocator(), source, .{
        .max_frame = model.maximum_lockfile_bytes,
        .max_tokens = 8_000_000,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.LockfileUnreadable,
    };
    defer parsed.deinit();
    const lock = json.object(parsed.value) catch return error.LockfileUnreadable;
    const version = lock.get("lockfileVersion") orelse return error.LockfileUnreadable;
    if (version != .integer and version != .float and version != .number_string) return error.LockfileUnreadable;
    const workspaces = json.object(lock.get("workspaces") orelse return error.LockfileUnreadable) catch return error.LockfileUnreadable;
    if (!workspaces.contains("") or workspaces.count() - 1 > model.maximum_lockfile_paths) return error.LockfileUnreadable;
    const patches = try tableOrEmpty(lock, "patchedDependencies");
    const packages = try tableOrEmpty(lock, "packages");

    var memory: std.heap.ArenaAllocator = .init(allocator);
    errdefer memory.deinit();
    const arena = memory.allocator();
    const members = try arena.alloc([]const u8, workspaces.count() - 1);
    var slot: usize = 0;
    for (workspaces.keys()) |name| {
        if (name.len == 0) continue;
        if (!plainPath(name)) return error.LockfileUnreadable;
        members[slot] = try arena.dupe(u8, name);
        slot += 1;
    }
    std.mem.sortUnstable([]const u8, members, {}, less);

    var known_patches: std.StringHashMapUnmanaged(void) = .empty;
    var paths: std.ArrayList([]const u8) = .empty;
    for (patches.values()) |value| {
        const path = json.string(value) catch return error.LockfileUnreadable;
        if (!plainPath(path)) return error.LockfileUnreadable;
        const entry = try known_patches.getOrPut(scratch.allocator(), path);
        if (entry.found_existing) continue;
        if (paths.items.len >= model.maximum_lockfile_paths) return error.LockfileUnreadable;
        if (!std.mem.endsWith(u8, path, ".patch")) return error.Unsupported;
        try paths.append(arena, try arena.dupe(u8, path));
    }
    std.mem.sortUnstable([]const u8, paths.items, {}, less);

    for (packages.values()) |entry| {
        if (entry != .array or entry.array.items.len == 0) return error.LockfileUnreadable;
        const id = json.string(entry.array.items[0]) catch return error.LockfileUnreadable;
        const after_at = if (std.mem.startsWith(u8, id, "@")) id[1..] else id;
        const split = std.mem.indexOfScalar(u8, after_at, '@');
        const resolution = if (split) |at| after_at[at + 1 ..] else id;
        if (std.mem.startsWith(u8, resolution, "workspace:")) {
            const member = resolution["workspace:".len..];
            if (std.sort.binarySearch([]const u8, members, member, order) == null) return error.LockfileUnreadable;
        } else if (!allowedResolution(resolution)) return error.Unsupported;
    }
    return .{ .arena = memory, .members = members, .patches = paths.items };
}

pub fn plainPath(path: []const u8) bool {
    if (path.len == 0 or !std.unicode.utf8ValidateSlice(path) or utf16.exceedsUtf16(path, 1024)) return false;
    if (path.len > 1 and std.ascii.isAlphabetic(path[0]) and path[1] == ':') return false;
    for (path) |byte| if (byte < 0x20 or byte == 0x7f or byte == '\\') return false;
    var parts = std.mem.splitScalar(u8, path, '/');
    const first = parts.next() orelse return false;
    if (!segment(first) or std.ascii.eqlIgnoreCase(first, ".flows")) return false;
    while (parts.next()) |part| if (!segment(part)) return false;
    return true;
}

fn segment(part: []const u8) bool {
    return part.len != 0 and !std.mem.eql(u8, part, ".") and !std.mem.eql(u8, part, "..") and !std.ascii.eqlIgnoreCase(part, "node_modules");
}

fn less(_: void, a: []const u8, b: []const u8) bool {
    return order(a, b) == .lt;
}

fn tableOrEmpty(root: json.Object, key: []const u8) Error!json.Object {
    const field = root.get(key) orelse return .{};
    if (field == .null) return .{};
    return json.object(field) catch error.LockfileUnreadable;
}

fn allowedResolution(value: []const u8) bool {
    for ([_][]const u8{ "http://", "https://", "github:", "git+https://", "git+ssh://" }) |prefix| {
        if (std.mem.startsWith(u8, value, prefix)) return true;
    }
    const end = std.mem.indexOfAny(u8, value, "-+") orelse value.len;
    if (end < value.len) {
        const suffix = value[end + 1 ..];
        if (suffix.len == 0) return false;
        for (suffix) |byte| if (!std.ascii.isAlphanumeric(byte) and byte != '.' and byte != '+' and byte != '-') return false;
    }
    var parts = std.mem.splitScalar(u8, value[0..end], '.');
    for (0..3) |_| {
        const part = parts.next() orelse return false;
        if (part.len == 0) return false;
        for (part) |byte| if (!std.ascii.isDigit(byte)) return false;
    }
    return parts.next() == null;
}

fn stripJsonComments(arena: Allocator, input: []const u8) Error![]const u8 {
    const bytes = if (std.mem.startsWith(u8, input, "\xef\xbb\xbf")) input[3..] else input;
    const output = try arena.dupe(u8, bytes);
    var cursor: usize = 0;
    var pending_comma: ?usize = null;
    var last: ?u8 = null;
    while (cursor < bytes.len) {
        const value = bytes[cursor];
        switch (value) {
            ' ', '\r', '\n', '\t' => cursor += 1,
            '/' => {
                if (cursor + 1 == bytes.len) return error.LockfileUnreadable;
                const first = cursor;
                switch (bytes[cursor + 1]) {
                    '/' => {
                        cursor += 2;
                        while (cursor < bytes.len and bytes[cursor] != '\r' and bytes[cursor] != '\n') cursor += 1;
                    },
                    '*' => {
                        const tail = std.mem.find(u8, bytes[cursor + 2 ..], "*/") orelse return error.LockfileUnreadable;
                        cursor += tail + 4;
                    },
                    else => return error.LockfileUnreadable,
                }
                @memset(output[first..cursor], ' ');
            },
            '"' => {
                pending_comma = null;
                last = value;
                cursor += 1;
                while (cursor < bytes.len) : (cursor += 1) {
                    if (bytes[cursor] == '"') break;
                    if (bytes[cursor] == '\\') cursor += 1;
                }
                if (cursor >= bytes.len) return error.LockfileUnreadable;
                cursor += 1;
            },
            ',' => {
                pending_comma = if (last != null and last.? != '[' and last.? != '{' and last.? != ',' and last.? != ':') cursor else null;
                last = value;
                cursor += 1;
            },
            '}', ']' => {
                if (pending_comma) |offset| output[offset] = ' ';
                pending_comma = null;
                last = value;
                cursor += 1;
            },
            else => {
                pending_comma = null;
                last = value;
                cursor += 1;
            },
        }
    }
    return output;
}
