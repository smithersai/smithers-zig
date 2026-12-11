//! System IANA timezone lookup through a caller-pinned zoneinfo directory.
const std = @import("std");
const builtin = @import("builtin");
const common = @import("common.zig");
const timezone = @import("timezone.zig");
const tzif = @import("timezone_tzif.zig");
const LeafOpener = @import("../platform_node/filesystem.zig").LeafOpener;

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const Error = common.Error;
const max_name_bytes = 255;
const max_path_bytes = 1024;
const max_components = 16;
const max_aliases = 16;
const max_scan_entries = 4096;
const supported = builtin.os.tag == .linux or builtin.os.tag == .macos;

pub const Options = struct {
    max_file_bytes: usize = 128 * 1024,
    max_cached_zones: usize = 1024,
    max_cached_transitions: usize = 262_144,
    leaf_opener: LeafOpener = .native,
};

/// The caller owns the root handle and keeps it open during lookups. Parsed
/// zones borrow this service and remain stable until deinit.
pub const System = struct {
    allocator: Allocator,
    root: Dir,
    options: Options = .{},
    mutex: Io.Mutex = .init,
    entries: std.StringHashMapUnmanaged(*tzif.Data) = .empty,
    cached_transitions: usize = 0,

    pub fn resolver(system: *System) timezone.Resolver {
        return .{ .context = system, .lookup = lookup };
    }

    /// Call once all borrowed zones and lookups have been released.
    pub fn deinit(system: *System) void {
        var iterator = system.entries.iterator();
        while (iterator.next()) |entry| {
            system.allocator.free(entry.key_ptr.*);
            entry.value_ptr.*.deinit();
            system.allocator.destroy(entry.value_ptr.*);
        }
        system.entries.deinit(system.allocator);
        system.* = undefined;
    }

    fn lookup(context: ?*anyopaque, io: Io, name: []const u8) Error!?timezone.Zone {
        const system: *System = @ptrCast(@alignCast(context orelse return error.InvalidCron));
        if (comptime !supported) return error.InvalidCron;
        try io.checkCancel();
        try validateName(name);
        try system.mutex.lock(io);
        defer system.mutex.unlock(io);

        if (system.entries.get(name)) |cached| return cached.zone();
        if (system.entries.count() >= system.options.max_cached_zones) return error.InvalidCron;
        if (system.options.max_file_bytes == 0 or system.options.max_file_bytes > tzif.max_file_bytes)
            return error.InvalidCron;

        const allocator = system.allocator;
        const bytes = (try system.read(io, name)) orelse return null;
        defer allocator.free(bytes);
        const parsed = try allocator.create(tzif.Data);
        errdefer allocator.destroy(parsed);
        parsed.* = try tzif.Data.parse(allocator, bytes);
        errdefer parsed.deinit();
        if (parsed.transitions.len > system.options.max_cached_transitions -| system.cached_transitions)
            return error.InvalidCron;
        try io.checkCancel();
        const owned_key = try allocator.dupe(u8, name);
        errdefer allocator.free(owned_key);
        try system.entries.put(allocator, owned_key, parsed);
        system.cached_transitions += parsed.transitions.len;
        return parsed.zone();
    }

    fn read(system: *System, io: Io, name: []const u8) Error!?[]u8 {
        var path: [max_path_bytes]u8 = undefined;
        @memcpy(path[0..name.len], name);
        var length = name.len;
        var links: usize = 0;
        restart: while (true) {
            var current = system.root;
            var directory_owned = false;
            defer if (directory_owned) current.close(io);
            var cursor: usize = 0;
            var components: usize = 0;
            const pending = path[0..length];
            while (cursor < length) {
                try io.checkCancel();
                if (components == max_components) return error.InvalidCron;
                components += 1;
                const end = std.mem.indexOfScalarPos(u8, pending, cursor, '/') orelse length;
                const requested = pending[cursor..end];
                var matched: [max_name_bytes]u8 = undefined;
                const result = (try component(io, current, requested, &matched)) orelse return null;
                if (result.stat.kind == .sym_link) {
                    if (links == max_aliases) return error.InvalidCron;
                    links += 1;
                    var link: [max_path_bytes]u8 = undefined;
                    const link_len = current.readLink(io, result.name, &link) catch |err| return classify(err);
                    var rewritten: [max_path_bytes]u8 = undefined;
                    length = try alias(pending[0..cursor], link[0..link_len], pending[end..], &rewritten);
                    @memcpy(path[0..length], rewritten[0..length]);
                    continue :restart;
                }
                if (end == length) return try system.readRegular(io, current, result);
                if (result.stat.kind != .directory) return error.InvalidCron;
                const child = current.openDir(io, result.name, .{ .follow_symlinks = false }) catch |err| return classify(err);
                if (directory_owned) current.close(io);
                current = child;
                directory_owned = true;
                cursor = end + 1;
            }
            return error.InvalidCron;
        }
    }

    fn readRegular(system: *System, io: Io, folder: Dir, entry: Component) Error![]u8 {
        const stat = entry.stat;
        if (stat.kind != .file or stat.size > system.options.max_file_bytes) return error.InvalidCron;
        const opener = system.options.leaf_opener;
        const file = opener.open(opener.context, io, folder, entry.name, .read) catch |err| return classify(err);
        defer file.close(io);
        const pinned = file.stat(io) catch |err| return classify(err);
        if (!sameFile(stat, pinned)) return error.InvalidCron;
        const bytes = try system.allocator.alloc(u8, @intCast(stat.size));
        errdefer system.allocator.free(bytes);
        const count = file.readPositionalAll(io, bytes, 0) catch |err| return classify(err);
        if (count != bytes.len) return error.InvalidCron;
        const after_read = file.stat(io) catch |err| return classify(err);
        if (!sameFile(pinned, after_read)) return error.InvalidCron;
        try io.checkCancel();
        return bytes;
    }
};

const Component = struct { name: []const u8, stat: Io.File.Stat };

fn component(io: Io, directory: Dir, name: []const u8, buffer: *[max_name_bytes]u8) Error!?Component {
    const stat = directory.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return caseInsensitive(io, directory, name, buffer),
        else => return classify(err),
    };
    return .{ .name = name, .stat = stat };
}

fn caseInsensitive(io: Io, directory: Dir, name: []const u8, buffer: *[max_name_bytes]u8) Error!?Component {
    const iterable = directory.openDir(io, ".", .{ .iterate = true, .follow_symlinks = false }) catch |err| return classify(err);
    defer iterable.close(io);
    var entries = iterable.iterate();
    var found: ?[]const u8 = null;
    for (0..max_scan_entries) |_| {
        const entry = (entries.next(io) catch |err| return classify(err)) orelse {
            const matching = found orelse return null;
            const stat = directory.statFile(io, matching, .{ .follow_symlinks = false }) catch |err| return classify(err);
            return .{ .name = matching, .stat = stat };
        };
        if (!std.ascii.eqlIgnoreCase(entry.name, name)) continue;
        if (found != null) return error.InvalidCron;
        @memcpy(buffer[0..entry.name.len], entry.name);
        found = buffer[0..entry.name.len];
    }
    return error.InvalidCron;
}

fn validateName(name: []const u8) Error!void {
    if (name.len == 0 or name.len > max_name_bytes) return error.InvalidCron;
    var parts = std.mem.splitScalar(u8, name, '/');
    var count: usize = 0;
    while (parts.next()) |part| {
        if (count == max_components or !validPart(part)) return error.InvalidCron;
        count += 1;
    }
}

fn validPart(part: []const u8) bool {
    if (part.len == 0 or part.len > max_name_bytes or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, ".."))
        return false;
    for (part) |char| {
        if (!std.ascii.isAlphanumeric(char) and char != '_' and char != '-' and char != '+' and char != '.')
            return false;
    }
    return true;
}

fn alias(prefix: []const u8, target: []const u8, suffix: []const u8, output: *[max_path_bytes]u8) Error!usize {
    if (target.len == 0 or target[0] == '/') return error.InvalidCron;
    var normalized: std.Io.Writer = .fixed(output);
    try aliasParts(&normalized, prefix, false);
    try aliasParts(&normalized, target, true);
    try aliasParts(&normalized, suffix, false);
    if (normalized.end == 0) return error.InvalidCron;
    return normalized.end;
}

fn aliasParts(output: *std.Io.Writer, path: []const u8, allow_parents: bool) Error!void {
    var parts = std.mem.splitScalar(u8, path, '/');
    while (parts.next()) |part| {
        if (part.len == 0) continue;
        if (allow_parents) {
            if (std.mem.eql(u8, part, ".")) continue;
            if (std.mem.eql(u8, part, "..")) {
                if (output.end == 0) return error.InvalidCron;
                output.end = std.mem.lastIndexOfScalar(u8, output.buffered(), '/') orelse 0;
                continue;
            }
        }
        if (!validPart(part)) return error.InvalidCron;
        if (output.end != 0) output.writeByte('/') catch return error.InvalidCron;
        output.writeAll(part) catch return error.InvalidCron;
    }
}

fn sameFile(before: Io.File.Stat, after: Io.File.Stat) bool {
    return after.kind == .file and before.inode == after.inode and before.size == after.size and
        before.mtime.nanoseconds == after.mtime.nanoseconds and before.ctime.nanoseconds == after.ctime.nanoseconds;
}

fn classify(err: anyerror) Error {
    return switch (err) {
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidCron,
    };
}
