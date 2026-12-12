//! Bounds and precedence for metadata-only flow discovery over an injected filesystem.
const std = @import("std");
const registry = @import("../registry.zig");
const crypto = @import("../crypto.zig");
const text = @import("../capability/resource.zig");

const Allocator = std.mem.Allocator;
const Error = registry.DiscoveryError;
const max_depth = 32;
const max_entries = 32768;
const metadata_limit = 64 * 1024;
const entry_precedence = [_][]const u8{ "flow.zig", "flow.ts", "flow.vibe", "flow.mdx", "SKILL.md" };

pub const NodeKind = enum { directory, file, outside_root, other };
pub const Node = struct {
    name: []const u8,
    kind: NodeKind,
    size: u64 = 0,
    identity: ?u128 = null,
};

pub const Directory = struct {
    context: ?*anyopaque,
    /// Canonical path of this pinned directory, checked against the configured source boundary.
    path: []const u8,
    identity: ?u128,
    /// List results and reads borrow the caller's discovery arena.
    list: *const fn (?*anyopaque, Allocator, std.Io, usize) Error![]const Node,
    child: *const fn (?*anyopaque, Allocator, std.Io, []const u8) Error!Directory,
    read: *const fn (?*anyopaque, Allocator, std.Io, []const u8, usize) Error![]const u8,
    close: *const fn (?*anyopaque, std.Io) void,
};

pub const FileSystem = struct {
    context: ?*anyopaque,
    open: *const fn (?*anyopaque, Allocator, std.Io, registry.Source) Error!Directory,
    measure_lockfiles: ?registry.MeasureLockfiles = null,
};

pub const Entry = struct {
    filename: []const u8,
    path: []const u8,
    directory: []const u8,
    root: []const u8,
    path_name: ?[]const u8,
    // Raw bytes are used to measure execution identity. Projection may inspect
    // the bounded prefix without reading other files or importing a module.
    metadata: []const u8,
    content_digest: [64]u8,
    source: registry.Source,
};

pub const Projection = struct {
    descriptor: ?std.json.Value = null,
    warnings: []const registry.Warning = &.{},
};

pub const Projector = struct {
    context: ?*anyopaque,
    /// Receives only bounded metadata. May supply a typed warning for rejected entries.
    project: *const fn (?*anyopaque, Allocator, std.Io, Entry) Error!Projection,
};

pub const Walker = struct {
    files: FileSystem,
    projector: Projector,
    digest: crypto.Digest,

    pub fn service(walker: *Walker) registry.Discovery {
        return .{ .context = walker, .scan = scan };
    }

    fn scan(context: ?*anyopaque, allocator: Allocator, io: std.Io, source: registry.Source) Error!registry.SourceScan {
        const walker: *Walker = @ptrCast(@alignCast(context.?));
        var state: State = .{ .allocator = allocator, .io = io, .walker = walker, .source = source };
        const root = try walker.files.open(walker.files.context, allocator, io, source);
        defer root.close(root.context, io);
        if (!validPath(root.path)) return error.InvalidRoot;
        state.root = root.path;
        if (source.lockfile_root) |directory| {
            const locator = try lockfileLocator(allocator, source.root, directory);
            if (!std.mem.eql(u8, source.root, root.path)) return error.InvalidRoot;
            const measure = walker.files.measure_lockfiles orelse return error.ReadFailed;
            const digest = measure(walker.files.context, allocator, io, directory, walker.digest) catch |err| switch (err) {
                error.OutOfMemory, error.Canceled => |host| return host,
                else => return error.ReadFailed,
            };
            var identity: std.json.ObjectMap = .empty;
            try identity.put(allocator, "root", .{ .string = locator });
            try identity.put(allocator, "digest", .{ .string = try allocator.dupe(u8, &digest) });
            state.lockfiles = .{ .object = identity };
        }
        if (root.identity) |id| try state.visited.put(allocator, id, {});
        defer state.visited.deinit(allocator);
        try state.walk(root, "", 0, true);
        std.mem.sortUnstable(Found, state.entries.items, {}, foundLessThan);
        std.mem.sortUnstable(registry.Warning, state.warnings.items, {}, warningLessThan);
        const entries = try allocator.alloc(std.json.Value, state.entries.items.len);
        for (state.entries.items, entries) |found, *value| value.* = found.value;
        return .{ .entries = entries, .warnings = state.warnings.items };
    }
};

const Found = struct { path: []const u8, value: std.json.Value };

const State = struct {
    allocator: Allocator,
    io: std.Io,
    walker: *const Walker,
    source: registry.Source,
    root: []const u8 = "",
    lockfiles: ?std.json.Value = null,
    examined: usize = 0,
    visited: std.AutoHashMapUnmanaged(u128, void) = .empty,
    entries: std.ArrayList(Found) = .empty,
    warnings: std.ArrayList(registry.Warning) = .empty,

    fn walk(state: *State, dir: Directory, relative: []const u8, depth: usize, root: bool) Error!void {
        if (depth > max_depth) return state.warn(.max_depth_exceeded, dir.path, "Directory exceeds the maximum discovery depth");
        const available = max_entries - state.examined;
        const children = dir.list(dir.context, state.allocator, state.io, available) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => return err,
            else => {
                if (root) return error.ReadFailed;
                return state.warn(.unreadable, dir.path, "Could not read discovery directory");
            },
        };
        if (children.len > available) return error.ReadFailed;
        state.examined += children.len;
        const ordered = try state.allocator.dupe(Node, children);
        defer state.allocator.free(ordered);
        for (ordered) |child| if (!validName(child.name)) return error.ReadFailed;
        std.mem.sortUnstable(Node, ordered, {}, nodeLessThan);
        if (ordered.len > 1) {
            for (ordered[0 .. ordered.len - 1], ordered[1..]) |left, right| {
                if (std.mem.eql(u8, left.name, right.name)) return error.ReadFailed;
            }
        }

        var selected: ?Node = null;
        var candidates: usize = 0;
        for (entry_precedence) |name| {
            if (state.source.skills_only and !std.mem.eql(u8, name, "SKILL.md")) continue;
            for (ordered) |child| {
                if (!std.mem.eql(u8, child.name, name)) continue;
                if (child.kind == .outside_root) {
                    if (selected == null) {
                        const path = try join(state.allocator, dir.path, child.name);
                        try state.warn(.outside_root, path, "Entry source could not be confined");
                        break;
                    }
                    continue;
                }
                if (child.kind != .file) continue;
                if (selected == null) selected = child;
                candidates += 1;
            }
            if (selected == null) {
                for (ordered) |child| {
                    if (child.kind == .outside_root and std.mem.eql(u8, child.name, name)) break;
                } else continue;
                break;
            }
        }
        if (selected) |chosen| {
            if (candidates > 1) try state.warn(.multiple_entry_files, dir.path, "Several entry files exist; using the first by precedence");
            try state.project(dir, relative, chosen);
        }

        for (ordered) |child| {
            if (child.kind == .outside_root) {
                if (isEntry(child.name)) continue;
                const path = try join(state.allocator, dir.path, child.name);
                try state.warn(.outside_root, path, "Entry could not be confined");
                continue;
            }
            if (child.kind != .directory or std.mem.startsWith(u8, child.name, ".") or
                std.mem.eql(u8, child.name, "node_modules") or
                (root and state.source.naming == .path and reservedRoot(child.name))) continue;
            const opened = dir.child(dir.context, state.allocator, state.io, child.name) catch |err| switch (err) {
                error.OutOfMemory, error.Canceled => return err,
                else => {
                    const path = try join(state.allocator, dir.path, child.name);
                    try state.warn(.unreadable, path, "Could not open discovery directory");
                    continue;
                },
            };
            defer opened.close(opened.context, state.io);
            const ancestor = try join(state.allocator, dir.path, child.name);
            if (!std.mem.eql(u8, opened.path, ancestor)) {
                try state.warn(.outside_root, ancestor, "Directory identity changed or left the source root");
                continue;
            }
            if (opened.identity) |identity| {
                const slot = try state.visited.getOrPut(state.allocator, identity);
                if (slot.found_existing) {
                    try state.warn(.symlink_cycle, opened.path, "The directory was already visited");
                    continue;
                }
                slot.value_ptr.* = {};
            }
            const name = try join(state.allocator, relative, child.name);
            try state.walk(opened, name, depth + 1, false);
        }
    }

    fn project(state: *State, dir: Directory, relative: []const u8, file: Node) Error!void {
        const path = try join(state.allocator, dir.path, file.name);
        if (relative.len == 0 and state.source.naming == .path)
            return state.warn(.root_level_entry, path, "Path-named sources cannot have a root-level entry");
        if (file.size > registry.max_entry_bytes)
            return state.warn(.entry_too_large, path, "Entry exceeds the discovery source limit");
        const raw = dir.read(dir.context, state.allocator, state.io, file.name, registry.max_entry_bytes + 1) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => return err,
            error.LimitExceeded => return state.warn(.entry_too_large, path, "Entry exceeds the discovery source limit"),
            else => return state.warn(.unreadable, path, "Could not read discovery metadata"),
        };
        if (raw.len > registry.max_entry_bytes)
            return state.warn(.entry_too_large, path, "Entry exceeds the discovery source limit");
        const digest = state.walker.digest.digest(raw) catch return error.Unknown;
        const projected = try state.walker.projector.project(state.walker.projector.context, state.allocator, state.io, .{
            .filename = file.name,
            .path = path,
            .directory = dir.path,
            .root = state.root,
            .path_name = if (relative.len == 0) null else relative,
            .metadata = raw[0..@min(metadata_limit, raw.len)],
            .content_digest = digest,
            .source = state.source,
        });
        if (projected.warnings.len > max_entries - state.warnings.items.len) return error.ReadFailed;
        try state.warnings.appendSlice(state.allocator, projected.warnings);
        if (projected.descriptor) |value| {
            const body = registry.descriptor.field(value, "body") orelse return error.ReadFailed;
            const measured = registry.descriptor.requiredString(body, "contentDigest") catch return error.ReadFailed;
            const located = registry.descriptor.requiredString(body, "path") catch return error.ReadFailed;
            if (!std.mem.eql(u8, measured, &digest) or !std.mem.eql(u8, located, path)) return error.ReadFailed;
            var entry = value;
            if (state.lockfiles) |identity| {
                entry.object = try value.object.clone(state.allocator);
                try entry.object.put(state.allocator, "lockfiles", identity);
            }
            try state.entries.append(state.allocator, .{ .path = path, .value = entry });
        }
    }

    fn warn(state: *State, code: registry.WarningCode, path: []const u8, message: []const u8) Error!void {
        if (state.warnings.items.len >= max_entries) return error.ReadFailed;
        try state.warnings.append(state.allocator, .{ .code = code, .path = try state.allocator.dupe(u8, path), .message = message });
    }
};

fn join(allocator: Allocator, dir: []const u8, name: []const u8) Allocator.Error![]const u8 {
    const separator = if (dir.len == 0 or std.mem.endsWith(u8, dir, "/")) "" else "/";
    return std.mem.concat(allocator, u8, &.{ dir, separator, name });
}

fn reservedRoot(name: []const u8) bool {
    return std.mem.eql(u8, name, "channels") or std.mem.eql(u8, name, "connections");
}

fn isEntry(name: []const u8) bool {
    for (entry_precedence) |entry| if (std.mem.eql(u8, name, entry)) return true;
    return false;
}

/// The locator is a recorded identity field. It is never used to open a path.
pub fn lockfileLocator(allocator: Allocator, source: []const u8, lockfile_root: []const u8) Error![]u8 {
    if (!canonicalAbsolute(source) or !canonicalAbsolute(lockfile_root)) return error.InvalidRoot;
    return std.fs.path.relativeAllocPosix(allocator, "/", source, lockfile_root);
}

fn canonicalAbsolute(path: []const u8) bool {
    if (!validPath(path)) return false;
    if (path.len == 1) return true;
    var components = std.mem.splitScalar(u8, path[1..], '/');
    while (components.next()) |component| {
        if (component.len == 0 or std.mem.eql(u8, component, ".") or std.mem.eql(u8, component, "..")) return false;
    }
    return true;
}

fn validPath(path: []const u8) bool {
    return std.mem.startsWith(u8, path, "/") and std.unicode.utf8ValidateSlice(path) and std.mem.findScalar(u8, path, 0) == null;
}

fn validName(name: []const u8) bool {
    return name.len != 0 and name.len <= 4096 and std.unicode.utf8ValidateSlice(name) and
        std.mem.findAny(u8, name, "/\x00") == null and
        !std.mem.eql(u8, name, ".") and !std.mem.eql(u8, name, "..");
}

fn nodeLessThan(_: void, left: Node, right: Node) bool {
    return text.utf16Order(left.name, right.name) == .lt;
}

fn foundLessThan(_: void, left: Found, right: Found) bool {
    return text.utf16Order(left.path, right.path) == .lt;
}

fn warningLessThan(_: void, left: registry.Warning, right: registry.Warning) bool {
    const by_path = std.mem.order(u8, left.path, right.path);
    if (by_path != .eq) return by_path == .lt;
    const by_code = std.mem.order(u8, @tagName(left.code), @tagName(right.code));
    if (by_code != .eq) return by_code == .lt;
    return std.mem.order(u8, left.message, right.message) == .lt;
}

test "discovery prefers native Zig and bounds reads inside the configured source" {
    const Fixture = struct {
        read_calls: usize = 0,
        projector_calls: usize = 0,

        fn fs(context: ?*anyopaque, _: Allocator, _: std.Io, _: registry.Source) Error!Directory {
            return .{ .context = context, .path = "/root", .identity = 1, .list = rootList, .child = child, .read = read, .close = close };
        }

        fn rootList(_: ?*anyopaque, _: Allocator, _: std.Io, _: usize) Error![]const Node {
            return &.{
                .{ .name = "work", .kind = .directory, .identity = 2 },
                .{ .name = "loop", .kind = .directory, .identity = 1 },
                .{ .name = "channels", .kind = .directory, .identity = 4 },
                .{ .name = "flow.mdx", .kind = .file },
                .{ .name = "escaped", .kind = .outside_root },
            };
        }

        fn leaves(_: ?*anyopaque, _: Allocator, _: std.Io, _: usize) Error![]const Node {
            return &.{
                .{ .name = "flow.ts", .kind = .file },
                .{ .name = "flow.zig", .kind = .file },
                .{ .name = "SKILL.md", .kind = .file },
            };
        }

        fn child(context: ?*anyopaque, allocator: Allocator, _: std.Io, name: []const u8) Error!Directory {
            const identity: u128 = if (std.mem.eql(u8, name, "loop")) 1 else if (std.mem.eql(u8, name, "work")) 2 else return error.Unknown;
            return .{ .context = context, .path = try join(allocator, "/root", name), .identity = identity, .list = leaves, .child = child, .read = read, .close = close };
        }

        fn read(context: ?*anyopaque, _: Allocator, _: std.Io, name: []const u8, limit: usize) Error![]const u8 {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            if (!std.mem.eql(u8, name, "flow.zig") or limit != registry.max_entry_bytes + 1) return error.Unknown;
            fixture.read_calls += 1;
            return "synthetic Zig source";
        }

        fn close(_: ?*anyopaque, _: std.Io) void {}

        fn project(context: ?*anyopaque, allocator: Allocator, _: std.Io, entry: Entry) Error!Projection {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            if (!std.mem.eql(u8, entry.path_name.?, "work") or
                !std.mem.eql(u8, entry.metadata, "synthetic Zig source")) return error.Unknown;
            fixture.projector_calls += 1;
            const wire = try std.fmt.allocPrint(allocator, "{{\"body\":{{\"path\":\"{s}\",\"contentDigest\":\"{s}\"}}}}", .{
                entry.path, &entry.content_digest,
            });
            const value = std.json.parseFromSliceLeaky(std.json.Value, allocator, wire, .{}) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.Unknown,
            };
            return .{ .descriptor = value };
        }
    };

    const allocator = std.testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    var fixture: Fixture = .{};
    var walker: Walker = .{
        .files = .{ .context = &fixture, .open = Fixture.fs },
        .projector = .{ .context = &fixture, .project = Fixture.project },
        .digest = .standard,
    };
    const service = walker.service();
    const scan = try service.scan(service.context, arena.allocator(), std.testing.io, .{ .name = "project", .root = "/root" });
    try std.testing.expectEqual(@as(usize, 1), fixture.read_calls);
    try std.testing.expectEqual(@as(usize, 1), fixture.projector_calls);
    try std.testing.expectEqual(@as(usize, 1), scan.entries.len);
    try std.testing.expectEqual(@as(usize, 4), scan.warnings.len);
    try std.testing.expectEqual(registry.WarningCode.outside_root, scan.warnings[0].code);
    try std.testing.expectEqual(registry.WarningCode.root_level_entry, scan.warnings[1].code);
    try std.testing.expectEqual(registry.WarningCode.symlink_cycle, scan.warnings[2].code);
    try std.testing.expectEqual(registry.WarningCode.multiple_entry_files, scan.warnings[3].code);
}
