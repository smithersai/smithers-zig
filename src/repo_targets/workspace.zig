//! Workspace membership snapshots and the sources read by a declared package.
const std = @import("std");
const model = @import("model.zig");
const targets = @import("../targets.zig");
const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Error = model.Error;
const Input = model.Input;
const manifest_name = "package.json";

pub const default_files = [_][]const u8{ "src/**", "bin/**", manifest_name, "{tsconfig,jsconfig,vibe.config}.json" };
pub const ignored = [_][]const u8{ "**/node_modules/**", "**/bower_components/**" };

/// The adapter reads the YAML package list and expands its ordered globs on
/// one workspace snapshot. Return paths and byte slices in the supplied arena.
/// Discovery strips leading "./" segments after an optional "!" and
/// appends "package.json" before calling manifests. A root "." selects
/// "package.json" directly. A leading "\!" escapes a literal bang, including
/// after an exclusion marker. Keep this escape intact for the glob adapter.
/// All paths remain workspace-relative.
pub const Files = struct {
    context: ?*anyopaque = null,
    workspace_patterns: *const fn (?*anyopaque, Allocator, std.Io, []const u8) Error![]const []const u8,
    manifests: *const fn (?*anyopaque, Allocator, std.Io, []const []const u8, []const []const u8) Error![]const []const u8,
    read: *const fn (?*anyopaque, Allocator, std.Io, []const u8, usize) Error![]const u8,
    exists: *const fn (?*anyopaque, std.Io, []const u8) Error!bool,
};

pub const Limits = struct {
    max_patterns: usize = 1024,
    max_members: usize = 4096,
    max_manifest_bytes: usize = 2 * 1024 * 1024,
    max_export_depth: usize = 64,
};

pub const Member = struct { directory: []const u8, name: []const u8, manifest: Json };

pub const Snapshot = struct {
    arena: std.heap.ArenaAllocator,
    members: []const Member,
    names: std.StringHashMapUnmanaged(usize),
    directories: std.StringHashMapUnmanaged(usize),
    limits: Limits,

    pub fn deinit(snapshot: *Snapshot) void {
        snapshot.arena.deinit();
        snapshot.* = undefined;
    }

    pub fn get(snapshot: *const Snapshot, cwd: []const u8) ?*const Member {
        const directory = if (std.mem.eql(u8, cwd, ".")) "" else cwd;
        const index = snapshot.directories.get(directory) orelse return null;
        return &snapshot.members[index];
    }
};

pub fn discover(allocator: Allocator, io: std.Io, files: Files, limits: Limits) Error!Snapshot {
    var memory: std.heap.ArenaAllocator = .init(allocator);
    errdefer memory.deinit();
    const arena = memory.allocator();
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const temporary = scratch.allocator();
    const patterns = try files.workspace_patterns(files.context, temporary, io, "pnpm-workspace.yaml");
    if (patterns.len == 0) return error.InvalidWorkspace;
    if (patterns.len > limits.max_patterns) return error.LimitExceeded;
    const selected = try temporary.alloc([]const u8, patterns.len);
    for (patterns, selected) |pattern, *entry| {
        if (pattern.len == 0) return error.InvalidWorkspace;
        const exclude = pattern[0] == '!';
        const body = if (exclude) pattern[1..] else pattern;
        var trimmed = if (std.mem.endsWith(u8, body, "/")) body[0 .. body.len - 1] else body;
        while (std.mem.startsWith(u8, trimmed, "./")) trimmed = trimmed[2..];
        if (std.mem.eql(u8, trimmed, ".")) {
            entry.* = if (exclude) "!" ++ manifest_name else manifest_name;
            continue;
        }
        // Validate the literal path while preserving the escape in the selector.
        const path = if (std.mem.startsWith(u8, trimmed, "\\!")) trimmed[1..] else trimmed;
        try model.checkPath(path, true);
        entry.* = try std.mem.concat(temporary, u8, &.{ if (exclude) "!" else "", trimmed, "/", manifest_name });
    }

    const paths = try files.manifests(files.context, temporary, io, selected, &ignored);
    if (paths.len > limits.max_members) return error.LimitExceeded;
    var members: std.ArrayList(Member) = .empty;
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    for (paths) |path| {
        try io.checkCancel();
        try model.checkPath(path, false);
        if (!std.mem.eql(u8, std.fs.path.basenamePosix(path), manifest_name)) return error.InvalidWorkspace;
        if ((try seen.getOrPut(temporary, path)).found_existing) continue;
        if (excluded(path)) continue;
        const dir = std.fs.path.dirnamePosix(path) orelse "";
        const bytes = try files.read(files.context, arena, io, path, limits.max_manifest_bytes);
        if (bytes.len > limits.max_manifest_bytes) return error.LimitExceeded;
        const manifest = std.json.parseFromSliceLeaky(Json, arena, bytes, .{}) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidManifest,
        };
        if (manifest != .object) return error.InvalidManifest;
        const name = manifest.object.get("name") orelse return error.InvalidManifest;
        if (name != .string or !model.validText(name.string)) return error.InvalidManifest;
        try members.append(arena, .{ .directory = try arena.dupe(u8, dir), .name = name.string, .manifest = manifest });
    }
    std.mem.sortUnstable(Member, members.items, {}, memberLess);
    var names: std.StringHashMapUnmanaged(usize) = .empty;
    var directories: std.StringHashMapUnmanaged(usize) = .empty;
    for (members.items, 0..) |member, index| {
        const name = try names.getOrPut(arena, member.name);
        if (name.found_existing) return error.DuplicateMember;
        name.value_ptr.* = index;
        try directories.put(arena, member.directory, index);
    }
    return .{ .arena = memory, .members = members.items, .names = names, .directories = directories, .limits = limits };
}

fn excluded(path: []const u8) bool {
    var segments = std.mem.splitScalar(u8, path, '/');
    while (segments.next()) |segment| {
        if (std.mem.eql(u8, segment, "node_modules") or std.mem.eql(u8, segment, "bower_components")) return true;
    }
    return false;
}

fn memberLess(_: void, left: Member, right: Member) bool {
    return targets.label.order(left.directory, right.directory) == .lt;
}

fn textLess(_: void, left: []const u8, right: []const u8) bool {
    return targets.label.order(left, right) == .lt;
}

pub const Group = struct {
    name: []const u8,
    cwd: []const u8,
    inputs: []const Input,
};

pub const Groups = struct {
    arena: std.heap.ArenaAllocator,
    groups: []const Group,

    pub fn deinit(groups: *Groups) void {
        groups.arena.deinit();
        groups.* = undefined;
    }
};

pub const Options = struct { cwd: []const u8, files: []const []const u8 = &default_files };

pub fn collect(allocator: Allocator, io: std.Io, filesystem: Files, snapshot: *const Snapshot, options: Options) Error!Groups {
    return (try reached(allocator, io, filesystem, snapshot, options)) orelse error.UnknownWorkspacePackage;
}

/// Reached packages are returned in directory order. Only the declaring
/// package's own dev dependencies start a traversal.
pub fn reached(allocator: Allocator, io: std.Io, filesystem: Files, snapshot: *const Snapshot, options: Options) Error!?Groups {
    var memory: std.heap.ArenaAllocator = .init(allocator);
    errdefer memory.deinit();
    const arena = memory.allocator();
    const cwd = try model.directory(arena, options.cwd);
    const root = snapshot.directories.get(cwd) orelse {
        memory.deinit();
        return null;
    };
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const temporary = scratch.allocator();
    const visited = try temporary.alloc(bool, snapshot.members.len);
    @memset(visited, false);
    visited[root] = true;
    var queue: std.ArrayList(usize) = .empty;
    try queue.append(temporary, root);
    var cursor: usize = 0;
    while (cursor < queue.items.len) : (cursor += 1) {
        try io.checkCancel();
        const index = queue.items[cursor];
        const member = snapshot.members[index];
        const fields = [_][]const u8{ "dependencies", "optionalDependencies", "peerDependencies", "devDependencies" };
        const checked = if (index == root) fields.len else fields.len - 1;
        for (fields[0..checked]) |field| {
            const dependencies = member.manifest.object.get(field) orelse continue;
            if (dependencies != .object) return error.InvalidManifest;
            for (dependencies.object.keys()) |name| {
                const other = snapshot.names.get(name) orelse continue;
                if (visited[other]) continue;
                visited[other] = true;
                try queue.append(temporary, other);
            }
        }
    }

    var groups: std.ArrayList(Group) = .empty;
    for (snapshot.members, visited, 0..) |member, included, index| {
        if (!included or index == root) continue;
        try groups.append(arena, try sourceGroup(arena, io, filesystem, snapshot.limits, member, options.files));
    }
    return .{ .arena = memory, .groups = groups.items };
}

fn sourceGroup(arena: Allocator, io: std.Io, fs: Files, limits: Limits, member: Member, patterns: []const []const u8) Error!Group {
    const name = try std.mem.concat(arena, u8, &.{ "sources-", member.directory });
    for (name) |*byte| if (byte.* == '/') {
        byte.* = '-';
    };
    if (!targets.label.validKey(name)) return error.InvalidWorkspace;
    var inputs: std.ArrayList(Input) = .empty;
    for (patterns) |pattern| {
        try model.checkPath(pattern, true);
        if (!(try present(arena, io, fs, member.directory, pattern))) continue;
        try inputs.append(arena, Input.fromPattern(try arena.dupe(u8, pattern)));
    }
    var exports: std.StringHashMapUnmanaged(void) = .empty;
    if (member.manifest.object.get("exports")) |value| try gatherExports(arena, &exports, value, limits.max_export_depth);
    const names = try arena.alloc([]const u8, exports.count());
    var entries = exports.keyIterator();
    for (names) |*entry| entry.* = entries.next().?.*;
    std.mem.sortUnstable([]const u8, names, {}, textLess);
    for (names) |file| {
        const candidate = if (std.mem.findScalar(u8, file, '*') != null)
            std.fs.path.dirnamePosix(file) orelse "."
        else
            file;
        if (try exists(arena, io, fs, member.directory, candidate)) {
            try inputs.append(arena, Input.fromPattern(try arena.dupe(u8, file)));
        }
    }
    return .{ .name = name, .cwd = try arena.dupe(u8, member.directory), .inputs = inputs.items };
}

fn gatherExports(arena: Allocator, paths: *std.StringHashMapUnmanaged(void), value: Json, depth: usize) Error!void {
    if (depth == 0) return error.LimitExceeded;
    switch (value) {
        .string => |candidate| {
            if (!std.mem.startsWith(u8, candidate, "./")) return;
            const file = candidate[2..];
            try model.checkPath(file, true);
            if (!std.mem.startsWith(u8, file, "src/") and !std.mem.startsWith(u8, file, "bin/") and
                !std.mem.startsWith(u8, file, "dist/") and !std.mem.eql(u8, file, manifest_name))
                try paths.put(arena, file, {});
        },
        .array => |list| for (list.items) |item| try gatherExports(arena, paths, item, depth - 1),
        .object => |record| for (record.values()) |item| try gatherExports(arena, paths, item, depth - 1),
        else => {},
    }
}

fn present(arena: Allocator, io: std.Io, fs: Files, cwd: []const u8, pattern: []const u8) Error!bool {
    if (std.mem.endsWith(u8, pattern, "/**")) {
        const prefix = pattern[0 .. pattern.len - 3];
        if (!model.hasGlob(prefix)) return exists(arena, io, fs, cwd, prefix);
    }
    if (pattern[0] == '{') {
        if (std.mem.findScalar(u8, pattern, '}')) |end| {
            const suffix = pattern[end + 1 ..];
            if (!model.hasGlob(suffix)) {
                var parts = std.mem.splitScalar(u8, pattern[1..end], ',');
                while (parts.next()) |part| {
                    const candidate = try std.mem.concat(arena, u8, &.{ part, suffix });
                    defer arena.free(candidate);
                    try model.checkPath(candidate, false);
                    if (try exists(arena, io, fs, cwd, candidate)) return true;
                }
                return false;
            }
        }
    }
    return true;
}

fn exists(arena: Allocator, io: std.Io, fs: Files, cwd: []const u8, candidate: []const u8) Error!bool {
    const path = try model.resolve(arena, cwd, candidate);
    defer arena.free(path);
    return fs.exists(fs.context, io, path);
}
