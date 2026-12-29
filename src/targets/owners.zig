//! Package-level ownership for read-only queries. File overrides and private
//! target dependencies are resolved in the originating workspace at export.
const std = @import("std");
const targets = @import("../targets.zig");
const label = @import("label.zig");
const Allocator = std.mem.Allocator;
const Text = []const u8;

pub const Snapshot = struct {
    workspaceOwners: []const Text,
    packages: []const Package,
};

const Package = struct {
    path: Text,
    owners: []const Text,
    noparent: bool,
    agentPolicy: Text,
    upstream: []const Text,
};

const Entry = struct {
    owner: Text,
    role: Text = "approve",
    reasons: []const Text,
};

fn validOwners(names: []const Text) bool {
    if (names.len > 64) return false;
    for (names, 0..) |name, i| {
        const id = if (std.mem.startsWith(u8, name, "team:")) name[5..] else name;
        if (id.len == 0 or id.len > 63 or !std.ascii.isAlphanumeric(id[0])) return false;
        for (id[1..]) |c| {
            if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '.' and c != '_') return false;
        }
        for (names[0..i]) |prior| if (std.mem.eql(u8, name, prior)) return false;
    }
    return true;
}

fn validPolicy(policy: Text) bool {
    for ([_]Text{ "auto-land", "human-approve", "deny" }) |value| {
        if (std.mem.eql(u8, value, policy)) return true;
    }
    return false;
}

pub const Index = struct {
    workspace: []const Text,
    packages: std.StringHashMapUnmanaged(*const Package) = .empty,

    /// All allocations live in the command arena. Metadata borrows the snapshot.
    pub fn init(arena: Allocator, snapshot: Snapshot, declared: []const targets.Package) !Index {
        if (!validOwners(snapshot.workspaceOwners)) return error.InvalidManifest;
        var result: Index = .{ .workspace = snapshot.workspaceOwners };
        for (snapshot.packages) |*pkg| {
            if (!label.displayable(pkg.path) or std.mem.indexOfScalar(u8, pkg.path, ':') != null) return error.InvalidManifest;
            const normalized = label.normalizePackage(arena, pkg.path) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidManifest,
            };
            if (!std.mem.eql(u8, normalized, pkg.path)) return error.InvalidManifest;
            if (!validOwners(pkg.owners) or !validPolicy(pkg.agentPolicy)) return error.InvalidManifest;
            const entry = try result.packages.getOrPut(arena, pkg.path);
            if (entry.found_existing) return error.InvalidManifest;
            entry.value_ptr.* = pkg;
        }
        for (declared) |pkg| if (!result.packages.contains(pkg.path)) return error.InvalidManifest;
        for (snapshot.packages) |pkg| {
            for (pkg.upstream, 0..) |path, i| {
                if (std.mem.eql(u8, path, pkg.path) or !result.packages.contains(path)) return error.InvalidManifest;
                if (i > 0 and label.order(pkg.upstream[i - 1], path) != .lt) return error.InvalidManifest;
            }
        }
        return result;
    }

    fn less(_: void, left: Entry, right: Entry) bool {
        return label.order(left.owner, right.owner) == .lt;
    }

    fn nearer(_: void, left: *const Package, right: *const Package) bool {
        return left.path.len > right.path.len;
    }

    fn resolve(self: Index, arena: Allocator, path: Text) ![]Entry {
        // Scan the declared packages once. Hashing every possible path prefix
        // repeatedly would make deep, sparsely declared paths quadratic.
        var chain: std.ArrayList(*const Package) = .empty;
        var packages = self.packages.valueIterator();
        while (packages.next()) |value| {
            const pkg = value.*;
            if (!std.mem.startsWith(u8, path, pkg.path)) continue;
            if (pkg.path.len != 0 and pkg.path.len < path.len and path[pkg.path.len] != '/') continue;
            try chain.append(arena, pkg);
        }
        std.mem.sortUnstable(*const Package, chain.items, {}, nearer);
        var reasons: std.StringHashMapUnmanaged(std.ArrayList(Text)) = .empty;
        for (chain.items) |pkg| {
            const reason = if (pkg.path.len == path.len) "direct" else try std.mem.concat(arena, u8, &.{ "inherited from //", pkg.path });
            for (pkg.owners) |owner| {
                const item = try reasons.getOrPut(arena, owner);
                if (!item.found_existing) item.value_ptr.* = .empty;
                try item.value_ptr.append(arena, reason);
            }
            if (pkg.noparent) break;
        }
        const entries = try arena.alloc(Entry, if (reasons.count() == 0) self.workspace.len else reasons.count());
        if (reasons.count() == 0) {
            for (entries, self.workspace) |*item, name| item.* = .{ .owner = name, .reasons = &.{"workspace"} };
        } else {
            var iter = reasons.iterator();
            for (entries) |*item| {
                const pair = iter.next().?;
                item.* = .{ .owner = pair.key_ptr.*, .reasons = pair.value_ptr.items };
            }
        }
        std.mem.sortUnstable(Entry, entries, {}, less);
        return entries;
    }

    pub fn write(self: Index, arena: Allocator, out: *std.Io.Writer, path: Text, expression: Text, json: bool) !void {
        const pkg = self.packages.get(path) orelse return error.InvalidManifest;
        const entries = try self.resolve(arena, path);
        if (json) {
            const upstream = try arena.alloc(Text, pkg.upstream.len);
            for (upstream, pkg.upstream) |*name, dep| name.* = try std.mem.concat(arena, u8, &.{ "//", dep });
            const name = try std.mem.concat(arena, u8, &.{ "//", path });
            try std.json.Stringify.value(.{
                .query = expression,
                .package = name,
                .owners = entries,
                .agentPolicy = pkg.agentPolicy,
                .upstream = upstream,
            }, .{}, out);
            return out.writeByte('\n');
        }
        try out.print("//{s} agents: {s}\n", .{ path, pkg.agentPolicy });
        if (entries.len == 0) try out.writeAll("  no owners\n");
        for (entries) |entry| {
            try out.print("  {s:<24}  {s}  ", .{ entry.owner, entry.role });
            for (entry.reasons, 0..) |reason, i| {
                if (i != 0) try out.writeAll(", ");
                try out.writeAll(reason);
            }
            try out.writeByte('\n');
        }
        if (pkg.upstream.len > 0) {
            try out.writeAll("depends on");
            for (pkg.upstream) |dep| try out.print(" //{s}", .{dep});
            try out.writeByte('\n');
        }
    }
};
