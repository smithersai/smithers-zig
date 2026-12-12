//! Detached Pack configuration for an immutable registry snapshot.
const std = @import("std");
const pack = @import("pack.zig");
const registry = @import("../registry.zig");

const Allocator = std.mem.Allocator;

pub const Config = struct {
    installed: []const pack.Config,
    runtime_version: []const u8,
    /// A common trusted absolute root. Source bodies retain their own roots.
    lockfile_root: ?[]const u8 = null,
};

pub const Owned = struct {
    arena: std.heap.ArenaAllocator,
    config: Config,

    pub fn init(allocator: Allocator, input: Config) registry.RegistryFailure!Owned {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const owned = arena.allocator();
        const copies = try owned.alloc(pack.Config, input.installed.len);
        var seen: std.AutoHashMapUnmanaged(*const pack.Installed, *const pack.Installed) = .empty;
        defer seen.deinit(allocator);
        for (input.installed, copies) |item, *copy| {
            const slot = try seen.getOrPut(allocator, item.pack);
            if (!slot.found_existing) {
                const detached = try owned.create(pack.Installed);
                detached.* = try duplicatePack(owned, item.pack.*);
                slot.value_ptr.* = detached;
            }
            copy.* = .{ .pack = slot.value_ptr.*, .access = item.access };
        }
        const root = if (input.lockfile_root) |value| blk: {
            const locator = try registry.discovery.lockfileLocator(allocator, value, value);
            defer allocator.free(locator);
            break :blk try owned.dupe(u8, value);
        } else null;
        return .{ .arena = arena, .config = .{
            .installed = copies,
            .runtime_version = try owned.dupe(u8, input.runtime_version),
            .lockfile_root = root,
        } };
    }

    pub fn deinit(self: *Owned) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

fn duplicatePack(owned: Allocator, input: pack.Installed) Allocator.Error!pack.Installed {
    const warnings = try owned.alloc(registry.Warning, input.warnings.len);
    for (input.warnings, warnings) |notice, *copy| copy.* = try duplicateWarning(owned, notice);
    return .{
        .manifest = .{
            .name = try owned.dupe(u8, input.manifest.name),
            .version = try owned.dupe(u8, input.manifest.version),
            .flows = try duplicatePaths(owned, input.manifest.flows),
            .skills = if (input.manifest.skills) |skills| try duplicatePaths(owned, skills) else null,
            .requires = if (input.manifest.requires) |requires| .{ .smithers = try owned.dupe(u8, requires.smithers) } else null,
        },
        .dir = try owned.dupe(u8, input.dir),
        .origin = input.origin,
        .warnings = warnings,
    };
}

fn duplicatePaths(owned: Allocator, input: []const []const u8) Allocator.Error![]const []const u8 {
    const paths = try owned.alloc([]const u8, input.len);
    for (input, paths) |path, *copy| copy.* = try owned.dupe(u8, path);
    return paths;
}

pub fn duplicateWarning(owned: Allocator, notice: registry.Warning) Allocator.Error!registry.Warning {
    return .{
        .code = notice.code,
        .path = try owned.dupe(u8, notice.path),
        .name = if (notice.name) |name| try owned.dupe(u8, name) else null,
        .message = try owned.dupe(u8, notice.message),
    };
}
