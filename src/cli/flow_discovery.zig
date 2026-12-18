//! Metadata-only discovery under a caller-selected local flow root.
const std = @import("std");
const smithers = @import("smithers");

pub const project_directory = ".smithers/flows";

pub fn isReserved(name: []const u8) bool {
    return std.mem.startsWith(u8, name, "system/");
}

pub const FlowDiscovery = struct {
    filesystem: smithers.platform_node.LocalFileSystem,
    ceiling: smithers.capability.CapabilitySet,
    local: smithers.registry.LocalDiscovery,
    projector: smithers.registry.markdown.Projector,
    walker: smithers.registry.discovery.Walker,
    registry: smithers.registry.Registry,
    listing: smithers.control.flow_list.Local,

    pub fn init(discovery: *FlowDiscovery, allocator: std.mem.Allocator, io: std.Io, path: []const u8) !void {
        const digest: smithers.crypto.Digest = .standard;
        discovery.filesystem = try smithers.platform_node.LocalFileSystem.init(allocator, io, path, .{ .max_file_bytes = smithers.registry.max_entry_bytes });
        errdefer discovery.filesystem.deinit();
        const root = discovery.filesystem.rootPath();
        const pattern = try std.mem.concat(allocator, u8, &.{ root, if (root.len == 1) "**" else "/**" });
        defer allocator.free(pattern);
        discovery.ceiling = try smithers.capability.CapabilitySet.fromPatterns(allocator, &.{
            try smithers.capability.CapabilityPattern.init(.@"fs:read", root),
            try smithers.capability.CapabilityPattern.init(.@"fs:read", pattern),
        });
        errdefer discovery.ceiling.deinit();
        discovery.local = .{
            .filesystem = &discovery.filesystem,
            .ceiling = &discovery.ceiling,
            .grants = .{ .context = null, .check = authorizeRead },
        };
        discovery.projector = .{ .frontmatter = smithers.registry.markdown.local_frontmatter };
        discovery.walker = .{ .files = discovery.local.service(), .projector = discovery.projector.service(), .digest = digest };
        discovery.registry = try smithers.registry.Registry.init(allocator, io, digest, discovery.walker.service(), discovery.local.bodyReader(), &.{.{
            .name = "project",
            .root = root,
            .confinement_root = root,
        }});
        discovery.listing = .{ .registry = &discovery.registry };
    }

    pub fn deinit(discovery: *FlowDiscovery) void {
        discovery.registry.deinit();
        discovery.ceiling.deinit();
        discovery.filesystem.deinit();
        discovery.* = undefined;
    }

    pub fn source(discovery: *const FlowDiscovery) smithers.control.flow_list.Source {
        return discovery.listing.source();
    }
};

fn authorizeRead(_: ?*anyopaque, _: std.mem.Allocator, io: std.Io, request: smithers.capability.Capability, _: std.json.Value) smithers.kernel.HostError!void {
    try io.checkCancel();
    if (request.action != .@"fs:read") return error.PermissionDenied;
}
