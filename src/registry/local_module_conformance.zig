const std = @import("std");
const builtin = @import("builtin");
const cap = @import("../capability.zig");
const kernel = @import("../kernel.zig");
const native = @import("../platform_node.zig");
const filesystem = @import("../platform_node/filesystem.zig");
const registry = @import("../registry.zig");
const closure = @import("module_closure.zig");
const scanner = @import("module_scan.zig");
const local = @import("local.zig");
const attached = @import("local_module.zig");
const scoped = @import("module_projector_files.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;
const module_source = "import './helper.js'; export default Flow.make('Tag', { description: 'Static module', capabilities: [] });";
const helper_source = "export const example = 1;";
const markdown = "---\n{\"description\":\"Fallback prompt\",\"capabilities\":[]}\n---\nPrompt body.";

const Fixture = struct {
    tmp: std.testing.TmpDir,
    fs: native.LocalFileSystem,
    ceiling: cap.CapabilitySet,
    source: registry.Source,
    authority: Authority = .{},
    inspect: scanner.Scanner = .{},
    scope: scoped.Scope = undefined,
    config: local.LocalDiscovery.StaticModules = undefined,
    discovery: local.LocalDiscovery = undefined,
    module: attached.ModuleProjector = undefined,
    projector: registry.markdown.Projector = undefined,
    walker: registry.discovery.Walker = undefined,

    const Authority = struct {
        deny_task: bool = false,
        deny_after_probe: bool = false,
        revoke_helper_when_scanned: bool = false,
        helper_revoked: bool = false,
        module_grants: usize = 0,
        blocked_grants: usize = 0,
        blocked_dir_opens: usize = 0,
        module_opens: usize = 0,
        analysis_calls: usize = 0,
    };

    fn init() !Fixture {
        if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
        var tmp = std.testing.tmpDir(.{});
        errdefer tmp.cleanup();
        try tmp.dir.createDirPath(io, "flows/task");
        try tmp.dir.createDirPath(io, "flows/blocked");
        try tmp.dir.createDirPath(io, "flows/notes");
        try tmp.dir.writeFile(io, .{ .sub_path = "flows/task/flow.ts", .data = module_source });
        try tmp.dir.writeFile(io, .{ .sub_path = "flows/task/helper.ts", .data = helper_source });
        try tmp.dir.writeFile(io, .{ .sub_path = "flows/task/flow.mdx", .data = markdown });
        try tmp.dir.writeFile(io, .{ .sub_path = "flows/blocked/flow.ts", .data = module_source });
        try tmp.dir.writeFile(io, .{ .sub_path = "flows/notes/flow.mdx", .data = markdown });
        var root: [std.Io.Dir.max_path_bytes]u8 = undefined;
        const length = try tmp.dir.realPath(io, &root);
        var fs = try native.LocalFileSystem.init(allocator, io, root[0..length], .{});
        errdefer fs.deinit();
        var ceiling = try cap.CapabilitySet.fromGroups(allocator, &.{});
        errdefer ceiling.deinit();
        const source = try std.fmt.allocPrint(allocator, "{s}/flows", .{fs.rootPath()});
        return .{ .tmp = tmp, .fs = fs, .ceiling = ceiling, .source = .{ .root = source, .name = "project" } };
    }

    fn compose(self: *Fixture) !void {
        const dir = try self.tmp.dir.openDir(io, "flows", .{ .follow_symlinks = false });
        defer dir.close(io);
        const grants: kernel.GrantStore = .{ .context = self, .check = grant };
        self.scope = try scoped.Scope.open(allocator, io, dir, self.source.root, &self.ceiling, grants);
        errdefer self.scope.deinit();
        self.scope.backend.pinned.files.leaf_opener = .{ .context = self, .open = observeOpen };
        self.fs.options.leaf_opener = .{ .context = self, .open = observeOpen };
        self.config = .{
            .source_name = self.source.name,
            .source_root = self.source.root,
            .scope = &self.scope,
            .analyzer = .{ .context = self, .inspect = observeAnalysis },
        };
        self.discovery = .{ .filesystem = &self.fs, .ceiling = &self.ceiling, .grants = grants };
        try std.testing.expect(self.discovery.moduleProjector(.standard) == null);
        self.discovery.static_modules = &self.config;
        self.module = self.discovery.moduleProjector(.standard).?;
        self.projector = .{ .frontmatter = registry.markdown.local_frontmatter, .module = self.module.service() };
        self.walker = .{ .files = self.discovery.service(), .projector = self.projector.service(), .digest = .standard };
    }

    fn deinit(self: *Fixture) void {
        self.ceiling.deinit();
        self.fs.deinit();
        allocator.free(self.source.root);
        self.tmp.cleanup();
    }

    fn catalog(self: *Fixture) !registry.Registry {
        return registry.Registry.init(allocator, io, .standard, self.walker.service(), self.discovery.bodyReader(), &.{self.source});
    }

    fn grant(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, request: cap.Capability, _: std.json.Value) kernel.HostError!void {
        const self: *Fixture = @ptrCast(@alignCast(context.?));
        if (request.action != .@"fs:read") return error.PermissionDenied;
        if (std.mem.endsWith(u8, request.resource, "/flows/blocked")) {
            self.authority.blocked_grants += 1;
            return error.PermissionDenied;
        }
        if (std.mem.endsWith(u8, request.resource, "/task/flow.ts")) {
            self.authority.module_grants += 1;
            if (self.authority.deny_task or (self.authority.deny_after_probe and self.authority.module_grants > 2))
                return error.PermissionDenied;
        }
        if (self.authority.helper_revoked and std.mem.endsWith(u8, request.resource, "/task/helper.ts"))
            return error.PermissionDenied;
    }

    fn observeOpen(context: ?*anyopaque, host_io: std.Io, dir: std.Io.Dir, name: []const u8, access: kernel.FileSystem.Access) filesystem.LeafOpener.OpenError!std.Io.File {
        const self: *Fixture = @ptrCast(@alignCast(context.?));
        if (std.mem.eql(u8, name, "blocked")) self.authority.blocked_dir_opens += 1;
        if (std.mem.eql(u8, name, "flow.ts")) self.authority.module_opens += 1;
        const opener = filesystem.LeafOpener.native;
        return opener.open(opener.context, host_io, dir, name, access);
    }

    fn observeAnalysis(context: ?*anyopaque, arena: std.mem.Allocator, host_io: std.Io, path: []const u8, source: []const u8, compile: bool) anyerror!closure.Analysis {
        const self: *Fixture = @ptrCast(@alignCast(context.?));
        self.authority.analysis_calls += 1;
        if (self.authority.revoke_helper_when_scanned and std.mem.endsWith(u8, path, "/task/helper.ts"))
            self.authority.helper_revoked = true;
        return self.inspect.scan(arena, host_io, path, source, compile);
    }
};

test "local scoped module discovery exposes checked catalog entries and drops denied directory and module paths" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    try fixture.compose();
    defer fixture.scope.deinit();
    var owner = try fixture.catalog();
    defer owner.deinit();
    var prior = try owner.view();
    defer prior.deinit();
    const task = try prior.get("task");
    try std.testing.expect(task.body_kind == .Module);
    try std.testing.expect((try prior.get("notes")).body_kind == .Markdown);
    try std.testing.expectEqual(@as(usize, 2), prior.entries().len);
    try std.testing.expectEqual(@as(usize, 2), fixture.authority.analysis_calls);
    try std.testing.expect(fixture.authority.blocked_grants > 0);
    try std.testing.expectEqual(@as(usize, 0), fixture.authority.blocked_dir_opens);
    try std.testing.expectEqual(@as(usize, 2), fixture.authority.module_opens);

    fixture.authority.deny_task = true;
    try owner.refresh(&.{fixture.source});
    var after = try owner.view();
    defer after.deinit();
    try std.testing.expect((try after.get("task")).body_kind == .Markdown);
    try std.testing.expect((try after.get("notes")).body_kind == .Markdown);
    try std.testing.expectEqual(@as(usize, 2), fixture.authority.module_opens);
    try std.testing.expectEqual(@as(usize, 2), fixture.authority.analysis_calls);
    try std.testing.expectEqual(@as(usize, 0), fixture.authority.blocked_dir_opens);
    try std.testing.expectEqualStrings("Static module", task.value.object.get("description").?.string);
}

test "local scoped module discovery rechecks candidate authority before opening its metadata" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    try fixture.compose();
    defer fixture.scope.deinit();
    fixture.authority.deny_after_probe = true;
    var owner = try fixture.catalog();
    defer owner.deinit();
    var view = try owner.view();
    defer view.deinit();
    try std.testing.expectEqual(@as(usize, 1), view.entries().len);
    try std.testing.expect((try view.get("notes")).body_kind == .Markdown);
    try std.testing.expectEqual(@as(usize, 3), fixture.authority.module_grants);
    try std.testing.expectEqual(@as(usize, 0), fixture.authority.module_opens);
    try std.testing.expectEqual(@as(usize, 0), fixture.authority.analysis_calls);
}

test "local scoped module discovery refuses measured bytes after helper authority is revoked" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    try fixture.compose();
    defer fixture.scope.deinit();
    var owner = try fixture.catalog();
    defer owner.deinit();
    fixture.authority.revoke_helper_when_scanned = true;
    try owner.refresh(&.{fixture.source});
    var view = try owner.view();
    defer view.deinit();
    try std.testing.expect(fixture.authority.helper_revoked);
    try std.testing.expectEqual(@as(usize, 4), fixture.authority.analysis_calls);
    try std.testing.expectEqual(@as(usize, 1), view.entries().len);
    try std.testing.expect((try view.get("notes")).body_kind == .Markdown);
}

test "local scoped module discovery refuses a replaced configured root before inspecting a module" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    try fixture.compose();
    defer fixture.scope.deinit();
    try fixture.tmp.dir.rename("flows", fixture.tmp.dir, "relocated", io);
    try fixture.tmp.dir.createDirPath(io, "flows/task");
    try fixture.tmp.dir.writeFile(io, .{ .sub_path = "flows/task/flow.ts", .data = module_source });
    try std.testing.expectError(error.ReadFailed, fixture.catalog());
    try std.testing.expectEqual(@as(usize, 0), fixture.authority.module_opens);
    try std.testing.expectEqual(@as(usize, 0), fixture.authority.analysis_calls);
}

test "local scoped module discovery leaves the unconfigured Markdown catalog path intact" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    try fixture.compose();
    defer fixture.scope.deinit();
    fixture.discovery.static_modules = null;
    fixture.projector.module = null;
    try std.testing.expect(fixture.discovery.moduleProjector(.standard) == null);
    var owner = try fixture.catalog();
    defer owner.deinit();
    var view = try owner.view();
    defer view.deinit();
    try std.testing.expectEqual(@as(usize, 1), view.entries().len);
    try std.testing.expect((try view.get("notes")).body_kind == .Markdown);
    try std.testing.expectEqual(@as(usize, 0), fixture.authority.analysis_calls);
}
