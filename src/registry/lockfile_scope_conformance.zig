//! Local discovery, approved byte reads, and trusted lockfile scope fixtures.
const std = @import("std");
const builtin = @import("builtin");
const cap = @import("../capability.zig");
const kernel = @import("../kernel.zig");
const native = @import("../platform_node.zig");
const registry = @import("../registry.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;
const flow = "---\n{\"description\":\"Local prompt\",\"capabilities\":[]}\n---\nSample prompt.";
const lock = "lockfileVersion: 9\n";
const legacy_bun = "\x00\xff\x80\r\n\x00";
const dependency_digest = "97c07b12f97f62386df93a0c86447b41929062904194f1ada68a0ca7b8874e92";

const Grants = struct {
    body_requests: usize = 0,
    pnpm_requests: usize = 0,
    deny_pnpm: bool = false,

    fn authorize(context: ?*anyopaque, _: std.mem.Allocator, host_io: std.Io, request: cap.Capability, _: std.json.Value) kernel.HostError!void {
        const grants: *Grants = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        try host_io.checkCancel();
        if (request.action != .@"fs:read") return error.PermissionDenied;
        if (std.mem.endsWith(u8, request.resource, "/pnpm-lock.yaml")) {
            grants.pnpm_requests += 1;
            if (grants.deny_pnpm) return error.PermissionDenied;
        }
        if (std.mem.endsWith(u8, request.resource, "/flow.mdx")) grants.body_requests += 1;
    }
};

const Fixture = struct {
    filesystem: native.LocalFileSystem,
    ceiling: cap.CapabilitySet,
    local: registry.LocalDiscovery,
    projector: registry.markdown.Projector,
    walker: registry.discovery.Walker,
    root_scope: registry.Source,
    registry_host: registry.Registry,
    flow_root: []u8,
    deps: []u8,
    grants: Grants,

    fn init(fixture: *Fixture, dir: std.Io.Dir) !void {
        if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
        try dir.createDirPath(io, "flows/task");
        try dir.createDir(io, "deps", .default_dir);
        try dir.writeFile(io, .{ .sub_path = "flows/task/flow.mdx", .data = flow });
        try dir.writeFile(io, .{ .sub_path = "flows/pnpm-lock.yaml", .data = lock });
        try dir.writeFile(io, .{ .sub_path = "flows/bun.lockb", .data = legacy_bun });
        try dir.writeFile(io, .{ .sub_path = "deps/pnpm-lock.yaml", .data = lock });
        try dir.writeFile(io, .{ .sub_path = "deps/bun.lockb", .data = legacy_bun });
        var buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
        const bytes = try dir.realPath(io, &buffer);
        fixture.filesystem = try native.LocalFileSystem.init(allocator, io, buffer[0..bytes], .{});
        errdefer fixture.filesystem.deinit();
        const workspace = fixture.filesystem.rootPath();
        fixture.flow_root = try std.mem.concat(allocator, u8, &.{ workspace, "/flows" });
        errdefer allocator.free(fixture.flow_root);
        fixture.deps = try std.mem.concat(allocator, u8, &.{ workspace, "/deps" });
        errdefer allocator.free(fixture.deps);
        const subtree = try std.mem.concat(allocator, u8, &.{ workspace, "/**" });
        defer allocator.free(subtree);
        fixture.ceiling = try cap.CapabilitySet.fromPatterns(allocator, &.{
            try cap.CapabilityPattern.init(.@"fs:read", workspace),
            try cap.CapabilityPattern.init(.@"fs:read", subtree),
        });
        errdefer fixture.ceiling.deinit();
        fixture.grants = .{};
        fixture.local = .{ .filesystem = &fixture.filesystem, .ceiling = &fixture.ceiling, .grants = .{ .context = &fixture.grants, .check = Grants.authorize } };
        fixture.projector = .{ .frontmatter = registry.markdown.json_frontmatter };
        fixture.walker = .{ .files = fixture.local.service(), .projector = fixture.projector.service(), .digest = .standard };
        fixture.root_scope = .{ .name = "project", .root = fixture.flow_root, .confinement_root = fixture.flow_root };
        fixture.registry_host = try registry.Registry.init(allocator, io, .standard, fixture.walker.service(), fixture.local.bodyReader(), &.{fixture.root_scope});
    }

    fn deinit(fixture: *Fixture) void {
        fixture.registry_host.deinit();
        fixture.ceiling.deinit();
        allocator.free(fixture.deps);
        allocator.free(fixture.flow_root);
        fixture.filesystem.deinit();
    }
};

test "registry lockfile scope binds colocated discovery, checks drift and keeps unconfigured identity" {
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    var fixture: Fixture = undefined;
    try fixture.init(scratch.dir);
    defer fixture.deinit();
    const host = &fixture.registry_host;
    var unconfigured = try host.view();
    defer unconfigured.deinit();
    const initial = try unconfigured.get("task");
    const initial_execution = (try initial.executionDigest(allocator, .standard)).?;
    try std.testing.expectEqualStrings("933c550e980c1c6802c8f7042ca3e029be554f7c36be07b9423dd3e5985423df", &initial_execution);
    try std.testing.expect((try registry.descriptor.lockfileIdentity(initial.value)) == null);
    try std.testing.expectEqual(@as(usize, 0), fixture.grants.pnpm_requests);

    var source = fixture.root_scope;
    source.lockfile_root = fixture.flow_root;
    try host.refresh(&.{source});
    var configured = try host.view();
    defer configured.deinit();
    const current = try configured.get("task");
    const identity = (try registry.descriptor.lockfileIdentity(current.value)).?;
    try std.testing.expectEqualStrings("", identity.root);
    try std.testing.expectEqualStrings(dependency_digest, &identity.digest);
    const approved = (try current.executionDigest(allocator, .standard)).?;
    try std.testing.expectEqualStrings("d669a05fb3c51572d3d54ba6f7b570904ca4cf419a4d9c013e7b6b74f08cfe84", &approved);
    try std.testing.expectEqual(@as(usize, 1), fixture.grants.pnpm_requests);
    var body = try host.loadBody(allocator, current.*, approved);
    defer body.deinit(allocator);
    try std.testing.expectEqualStrings(flow, body.bytes);
    try std.testing.expectEqual(@as(usize, 2), fixture.grants.pnpm_requests);

    const reads = fixture.grants.body_requests;
    try scratch.dir.writeFile(io, .{ .sub_path = "flows/pnpm-lock.yaml", .data = lock ++ "# changed\n" });
    try std.testing.expectError(error.BodyUnavailable, host.loadBody(allocator, current.*, approved));
    try std.testing.expectError(error.BodyUnavailable, host.loadBody(allocator, initial.*, initial_execution));
    try std.testing.expectEqual(reads, fixture.grants.body_requests);
    try host.refresh(&.{source});
    var refreshed = try host.view();
    defer refreshed.deinit();
    const changed = try refreshed.get("task");
    const updated = (try changed.executionDigest(allocator, .standard)).?;
    try std.testing.expect(!std.mem.eql(u8, &approved, &updated));
    try std.testing.expectError(error.ExecutionChanged, host.loadBody(allocator, changed.*, approved));
    var accepted = try host.loadBody(allocator, changed.*, updated);
    defer accepted.deinit(allocator);
    try std.testing.expectEqualStrings(flow, accepted.bytes);

    try host.refresh(&.{fixture.root_scope});
    var optional = try host.view();
    defer optional.deinit();
    try std.testing.expectEqual(initial_execution, (try (try optional.get("task")).executionDigest(allocator, .standard)).?);
    try std.testing.expectError(error.BodyUnavailable, host.loadBody(allocator, current.*, approved));
}

test "registry lockfile scope uses current sibling configuration and refuses alternate locators and grants" {
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    var fixture: Fixture = undefined;
    try fixture.init(scratch.dir);
    defer fixture.deinit();
    const host = &fixture.registry_host;
    var source = fixture.root_scope;
    source.lockfile_root = fixture.deps;
    try host.refresh(&.{source});
    var scoped = try host.view();
    defer scoped.deinit();
    const entry = try scoped.get("task");
    const identity = (try registry.descriptor.lockfileIdentity(entry.value)).?;
    try std.testing.expectEqualStrings("../deps", identity.root);
    try std.testing.expectEqualStrings(dependency_digest, &identity.digest);
    const approved = (try entry.executionDigest(allocator, .standard)).?;
    try std.testing.expectEqualStrings("261b2f1ff6b1dac3eae13814cfd2bcedc25fc120adfb894afc80685cf5e4eed9", &approved);
    var body = try host.loadBody(allocator, entry.*, approved);
    defer body.deinit(allocator);
    const reads = fixture.grants.body_requests;
    const measurements = fixture.grants.pnpm_requests;

    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const temp = arena.allocator();
    var changed = try registry.Descriptor.admit(temp, entry.value);
    const lockfiles = changed.value.object.getPtr("lockfiles").?;
    lockfiles.object.getPtr("root").?.* = .{ .string = "../flows/../deps" };
    try std.testing.expectError(error.BodyUnavailable, host.loadBody(allocator, changed, null));
    lockfiles.object.getPtr("root").?.* = .{ .string = fixture.deps };
    try std.testing.expectError(error.BodyUnavailable, host.loadBody(allocator, changed, null));
    lockfiles.object.getPtr("root").?.* = .{ .string = "../deps" };
    lockfiles.object.getPtr("digest").?.* = .{ .string = "0000000000000000000000000000000000000000000000000000000000000000" };
    try std.testing.expectError(error.BodyUnavailable, host.loadBody(allocator, changed, null));
    try std.testing.expect(changed.value.object.orderedRemove("lockfiles"));
    try std.testing.expectError(error.BodyUnavailable, host.loadBody(allocator, changed, null));
    changed.name = "unregistered-alias";
    try std.testing.expectError(error.BodyUnavailable, host.loadBody(allocator, changed, null));
    try std.testing.expectEqual(measurements, fixture.grants.pnpm_requests);
    try std.testing.expectEqual(reads, fixture.grants.body_requests);

    fixture.grants.deny_pnpm = true;
    try std.testing.expectError(error.BodyUnavailable, host.loadBody(allocator, entry.*, approved));
    try std.testing.expectError(error.ReadFailed, host.refresh(&.{source}));
    fixture.grants.deny_pnpm = false;
    try std.testing.expectEqual(reads, fixture.grants.body_requests);

    const dir = scratch.dir;
    try dir.rename("deps", dir, "retired", io);
    try dir.symLink(io, "flows", "deps", .{ .is_directory = true });
    try std.testing.expectError(error.BodyUnavailable, host.loadBody(allocator, entry.*, approved));
    try std.testing.expectError(error.ReadFailed, host.refresh(&.{source}));
    source.lockfile_root = "/";
    try std.testing.expectError(error.ReadFailed, host.refresh(&.{source}));
    try std.testing.expectEqual(reads, fixture.grants.body_requests);

    source.lockfile_root = fixture.filesystem.rootPath();
    try host.refresh(&.{source});
    var parent = try host.view();
    defer parent.deinit();
    try std.testing.expectEqualStrings("..", (try registry.descriptor.lockfileIdentity((try parent.get("task")).value)).?.root);
    try std.testing.expectError(error.BodyUnavailable, host.loadBody(allocator, entry.*, approved));
}

test "registry lockfile locators are lexical POSIX identity data" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const temp = arena.allocator();
    const cases = [_]struct { []const u8, []const u8, []const u8 }{
        .{ "/same", "/same", "" },
        .{ "/repo/.smithers/packs/local/flows", "/repo", "../../../.." },
        .{ "/repo/flows", "/repo/deps", "../deps" },
        .{ "/repo", "/repo/deps/opaque\\literal", "deps/opaque\\literal" },
        .{ "/", "/deps", "deps" },
    };
    for (cases) |case| try std.testing.expectEqualStrings(case[2], try registry.discovery.lockfileLocator(temp, case[0], case[1]));
    try std.testing.expectError(error.InvalidRoot, registry.discovery.lockfileLocator(temp, "/repo/flows", "../deps"));
    try std.testing.expectError(error.InvalidRoot, registry.discovery.lockfileLocator(temp, "/repo/flows", "/repo/flows/../deps"));
}
