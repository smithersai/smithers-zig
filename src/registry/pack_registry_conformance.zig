const std = @import("std");
const builtin = @import("builtin");
const cap = @import("../capability.zig");
const crypto = @import("../crypto.zig");
const kernel = @import("../kernel.zig");
const platform = @import("../platform_node.zig");
const registry = @import("../registry.zig");
const files = @import("module_resolver_files.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const pack = registry.pack;
const allocator = std.testing.allocator;
const io = std.testing.io;
const prompt = "---\n{\"description\":\"Fixture flow\",\"capabilities\":[]}\n---\nRead the fixture.\n";

const Scan = struct {
    project_shadows: bool = false,
    fail_vendor: bool = false,
    pack_scans: usize = 0,
    project_scans: usize = 0,
    generic_reads: usize = 0,

    fn scan(context: ?*anyopaque, alloc: Allocator, host: Io, source: registry.Source) registry.DiscoveryError!registry.SourceScan {
        const self: *Scan = @ptrCast(@alignCast(context.?));
        var names: []const []const u8 = &.{};
        if (source.confinement_root) |_| {
            self.pack_scans += 1;
            if (std.mem.eql(u8, source.root, "/vendor/flows")) {
                if (self.fail_vendor) return error.RootMissing;
                names = &.{ "shared", "vendor-flow", "project-flow" };
            }
            if (std.mem.eql(u8, source.root, "/local/flows")) names = &.{ "shared", "local-flow", "project-flow", "system-flow" };
            if (std.mem.eql(u8, source.root, "/copy/flows")) names = &.{"shared"};
        } else if (source.system) {
            names = &.{"system-flow"};
        } else {
            self.project_scans += 1;
            names = if (self.project_shadows) &.{ "project-flow", "shared" } else &.{"project-flow"};
        }
        const entries = try alloc.alloc(std.json.Value, names.len);
        const content = crypto.Digest.standard.digest(prompt) catch return error.Unknown;
        var projector: registry.markdown.Projector = .{ .frontmatter = registry.markdown.json_frontmatter };
        const port = projector.service();
        for (names, entries) |name, *value| {
            const directory = try std.fmt.allocPrint(alloc, "{s}/{s}", .{ source.root, name });
            const path = try std.fmt.allocPrint(alloc, "{s}/flow.mdx", .{directory});
            const projected = try port.project(port.context, alloc, host, .{
                .filename = "flow.mdx",
                .path = path,
                .directory = directory,
                .root = source.root,
                .path_name = name,
                .metadata = prompt,
                .content_digest = content,
                .source = source,
            });
            value.* = projected.descriptor orelse return error.ReadFailed;
        }
        return .{ .entries = entries };
    }

    fn body(context: ?*anyopaque, alloc: Allocator, _: Io, _: []const u8, _: []const u8, _: usize) registry.RegistryError![]u8 {
        const self: *Scan = @ptrCast(@alignCast(context.?));
        self.generic_reads += 1;
        return alloc.dupe(u8, prompt);
    }
};

const Probe = struct {
    label: []const u8,
    scope_checks: usize = 0,
    reads: usize = 0,
    deny: bool = false,
    during_read: ?struct { host: *registry.Registry, sources: []const registry.Source } = null,

    fn service(self: *Probe) pack.Access {
        return .{ .context = self, .root = root, .read_manifest = manifest, .source = source, .read_body = read };
    }

    fn root(context: ?*anyopaque, _: Allocator, host: Io, path: []const u8) files.Error!void {
        const self: *Probe = @ptrCast(@alignCast(context.?));
        self.scope_checks += 1;
        try host.checkCancel();
        if (self.deny or !std.mem.eql(u8, path, self.label)) return error.PermissionDenied;
    }

    fn manifest(_: ?*anyopaque, _: Allocator, _: Io, _: []const u8, _: usize) files.Error!?[]u8 {
        return error.PermissionDenied;
    }

    fn source(context: ?*anyopaque, alloc: Allocator, host: Io, label: []const u8, path: []const u8) files.Error!files.Kind {
        try root(context, alloc, host, label);
        if (!std.mem.eql(u8, path, "flows")) return error.PermissionDenied;
        return .directory;
    }

    fn read(context: ?*anyopaque, alloc: Allocator, host: Io, label: []const u8, path: []const u8, limit: usize) files.Error!?[]u8 {
        const self: *Probe = @ptrCast(@alignCast(context.?));
        try root(context, alloc, host, label);
        if (!std.mem.eql(u8, path, "flows/shared/flow.mdx") or limit < prompt.len) return error.PermissionDenied;
        self.reads += 1;
        if (self.during_read) |publish| {
            self.during_read = null;
            publish.host.refresh(publish.sources) catch |failure| switch (failure) {
                error.OutOfMemory, error.Canceled => |native| return native,
                else => return error.ModuleFileUnreadable,
            };
        }
        return try alloc.dupe(u8, prompt);
    }
};

test "Pack registry snapshots fold project and system first and retain precise per-pack native authority" {
    var scanner: Scan = .{};
    var local: Probe = .{ .label = "/local" };
    var vendor: Probe = .{ .label = "/vendor" };
    var copy: Probe = .{ .label = "/copy" };
    var runtime = "1.5.0".*;
    var pack_name = "team/pack".*;
    var warning_text = "Unknown pack manifest key: fixture".*;
    var path = "flows".*;
    const paths = [_][]const u8{&path};
    const warnings = [_]registry.Warning{.{ .code = .unknown_pack_key, .path = "/local/pack.json", .message = &warning_text }};
    var main: pack.Installed = .{
        .manifest = .{ .name = &pack_name, .version = "1.0", .flows = &paths, .requires = .{ .smithers = ">=1 <2" } },
        .dir = "/local",
        .origin = .local,
        .warnings = &warnings,
    };
    const other: pack.Installed = .{ .manifest = main.manifest, .dir = "/copy", .origin = .local };
    const installed: pack.Installed = .{ .manifest = main.manifest, .dir = "/vendor", .origin = .installed };
    var configured = [_]pack.Config{
        .{ .pack = &installed, .access = vendor.service() }, .{ .pack = &main, .access = local.service() },
        .{ .pack = &main, .access = local.service() },       .{ .pack = &other, .access = copy.service() },
    };
    const sources: []const registry.Source = &.{ .{ .name = "project", .root = "/project" }, .{ .name = "system", .root = "/system", .system = true } };
    var retained: registry.View = undefined;
    {
        var host = try registry.Registry.initWithPacks(allocator, io, .standard, .{ .context = &scanner, .scan = Scan.scan }, .{ .context = &scanner, .read = Scan.body }, sources, .{
            .installed = &configured,
            .runtime_version = &runtime,
        });
        defer host.deinit();
        retained = try host.view();
        errdefer retained.deinit();
        const winner = (try retained.get("shared")).*;
        try std.testing.expectEqualStrings("/local/flows", winner.root);
        for (retained.entries(), [_][]const u8{ "project-flow", "system-flow", "shared", "local-flow", "vendor-flow" }) |entry, name|
            try std.testing.expectEqualStrings(name, entry.name);
        const notices = retained.warnings();
        try std.testing.expectEqualStrings(&warning_text, notices[0].message);
        try std.testing.expectEqual(@as(usize, 11), notices.len);
        try std.testing.expectEqualStrings("Duplicate flow name \"shared\" in team/pack@1.0 (local); keeping first entry from \"/local/flows/shared/flow.mdx\"", notices[2].message);
        try std.testing.expectEqual(.shadowed, notices[6].code);
        try std.testing.expectEqualStrings("Duplicate flow name \"project-flow\"; keeping first entry from \"/project/project-flow/flow.mdx\"", notices[9].message);
        try std.testing.expectEqualStrings("Flow name \"system-flow\" belongs to the system namespace; keeping the system flow from \"/system/system-flow/flow.mdx\"", notices[10].message);

        runtime[0] = '9';
        pack_name[0] = 'X';
        path[0] = 'X';
        warning_text[0] = 'X';
        main.dir = "/missing";
        configured[1] = configured[0];
        try host.refresh(sources);
        var refreshed = try host.view();
        defer refreshed.deinit();
        try std.testing.expectEqualStrings("Unknown pack manifest key: fixture", refreshed.warnings()[0].message);
        const active = (try refreshed.get("shared")).*;
        try std.testing.expectEqualStrings("pack:team/pack", active.source);
        const approved = (try active.executionDigest(allocator, .standard)).?;
        var loaded = try host.loadBody(allocator, winner, approved);
        defer loaded.deinit(allocator);
        try std.testing.expectEqualStrings(prompt, loaded.bytes);
        try std.testing.expectEqual(@as(usize, 1), local.reads);
        try std.testing.expectEqual(@as(usize, 0), scanner.generic_reads + vendor.reads + copy.reads);

        var forged = winner;
        forged.body_kind = .Module;
        try std.testing.expectError(error.BodyUnavailable, host.loadBody(allocator, forged, null));
        var edit_arena: std.heap.ArenaAllocator = .init(allocator);
        defer edit_arena.deinit();
        var edited = try registry.Descriptor.admit(edit_arena.allocator(), winner.value);
        try std.testing.expect(edited.value.object.getPtr("provenance").?.object.orderedRemove("pack"));
        try std.testing.expectError(error.BodyUnavailable, host.loadBody(allocator, edited, null));

        scanner.fail_vendor = true;
        try std.testing.expectError(error.InvalidPack, host.refresh(sources));
        var refused = try host.view();
        defer refused.deinit();
        try std.testing.expectEqual(refreshed.snapshot, refused.snapshot);
        scanner.fail_vendor = false;
        local.deny = true;
        try std.testing.expectError(error.InvalidPack, host.refresh(sources));
        try std.testing.expectError(error.BodyUnavailable, host.loadBody(allocator, active, approved));
        try std.testing.expectEqual(@as(usize, 1), local.reads);
        local.deny = false;

        // The body read has retained its selected snapshot. Publish a fresh
        // project winner before it returns, then reject the old pack on retry.
        scanner.project_shadows = true;
        local.during_read = .{ .host = &host, .sources = sources };
        var underway = try host.loadBody(allocator, active, approved);
        defer underway.deinit(allocator);
        try std.testing.expectEqualStrings(prompt, underway.bytes);
        try std.testing.expectError(error.BodyUnavailable, host.loadBody(allocator, active, approved));
        var project = try host.view();
        defer project.deinit();
        var local_body = try host.loadBody(allocator, (try project.get("shared")).*, null);
        defer local_body.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 1), scanner.generic_reads);
        try std.testing.expectEqual(@as(usize, 2), local.reads);
    }
    defer retained.deinit();
    try std.testing.expectEqualStrings("/local/flows", (try retained.get("shared")).root);
}

test "Pack registry preflights the full runtime cohort before any pack walk" {
    var scanner: Scan = .{};
    var local: Probe = .{ .label = "/local" };
    const good: pack.Installed = .{ .manifest = .{ .name = "ok", .version = "1", .flows = &.{"flows"} }, .dir = "/local", .origin = .local };
    var bad = good;
    bad.manifest.requires = .{ .smithers = "banana" };
    const packs: []const pack.Config = &.{ .{ .pack = &good, .access = local.service() }, .{ .pack = &bad, .access = local.service() } };
    const sources: []const registry.Source = &.{.{ .name = "project", .root = "/project" }};
    const discovery: registry.Discovery = .{ .context = &scanner, .scan = Scan.scan };
    const reader: registry.BodyReader = .{ .context = &scanner, .read = Scan.body };
    try std.testing.expectError(error.UnreadablePackRange, registry.Registry.initWithPacks(allocator, io, .standard, discovery, reader, sources, .{ .installed = packs, .runtime_version = "1.0.0" }));
    bad.manifest.requires = .{ .smithers = ">=2" };
    try std.testing.expectError(error.IncompatiblePack, registry.Registry.initWithPacks(allocator, io, .standard, discovery, reader, sources, .{ .installed = packs, .runtime_version = "1.0.0" }));
    try std.testing.expectEqual(@as(usize, 2), scanner.project_scans);
    try std.testing.expectEqual(@as(usize, 0), scanner.pack_scans + local.scope_checks);
}

test "Pack registry catalog access cannot borrow the project body reader" {
    var scanner: Scan = .{};
    var local: Probe = .{ .label = "/local" };
    var catalog = local.service();
    catalog.read_body = null;
    const installed: pack.Installed = .{ .manifest = .{ .name = "team/catalog", .version = "1", .flows = &.{"flows"} }, .dir = "/local", .origin = .local };
    var host = try registry.Registry.initWithPacks(allocator, io, .standard, .{ .context = &scanner, .scan = Scan.scan }, .{ .context = &scanner, .read = Scan.body }, &.{}, .{
        .installed = &.{.{ .pack = &installed, .access = catalog }},
        .runtime_version = "1.0.0",
    });
    defer host.deinit();
    var view = try host.view();
    defer view.deinit();
    const entry = (try view.get("shared")).*;
    try std.testing.expectError(error.BodyUnavailable, host.loadBody(allocator, entry, null));
    try std.testing.expectEqual(@as(usize, 0), local.reads + scanner.generic_reads);
}

const Grants = struct {
    body_reads: usize = 0,
    deny_body: bool = false,

    fn check(context: ?*anyopaque, _: Allocator, host: Io, request: cap.Capability, _: std.json.Value) kernel.HostError!void {
        const self: *Grants = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        try host.checkCancel();
        if (request.action != .@"fs:read") return error.PermissionDenied;
        if (std.mem.endsWith(u8, request.resource, "/flow.mdx")) {
            if (self.deny_body) return error.PermissionDenied;
            self.body_reads += 1;
        }
    }
};

test "Pack registry remeasures common locks before scoped bytes and refuses moved physical roots" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    try scratch.dir.createDirPath(io, "pack/flows/review");
    try scratch.dir.createDirPath(io, "project/deps");
    try scratch.dir.writeFile(io, .{ .sub_path = "project/deps/pnpm-lock.yaml", .data = "lockfileVersion: 9\n" });
    try scratch.dir.writeFile(io, .{ .sub_path = "pack/flows/review/flow.mdx", .data = prompt });
    try scratch.dir.writeFile(io, .{ .sub_path = "pack/pack.json", .data = "{\"name\":\"team/review\",\"version\":\"1.0\",\"flows\":[\"flows\"]}" });
    const pack_dir = try scratch.dir.openDir(io, "pack", .{ .follow_symlinks = false });
    defer pack_dir.close(io);
    var buffer: [Io.Dir.max_path_bytes]u8 = undefined;
    const length = try scratch.dir.realPath(io, &buffer);
    var filesystem = try platform.LocalFileSystem.init(allocator, io, buffer[0..length], .{});
    defer filesystem.deinit();
    const root = filesystem.rootPath();
    const subtree = try std.fmt.allocPrint(allocator, "{s}/**", .{root});
    defer allocator.free(subtree);
    var ceiling = try cap.CapabilitySet.fromPatterns(allocator, &.{
        try cap.CapabilityPattern.init(.@"fs:read", root), try cap.CapabilityPattern.init(.@"fs:read", subtree),
    });
    defer ceiling.deinit();
    const pack_root = try std.fmt.allocPrint(allocator, "{s}/pack", .{root});
    defer allocator.free(pack_root);
    const deps = try std.fmt.allocPrint(allocator, "{s}/project/deps", .{root});
    defer allocator.free(deps);
    var grants: Grants = .{};
    var pack_grants: Grants = .{};
    var local: registry.LocalDiscovery = .{ .filesystem = &filesystem, .ceiling = &ceiling, .grants = .{ .context = &grants, .check = Grants.check } };
    var owned = try registry.module_projector_files.Scope.open(allocator, io, pack_dir, pack_root, &ceiling, .{ .context = &pack_grants, .check = Grants.check });
    defer owned.deinit();
    var access: pack.ScopedAccess = .{ .pinned = &owned };
    var projector: registry.markdown.Projector = .{ .frontmatter = registry.markdown.json_frontmatter };
    var walker: registry.discovery.Walker = .{ .files = local.service(), .projector = projector.service(), .digest = .standard };
    var manifest: std.heap.ArenaAllocator = .init(allocator);
    defer manifest.deinit();
    const installed = (try pack.read(manifest.allocator(), io, access.service(), pack_root)).ok;
    const configuration: pack.Installed = .{ .manifest = installed.manifest, .dir = installed.dir, .origin = .local, .warnings = installed.warnings };
    const caller_deps = try allocator.dupe(u8, deps);
    defer allocator.free(caller_deps);
    var host = try registry.Registry.initWithPacks(allocator, io, .standard, walker.service(), local.bodyReader(), &.{}, .{
        .installed = &.{.{ .pack = &configuration, .access = access.service() }},
        .runtime_version = "1.0.0",
        .lockfile_root = caller_deps,
    });
    defer host.deinit();
    @memset(caller_deps, 'X');
    var initial = try host.view();
    defer initial.deinit();
    const first = (try initial.get("review")).*;
    const identity = (try registry.descriptor.lockfileIdentity(first.value)).?;
    try std.testing.expectEqualStrings("../../project/deps", identity.root);
    const approved = (try first.executionDigest(allocator, .standard)).?;
    const generic_initial = grants.body_reads;
    var body = try host.loadBody(allocator, first, approved);
    defer body.deinit(allocator);
    try std.testing.expectEqualStrings(prompt, body.bytes);
    try std.testing.expectEqual(@as(usize, 2), pack_grants.body_reads);
    try std.testing.expectEqual(generic_initial, grants.body_reads);

    pack_grants.deny_body = true;
    try std.testing.expectError(error.BodyUnavailable, host.loadBody(allocator, first, approved));
    pack_grants.deny_body = false;
    try scratch.dir.writeFile(io, .{ .sub_path = "project/deps/pnpm-lock.yaml", .data = "lockfileVersion: 9\n# changed\n" });
    try std.testing.expectError(error.BodyUnavailable, host.loadBody(allocator, first, approved));
    try std.testing.expectEqual(@as(usize, 2), pack_grants.body_reads);
    try std.testing.expectEqual(generic_initial, grants.body_reads);
    try host.refresh(&.{});
    var refreshed = try host.view();
    defer refreshed.deinit();
    const current = (try refreshed.get("review")).*;
    const decision = (try current.executionDigest(allocator, .standard)).?;
    try std.testing.expect(!std.mem.eql(u8, &decision, &approved));
    try std.testing.expectError(error.ExecutionChanged, host.loadBody(allocator, current, approved));
    try std.testing.expectError(error.BodyUnavailable, host.loadBody(allocator, first, approved));
    var accepted = try host.loadBody(allocator, current, decision);
    defer accepted.deinit(allocator);

    try scratch.dir.writeFile(io, .{ .sub_path = "pack/copied.mdx", .data = prompt });
    try scratch.dir.deleteFile(io, "pack/flows/review/flow.mdx");
    try scratch.dir.symLink(io, "../../copied.mdx", "pack/flows/review/flow.mdx", .{});
    try std.testing.expectError(error.BodyUnavailable, host.loadBody(allocator, current, decision));

    try scratch.dir.rename("pack", scratch.dir, "old-pack", io);
    try scratch.dir.createDirPath(io, "pack/flows/review");
    try scratch.dir.writeFile(io, .{ .sub_path = "pack/flows/review/flow.mdx", .data = prompt });
    try std.testing.expectError(error.BodyUnavailable, host.loadBody(allocator, current, decision));
    try std.testing.expectError(error.InvalidPack, host.refresh(&.{}));
    var after = try host.view();
    defer after.deinit();
    try std.testing.expectEqual(refreshed.snapshot, after.snapshot);
}
