const std = @import("std");
const build = @import("../build.zig");
const json = @import("../rpc/json.zig");
const config = @import("config.zig");
const model = @import("model.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;
const pm = build.PackageManager;
const runtime = build.Runtime;
const ws = build.Workspace;
const install = build.Install;

test "build store identity and linked tree identity match pinned Smithers digests" {
    var input: pm.StoreManifestInput = .{
        .manager = .pnpm,
        .manager_version = "11.21.0",
        .platform = .{ .os = "linux", .arch = "x64", .libc = null },
        .lockfile_digest = @splat('a'),
        .npmrc_digest = @splat('b'),
    };
    const stored = try pm.storeManifest(allocator, .standard, input);
    try std.testing.expectEqualStrings("6f5246c3848639c37da7cc2c66e8d67979505f9fddf1c734da358748209f6eac", &stored.digest);
    input.pnpmfile_digest = @splat('c');
    const v2 = try pm.storeManifestText(allocator, input);
    defer allocator.free(v2);
    try std.testing.expect(std.mem.startsWith(u8, v2, "[\"smithers-build/store-manifest/v2\","));
    try std.testing.expect(std.mem.endsWith(u8, v2, ",null]"));
    input = .{ .manager = .bun, .manager_version = "1.4.1", .platform = null, .lockfile_digest = @splat('a'), .patches = &.{.{
        .path = "patches/fix.patch",
        .digest = @splat('b'),
    }} };
    const v3 = try pm.storeManifestText(allocator, input);
    defer allocator.free(v3);
    try std.testing.expect(std.mem.startsWith(u8, v3, "[\"smithers-build/store-manifest/v3\",\"bun\",\"1.4.1\",null,"));
    try std.testing.expect(std.mem.find(u8, v3, "[[\"patches/fix.patch\",") != null);
    input.lockfile_digest[0] = 'A';
    try std.testing.expectError(error.EnvironmentMismatch, pm.storeManifestText(allocator, input));
    const linked = try pm.linkedTreeManifest(allocator, .standard, .{
        .store_digest = @splat('c'),
        .package_json_digest = @splat('d'),
        .manager_evidence = @splat('e'),
    });
    try std.testing.expectEqualStrings("55a1c29f0e23410f4962a2199622841f8e7c02b2dabec967d1fe88eeacd3e484", &linked);
}

test "runtime requirements preserve pins, padded numbers, and prerelease ordering" {
    const cases = [_]struct { requirement: []const u8, version: []const u8, outcome: runtime.Requirement }{
        .{ .requirement = "24.9", .version = "v24.9.0+build.8", .outcome = .satisfied },
        .{ .requirement = "=1.3.0", .version = "1.3.0-canary.2", .outcome = .unsatisfied },
        .{ .requirement = ">=\u{a0}1.3.0", .version = "1.3.0-canary.2", .outcome = .satisfied },
        .{ .requirement = ">=1.3.0-rc.2", .version = "1.3.0-rc.1", .outcome = .unsatisfied },
        .{ .requirement = ">=1.3.0-rc.2", .version = "1.3.0", .outcome = .satisfied },
        .{ .requirement = ">1.3.0-rc.99999999999999999999", .version = "1.3.0-rc.100000000000000000000", .outcome = .satisfied },
        .{ .requirement = "^24.0.0", .version = "24.9.0", .outcome = .unsupported_requirement },
        .{ .requirement = ">=1 <2", .version = "1.3.0", .outcome = .unsupported_requirement },
    };
    for (cases) |row| try std.testing.expectEqual(row.outcome, runtime.satisfies(row.requirement, row.version));
}

const bun_lock =
    \\{
    \\  "lockfileVersion": 1, // comments and trailing commas are valid Bun lockfiles
    \\  "workspaces": {"": {}, "packages/z": {}, "packages/a": {},},
    \\  "patchedDependencies": {"a@1.0.0":"patches/a.patch", "b@2.0.0":"patches/a.patch"},
    \\  "packages": {"z": ["@scope/z@workspace:packages/z"], "a": ["a@1.2.3"], "fixture": ["fixture@https://example.invalid/file.tgz"]},
    \\}
;

test "Bun lockfile parsing sorts and deduplicates while refusing workspace escape" {
    var result = try build.BunLockfile.parse(allocator, bun_lock);
    defer result.deinit();
    try std.testing.expectEqual(@as(usize, 2), result.members.len);
    try std.testing.expectEqualStrings("packages/a", result.members[0]);
    try std.testing.expectEqualStrings("packages/z", result.members[1]);
    try std.testing.expectEqual(@as(usize, 1), result.patches.len);
    try std.testing.expectEqualStrings("patches/a.patch", result.patches[0]);
    try std.testing.expectError(error.LockfileUnreadable, build.BunLockfile.parse(allocator, "{\"lockfileVersion\":1,\"workspaces\":{\"\":{},\"packages/..\":{}}}"));
    try std.testing.expectError(error.LockfileUnreadable, build.BunLockfile.parse(allocator, "{\"lockfileVersion\":1,\"workspaces\":{\"\":{},\"x/NODE_MODULES/y\":{}}}"));
    try std.testing.expectError(error.LockfileUnreadable, build.BunLockfile.parse(allocator, "{\"lockfileVersion\":1,\"workspaces\":{\"\":{}},\"packages\":{\"a\":[\"a@workspace:unknown\"]}}"));
    try std.testing.expectError(error.LockfileUnreadable, build.BunLockfile.parse(allocator, "{\"lockfileVersion\":1,\"workspaces\":{\"\":{},,}}"));
    try std.testing.expectError(error.Unsupported, build.BunLockfile.parse(allocator, "{\"lockfileVersion\":1,\"workspaces\":{\"\":{}},\"packages\":{\"a\":[\"a@file:../vendor\"]}}"));
    try std.testing.expectError(error.Unsupported, build.BunLockfile.parse(allocator, "{\"lockfileVersion\":1,\"workspaces\":{\"\":{}},\"patchedDependencies\":{\"a\":\"patches/input.txt\"}}"));
}

test "workspace npmrc parsing blocks literal credentials and escaped misplaced substitutions" {
    try config.npmrc(allocator, "registry=https://registry.npmjs.org/\r\n//registry.npmjs.org/:_authToken=\"\\u0024{NPM_TOKEN}\"\n");
    try std.testing.expectError(error.UnsafeConfiguration, config.npmrc(allocator, "\u{a0}_authToken\u{a0}=synthetic\n"));
    try std.testing.expectError(error.UnsafeConfiguration, config.npmrc(allocator, "root=https://fixture:synthetic@example.invalid/\n"));
    try std.testing.expectError(error.UnsafeConfiguration, config.npmrc(allocator, "registry=\"\\u0024{PLACEHOLDER}\"\n"));
    try std.testing.expectError(error.UnsafeConfiguration, config.npmrc(allocator, "\"\\u0024{SETTING}\"=x\n"));
}

test "bunfig counts nested containers and validates strings at the depth limit" {
    // Feed the adapter's decoded tree directly to exercise the install walk
    // even when an adapter returns a container beyond its requested limit.
    const Decoded = struct {
        fn parse(_: ?*anyopaque, arena: std.mem.Allocator, _: std.Io, source: []const u8, maximum_depth: usize) model.PackageManagerError!std.json.Value {
            if (maximum_depth != 32) return error.UnsafeConfiguration;
            return std.json.parseFromSliceLeaky(std.json.Value, arena, source, .{}) catch return error.UnsafeConfiguration;
        }
    };
    const parser: config.Toml = .{ .context = null, .parse = Decoded.parse };
    const opens: [32]u8 = @splat('[');
    const closes: [32]u8 = @splat(']');
    const prefix = "{\"install\":{\"hoistPattern\":" ++ &opens;
    const suffix = &closes ++ "}}";
    try config.bunfig(allocator, io, parser, prefix ++ "\"pattern\"" ++ suffix);
    inline for (.{ "\"$PLACEHOLDER\"", "[]", "{}" }) |leaf| {
        try std.testing.expectError(error.UnsafeConfiguration, config.bunfig(allocator, io, parser, prefix ++ leaf ++ suffix));
    }
}

const Fixture = struct {
    fetches: usize = 0,
    links: usize = 0,
    changed_lock: bool = false,
    changed_package: bool = false,
    change_during_fetch: bool = false,
    change_during_link: bool = false,
    reject_patch: bool = false,
    invalid_config: bool = false,
    old_bun: bool = false,
    last_staging: usize = 0,

    fn workspace(fixture: *Fixture) ws.Workspace {
        return .{ .files = .{ .context = fixture, .read_regular = read }, .digest = .standard, .toml = .{ .context = fixture, .parse = toml } };
    }

    fn service(fixture: *Fixture, manager: model.Name) pm.Service {
        return .{
            .name = manager,
            .root = if (@import("builtin").os.tag == .windows) "C:\\workspace" else "/workspace",
            .executable = @tagName(manager),
            .requirement = if (manager == .bun) ">=1.3.0" else "11.21.0",
            .lockfile_name = model.lockfileName(manager),
            .store_directory = model.storeDirectory(manager),
            .probe = .{ .context = fixture, .measure = probe },
        };
    }

    fn executor(fixture: *Fixture, manager: model.Name) install.Executor {
        return .{
            .workspace = fixture.workspace(),
            .service = fixture.service(manager),
            .runtime = .{
                .name = .node,
                .executable = "node",
                .requirement = ">=22",
                .platform = .{ .os = "linux", .arch = "x64", .libc = null },
                .probe = .{ .context = fixture, .measure = probe },
            },
            .driver = .{ .context = fixture, .fetch = fetch, .link = link },
        };
    }

    fn probe(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, executable: []const u8, deadline: u64, limit: usize) runtime.RuntimeError![]const u8 {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.ProbeFailed));
        if (deadline != 30_000 or limit != model.maximum_version_output_bytes) return error.ProbeFailed;
        if (std.mem.eql(u8, executable, "node")) return "node v24.9.0 first-line\nignored";
        if (std.mem.eql(u8, executable, "pnpm")) return "11.21.0\r\n";
        if (std.mem.eql(u8, executable, "bun")) return if (fixture.old_bun) "1.3.5" else "1.4.1";
        return error.ProbeFailed;
    }

    fn read(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, root: []const u8, path: []const u8, maximum: usize, policy: ws.ReadPolicy) ws.FileError!?[]const u8 {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.Unreadable));
        if (!std.fs.path.isAbsolute(root)) return error.OutsideWorkspace;
        const data = (try fixture.fileBytes(path, policy)) orelse return null;
        if (maximum < data.len) return error.FileTooLarge;
        return data;
    }

    fn fileBytes(fixture: *const Fixture, path: []const u8, policy: ws.ReadPolicy) ws.FileError!?[]const u8 {
        const eql = std.mem.eql;
        if (eql(u8, path, "pnpm-lock.yaml")) return if (fixture.changed_lock) "lockfileVersion: 2" else "lockfileVersion: 1";
        if (eql(u8, path, "bun.lock")) return if (fixture.changed_lock) bun_lock ++ " // changed" else bun_lock;
        if (eql(u8, path, "package.json")) return if (fixture.changed_package) "{\"name\":\"changed\"}" else "{}";
        if (eql(u8, path, ".pnpmfile.cjs")) return error.Unreadable;
        if (eql(u8, path, "patches/a.patch") and fixture.reject_patch) return error.OutsideWorkspace;
        const fixed = [_]struct { path: []const u8, contents: []const u8, own: bool = false }{
            .{ .path = ".pnpmfile.mjs", .contents = "// planning does not run this" },
            .{ .path = "pnpm-workspace.yaml", .contents = "packages: []" },
            .{ .path = ".npmrc", .contents = "registry=https://registry.npmjs.org/" },
            .{ .path = "bunfig.toml", .contents = "[install]\nlinker = \"isolated\"\n" },
            .{ .path = "packages/a/package.json", .contents = "{}", .own = true },
            .{ .path = "packages/z/package.json", .contents = "{}", .own = true },
            .{ .path = "patches/a.patch", .contents = "synthetic patch bytes", .own = true },
        };
        for (fixed) |file| {
            if (!eql(u8, file.path, path)) continue;
            if (file.own and policy != .own_path) return error.OutsideWorkspace;
            return file.contents;
        }
        return null;
    }

    fn toml(context: ?*anyopaque, arena: std.mem.Allocator, _: std.Io, source: []const u8, maximum_depth: usize) model.PackageManagerError!std.json.Value {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.UnsafeConfiguration));
        if (maximum_depth != 32 or !std.mem.startsWith(u8, source, "[install]")) return error.UnsafeConfiguration;
        const safe = "{\"install\":{\"linker\":\"isolated\"}}";
        const unsafe = "{\"install\":{\"security\":{\"scanner\":\"fixture\"}}}";
        return std.json.parseFromSliceLeaky(std.json.Value, arena, if (fixture.invalid_config) unsafe else safe, .{}) catch return error.UnsafeConfiguration;
    }

    fn fetch(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, request: install.Fetch) model.PackageManagerError!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.CommandFailed));
        fixture.fetches += 1;
        if (request.staging) |staging| fixture.last_staging = staging.len;
        if (fixture.change_during_fetch) fixture.changed_lock = true;
    }

    fn link(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: install.Link) model.PackageManagerError!model.Digest {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.CommandFailed));
        fixture.links += 1;
        if (fixture.change_during_link) fixture.changed_package = true;
        return @splat('e');
    }
};

test "Bun staging inventories pinned inputs and refuses unsafe configuration or linked patches" {
    var fixture: Fixture = .{};
    const workspace = fixture.workspace();
    const service = fixture.service(.bun);
    var measured = try workspace.measure(allocator, io, service);
    defer measured.deinit();
    try std.testing.expect(measured.content.pnpmfile == null and measured.content.workspace == null);
    try std.testing.expectEqual(@as(usize, 1), measured.content.patches.?.len);
    var stage = try workspace.bunStaging(allocator, io, service, measured.content);
    defer stage.deinit();
    const names = [_][]const u8{ "bun.lock", "package.json", "bunfig.toml", ".npmrc", "packages/a/package.json", "packages/z/package.json", "patches/a.patch" };
    try std.testing.expectEqual(names.len, stage.files.len);
    for (names, stage.files) |name, file| try std.testing.expectEqualStrings(name, file.path);

    fixture.old_bun = true;
    try std.testing.expectError(error.EnvironmentMismatch, fixture.executor(.bun).fetch(allocator, io, measured.content));
    try std.testing.expectEqual(@as(usize, 0), fixture.fetches);
    fixture.old_bun = false;
    var fetched = try fixture.executor(.bun).fetch(allocator, io, measured.content);
    defer fetched.deinit();
    try std.testing.expectEqual(names.len, fixture.last_staging);

    fixture.reject_patch = true;
    try std.testing.expectError(error.ManifestUnreadable, workspace.measure(allocator, io, service));
    fixture.reject_patch = false;
    fixture.invalid_config = true;
    try std.testing.expectError(error.UnsafeConfiguration, workspace.measure(allocator, io, service));
}

test "package-manager driver sees only verified stages and drift invalidates its receipt" {
    var fixture: Fixture = .{};
    const executor = fixture.executor(.pnpm);
    var content = try executor.workspace.measure(allocator, io, executor.service);
    defer content.deinit();
    try std.testing.expectEqualStrings(".pnpmfile.mjs", content.content.pnpmfile.?.path);
    try std.testing.expectEqualStrings("pnpm-workspace.yaml", content.content.workspace.?.path);
    fixture.changed_lock = true;
    try std.testing.expectError(error.InputDrift, executor.fetch(allocator, io, content.content));
    try std.testing.expectEqual(@as(usize, 0), fixture.fetches);
    fixture.changed_lock = false;
    fixture.change_during_fetch = true;
    try std.testing.expectError(error.InputDrift, executor.fetch(allocator, io, content.content));
    try std.testing.expectEqual(@as(usize, 1), fixture.fetches);
    fixture.change_during_fetch = false;
    fixture.changed_lock = false;
    var store = try executor.fetch(allocator, io, content.content);
    defer store.deinit();
    var forged = store.manifest;
    forged.digest = @splat('f');
    try std.testing.expectError(error.EnvironmentMismatch, executor.link(allocator, io, content.content, forged));
    try std.testing.expectEqual(@as(usize, 0), fixture.links);
    const linked = try executor.link(allocator, io, content.content, store.manifest);
    try std.testing.expect(linked.linked);
    try std.testing.expectEqual(store.manifest.digest, linked.store);
    fixture.change_during_link = true;
    try std.testing.expectError(error.InputDrift, executor.link(allocator, io, content.content, store.manifest));
    try std.testing.expectEqual(@as(usize, 2), fixture.links);
}

test "install graph has one manager-specific fetch and an irreversible link" {
    var pnpm = try install.compile(allocator, .standard, "plan", .pnpm);
    defer pnpm.deinit();
    var bun = try install.compile(allocator, .standard, "plan", .bun);
    defer bun.deinit();
    for ([_]@TypeOf(pnpm){ pnpm, bun }, [_][]const u8{ install.pnpm_fetch_tag, install.bun_fetch_tag }) |compiled, fetched| {
        try std.testing.expectEqualStrings(install.install_tag, compiled.flow);
        try std.testing.expectEqual(@as(usize, 3), compiled.nodes.len);
        try std.testing.expectEqualStrings("measure", compiled.nodes[0].id);
        try std.testing.expectEqualStrings("fetch", compiled.nodes[1].id);
        try std.testing.expectEqualStrings("link", compiled.nodes[2].id);
        const material = try json.object(compiled.nodes[1].material.body);
        try std.testing.expectEqualStrings(fetched, try json.field(material, "action"));
        try std.testing.expectEqual(@as(usize, 2), compiled.nodes[2].material.inputs.len);
        try std.testing.expect(compiled.nodes[2].material.kind == .irreversible);
        for (compiled.nodes) |node| try std.testing.expect(node.effects.boundary_mode == .expected);
    }
}

test "the authored install flow accepts only declared manager names before recording nodes" {
    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    const arena = memory.allocator();
    var author: install.FlowDeclaration = .{ .plan_id = "authored" };
    const flow = author.service();
    const unsupported = try std.json.parseFromSliceLeaky(std.json.Value, arena, "{\"manager\":\"npm\"}", .{});
    try std.testing.expectError(error.InvalidPayload, flow.encode_payload(flow.context, arena, io, unsupported));
    const supplied = try std.json.parseFromSliceLeaky(std.json.Value, arena, "{\"manager\":\"bun\",\"root\":\"unused\"}", .{});
    const encoded = try flow.encode_payload(flow.context, arena, io, supplied);
    try std.testing.expectEqual(@as(usize, 1), encoded.object.count());
    var compiled = try flow.body(flow.context, allocator, io, .standard, encoded);
    defer compiled.deinit();
    try std.testing.expectEqualStrings("authored", compiled.plan_id);
    try std.testing.expectEqualStrings(install.bun_fetch_tag, try json.field(compiled.nodes[1].material.body.object, "action"));
}
