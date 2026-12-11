//! Pure install graph authoring and verified, injected fetch/link boundaries.
const std = @import("std");
const crypto = @import("../crypto.zig");
const flow = @import("../flow.zig");
const plan = @import("../plan.zig");
const json = @import("../rpc/json.zig");
const package_manager = @import("package_manager.zig");
const model = @import("model.zig");
const ws = @import("workspace.zig");
const runtime = @import("runtime.zig");

const Allocator = std.mem.Allocator;
const Error = model.PackageManagerError;
const Declaration = plan.file_set.Declaration;
pub const Content = ws.Content;
pub const LinkManifest = struct { store: model.Digest, manifest: model.Digest, linked: bool = true };
pub const install_tag = "smithers-build/install";
pub const measure_tag = install_tag ++ "/measure";
pub const pnpm_fetch_tag = install_tag ++ "/fetch/pnpm";
pub const bun_fetch_tag = install_tag ++ "/fetch/bun";
pub const link_tag = install_tag ++ "/link";
pub const max_rounds = 1;

const patches: Declaration = .{ .glob = .{ .include = &.{"**/*.patch"}, .exclude = &.{ "**/node_modules/**", ".flows/**" } } };
const manifests: Declaration = .{ .glob = .{ .include = &.{"**/package.json"}, .exclude = &.{ "**/node_modules/**", ".flows/**" } } };
const measure_inputs = [_]Declaration{
    .{ .path = ".npmrc" },                .{ .path = "bun.lock" },              .{ .path = model.bunfig_name },     .{ .path = "pnpm-lock.yaml" },
    .{ .path = model.pnpmfile_names[0] }, .{ .path = model.pnpmfile_names[1] }, .{ .path = "pnpm-workspace.yaml" }, patches,
};
const pnpm_inputs = [_]Declaration{
    .{ .path = "pnpm-lock.yaml" },        .{ .path = ".npmrc" },              .{ .path = model.pnpmfile_names[0] },
    .{ .path = model.pnpmfile_names[1] }, .{ .path = "pnpm-workspace.yaml" },
};
const bun_inputs = [_]Declaration{
    .{ .path = "bun.lock" },     .{ .path = ".npmrc" }, .{ .path = model.bunfig_name },
    .{ .path = "package.json" }, manifests,             patches,
};
const link_inputs = measure_inputs ++ [_]Declaration{ .{ .path = "package.json" }, manifests };
const capabilities = [_][]const u8{ "fs:read:**", "fs:write:**", "net:get:**", "net:post:**", "proc:spawn:**" };

/// Records one measure/fetch/link round. No workspace, runtime, or driver is consulted.
pub fn compile(allocator: Allocator, digest: crypto.Digest, plan_id: []const u8, manager: model.Name) plan.Error!plan.Plan {
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const fetch = if (manager == .pnpm) pnpm_fetch_tag else bun_fetch_tag;
    return plan.compile(allocator, digest, .{
        .plan_id = plan_id,
        .flow = install_tag,
        .nodes = &.{
            .{
                .id = "measure",
                .material = .{ .body = try body(arena, measure_tag, manager), .capabilities = &capabilities },
                .effects = .{ .reads = &measure_inputs, .boundary_mode = .expected },
            },
            .{
                .id = "fetch",
                .material = .{ .body = try body(arena, fetch, manager), .inputs = &.{.{ .ref = .{ .from = "measure" } }}, .capabilities = &capabilities },
                .effects = .{
                    .reads = if (manager == .pnpm) &pnpm_inputs else &bun_inputs,
                    .writes = &.{.{ .tree_artifact = model.storeDirectory(manager) }},
                    .boundary_mode = .expected,
                },
            },
            .{
                .id = "link",
                .material = .{
                    .kind = .irreversible,
                    .body = try body(arena, link_tag, manager),
                    .inputs = &.{ .{ .ref = .{ .from = "measure" } }, .{ .ref = .{ .from = "fetch" } } },
                    .capabilities = &capabilities,
                },
                .effects = .{
                    .reads = &link_inputs,
                    .writes = &.{.{ .glob = .{ .include = &.{ "**/node_modules", "**/node_modules/**" } } }},
                    .boundary_mode = .expected,
                },
            },
        },
    });
}

pub const FlowDeclaration = struct {
    plan_id: []const u8,

    /// The declaration and plan ID outlive the returned Flow.
    pub fn service(declaration: *FlowDeclaration) flow.Flow {
        return .{ .tag = install_tag, .context = declaration, .body = compileFlow, .encode_payload = encode };
    }

    fn compileFlow(context: ?*anyopaque, allocator: Allocator, _: std.Io, digest: crypto.Digest, payload: std.json.Value) flow.FlowError!plan.Plan {
        const declaration: *const FlowDeclaration = @ptrCast(@alignCast(context orelse return error.InvalidFlow));
        return compile(allocator, digest, declaration.plan_id, try managerFromPayload(payload));
    }

    fn encode(_: ?*anyopaque, arena: Allocator, _: std.Io, payload: std.json.Value) flow.FlowError!std.json.Value {
        const manager = try managerFromPayload(payload);
        var value: std.json.ObjectMap = .{};
        try value.put(arena, "manager", .{ .string = @tagName(manager) });
        return .{ .object = value };
    }
};

fn managerFromPayload(payload: std.json.Value) error{InvalidPayload}!model.Name {
    const object = try json.object(payload);
    const value = try json.field(object, "manager");
    return std.meta.stringToEnum(model.Name, value) orelse error.InvalidPayload;
}

fn body(arena: Allocator, action: []const u8, manager: model.Name) Allocator.Error!std.json.Value {
    var value: std.json.ObjectMap = .{};
    try value.put(arena, "action", .{ .string = action });
    try value.put(arena, "manager", .{ .string = @tagName(manager) });
    return .{ .object = value };
}

pub const Fetch = struct {
    service: package_manager.Service,
    version: []const u8,
    content: Content,
    staging: ?[]const model.FileInput,
};

pub const Link = struct {
    service: package_manager.Service,
    version: []const u8,
    content: Content,
    store: package_manager.StoreManifest,
};

pub const Driver = struct {
    context: ?*anyopaque,
    /// Populates the declared store. The driver pins staging reads to the supplied
    /// identities and keeps the project's linked tree outside the fetch boundary.
    fetch: *const fn (?*anyopaque, Allocator, std.Io, Fetch) Error!void,
    /// Reconciles the linked tree from the verified store and returns its manager evidence.
    link: *const fn (?*anyopaque, Allocator, std.Io, Link) Error!model.Digest,
};

pub const Fetched = struct {
    arena: std.heap.ArenaAllocator,
    manifest: package_manager.StoreManifest,

    pub fn deinit(fetched: *Fetched) void {
        fetched.arena.deinit();
        fetched.* = undefined;
    }
};

pub const Executor = struct {
    workspace: ws.Workspace,
    service: package_manager.Service,
    runtime: runtime.Service,
    driver: Driver,

    pub fn fetch(executor: Executor, allocator: Allocator, io: std.Io, measured: Content) Error!Fetched {
        var memory: std.heap.ArenaAllocator = .init(allocator);
        errdefer memory.deinit();
        const arena = memory.allocator();
        const version = try executor.environment(arena, io);
        var before = try executor.workspace.verify(allocator, io, executor.service, measured);
        defer before.deinit();
        var stage: ?ws.Staging = if (executor.service.name == .bun) try executor.workspace.bunStaging(allocator, io, executor.service, before.content) else null;
        defer if (stage) |*staging| staging.deinit();
        try executor.driver.fetch(executor.driver.context, arena, io, .{
            .service = executor.service,
            .version = version,
            .content = before.content,
            .staging = if (stage) |inventory| inventory.files else null,
        });
        var after = try executor.workspace.verify(allocator, io, executor.service, measured);
        defer after.deinit();
        const platform = if (executor.selectedPlatform()) |value| try copyPlatform(arena, value) else null;
        const prepared = try executor.manifest(arena, try arena.dupe(u8, version), platform, after.content);
        return .{ .arena = memory, .manifest = prepared };
    }

    pub fn link(executor: Executor, allocator: Allocator, io: std.Io, measured: Content, store: package_manager.StoreManifest) Error!LinkManifest {
        var memory: std.heap.ArenaAllocator = .init(allocator);
        defer memory.deinit();
        const arena = memory.allocator();
        const version = try executor.environment(arena, io);
        const platform = executor.selectedPlatform();
        if (store.manager != executor.service.name or !std.mem.eql(u8, store.managerVersion, version) or !platformsEqual(store.platform, platform)) return error.EnvironmentMismatch;
        var before = try executor.workspace.verify(allocator, io, executor.service, measured);
        defer before.deinit();
        const identity = try executor.manifest(arena, version, platform, before.content);
        if (!std.mem.eql(u8, &identity.digest, &store.digest)) return error.EnvironmentMismatch;
        const package = try executor.workspace.packageJson(allocator, io, executor.service.root);
        const evidence = try executor.driver.link(executor.driver.context, arena, io, .{
            .service = executor.service,
            .version = version,
            .content = before.content,
            .store = store,
        });
        var after = try executor.workspace.verify(allocator, io, executor.service, measured);
        defer after.deinit();
        const linked = executor.workspace.packageJson(allocator, io, executor.service.root) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |other| return other,
            else => return error.InputDrift,
        };
        if (!ws.fileEqual(package, linked)) return error.InputDrift;
        return .{ .store = store.digest, .manifest = try package_manager.linkedTreeManifest(arena, executor.workspace.digest, .{
            .store_digest = store.digest,
            .package_json_digest = package.digest,
            .manager_evidence = evidence,
        }) };
    }

    fn environment(executor: Executor, arena: Allocator, io: std.Io) Error![]const u8 {
        try executor.service.validate();
        _ = executor.runtime.verify(arena, io) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |other| return other,
            else => return error.EnvironmentMismatch,
        };
        return executor.service.verify(arena, io);
    }

    fn selectedPlatform(executor: Executor) ?model.Platform {
        return if (executor.service.platform_sensitive) executor.runtime.platform else null;
    }

    fn manifest(executor: Executor, arena: Allocator, version: []const u8, selected_platform: ?model.Platform, content: Content) Error!package_manager.StoreManifest {
        return package_manager.storeManifest(arena, executor.workspace.digest, .{
            .manager = executor.service.name,
            .manager_version = version,
            .platform = selected_platform,
            .lockfile_digest = content.lockfile.digest,
            .npmrc_digest = fileDigest(content.npmrc),
            .pnpmfile_digest = fileDigest(content.pnpmfile),
            .workspace_digest = fileDigest(content.workspace),
            .bunfig_digest = fileDigest(content.bunfig),
            .patches = content.patches orelse &.{},
        });
    }
};

fn fileDigest(value: ?model.FileInput) ?model.Digest {
    return if (value) |file| file.digest else null;
}

fn copyPlatform(arena: Allocator, value: model.Platform) Allocator.Error!model.Platform {
    return .{
        .os = try arena.dupe(u8, value.os),
        .arch = try arena.dupe(u8, value.arch),
        .libc = if (value.libc) |libc| try arena.dupe(u8, libc) else null,
    };
}

fn platformsEqual(a: ?model.Platform, b: ?model.Platform) bool {
    return if (a) |left| left.eql(b orelse return false) else b == null;
}
