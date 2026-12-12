//! First-found flow registry with immutable refresh snapshots and verified body reads.
const std = @import("std");
const crypto = @import("crypto.zig");
pub const descriptor = @import("registry/descriptor.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
pub const Descriptor = descriptor.Descriptor;
pub const discovery = @import("registry/discovery.zig");
pub const execution_snapshot = @import("registry/execution_snapshot.zig");
pub const execution_snapshot_publish = @import("registry/execution_snapshot_publish.zig");
pub const execution_snapshot_restore = @import("registry/execution_snapshot_restore.zig");
pub const snapshot_lease = @import("registry/snapshot_lease.zig");
pub const lockfiles = @import("registry/lockfiles.zig");
pub const module_resolver = @import("registry/module_resolver.zig");
pub const module_closure = @import("registry/module_closure.zig");
pub const module_scan = @import("registry/module_scan.zig");
pub const module_scan_verify = @import("registry/module_scan_verify.zig");
pub const module_metadata = @import("registry/module_metadata.zig");
pub const module_projector = @import("registry/module_projector.zig");
pub const module_projector_files = @import("registry/module_projector_files.zig");
pub const local_module = @import("registry/local_module.zig");
pub const pack = @import("registry/pack.zig");
pub const module_resolver_files = @import("registry/module_resolver_files.zig");
pub const markdown = @import("registry/markdown.zig");
pub const LocalDiscovery = @import("registry/local.zig").LocalDiscovery;
pub const DiscoveryError = Allocator.Error || std.Io.Cancelable || error{ RootMissing, ReadFailed, InvalidRoot, LimitExceeded, Unknown };
pub const RegistryError = Allocator.Error || std.Io.Cancelable || error{
    NotFound,
    SystemCollision,
    BodyUnavailable,
    ExecutionChanged,
    NotPromptFlow,
    InvalidPack,
    IncompatiblePack,
    UnreadablePackRange,
    InvalidDescriptor,
    DigestFailed,
    RegistryClosed,
};
pub const RegistryFailure = DiscoveryError || RegistryError;
pub const discovery_tag = "flows/registry/DiscoveryError";
pub const registry_tag = "flows/registry/RegistryError";
pub const max_entry_bytes = 4 * 1024 * 1024;

pub const WarningCode = enum {
    missing_description,
    invalid_description,
    missing_name,
    invalid_name,
    directory_name_mismatch,
    name_field_ignored,
    unknown_frontmatter_key,
    unknown_pack_key,
    invalid_allowed_tools,
    invalid_capabilities,
    invalid_budget,
    invalid_deadline,
    unprojectable_authority,
    invalid_model_invocation,
    invalid_model,
    invalid_placement,
    invalid_sandbox,
    invalid_compatibility,
    invalid_license,
    invalid_metadata,
    non_serializable_frontmatter,
    invalid_effect_declaration,
    invalid_effect_tier,
    unsupported_input_schema,
    unsupported_module_metadata,
    multiple_entry_files,
    duplicate_name,
    frontmatter_parse_error,
    root_level_entry,
    shadowed,
    symlink_cycle,
    outside_root,
    max_depth_exceeded,
    entry_too_large,
    unreadable,
    retired_root,
};

pub const Warning = struct { code: WarningCode, path: []const u8, name: ?[]const u8 = null, message: []const u8 };
pub const Source = struct {
    name: []const u8,
    root: []const u8,
    naming: enum { path, frontmatter } = .path,
    system: bool = false,
    optional_root: bool = false,
    skills_only: bool = false,
    confinement_root: ?[]const u8 = null,
    lockfile_root: ?[]const u8 = null,
    retired_root: ?[]const u8 = null,
    undeclared_capabilities: enum { all, none } = .all,
};

pub const SourceScan = struct { entries: []const Json = &.{}, warnings: []const Warning = &.{} };

pub const Discovery = struct {
    context: ?*anyopaque,
    /// Static discovery supplies bounded metadata without invoking flow bodies.
    scan: *const fn (?*anyopaque, Allocator, std.Io, Source) DiscoveryError!SourceScan,

    pub const service_id = "flows/registry/Discovery";
};

pub const LockfileReadError = lockfiles.LockfileError || error{LockfileScopeDenied};

/// The root is an absolute caller-configured path. The host must use its
/// scoped filesystem authority to open that directory and measure its locks.
pub const MeasureLockfiles = *const fn (?*anyopaque, Allocator, std.Io, []const u8, crypto.Digest) LockfileReadError![64]u8;

pub const BodyReader = struct {
    context: ?*anyopaque,
    /// Rechecks confinement and reads the bytes from the pinned target. A path
    /// may be the descriptor's file URL or an absolute native path.
    read: *const fn (?*anyopaque, Allocator, std.Io, []const u8, []const u8, usize) RegistryError![]u8,
    lockfiles: ?MeasureLockfiles = null,
};

pub const Body = struct {
    bytes: []u8,
    kind: descriptor.Kind,

    pub fn deinit(body: *Body, allocator: Allocator) void {
        allocator.free(body.bytes);
        body.* = undefined;
    }
};

const LockfileScope = struct { absolute: []const u8, locator: []const u8, digest: [64]u8 };

const Snapshot = struct {
    arena: std.heap.ArenaAllocator,
    refs: std.atomic.Value(usize) = .init(1),
    entries: []Descriptor = &.{},
    warnings: []Warning = &.{},
    by_name: std.StringHashMapUnmanaged(usize) = .empty,
    lockfile_scopes: std.StringHashMapUnmanaged(LockfileScope) = .empty,
    has_lockfile_sources: bool = false,
    visible: []Descriptor = &.{},

    fn retain(snapshot: *Snapshot) void {
        _ = snapshot.refs.fetchAdd(1, .monotonic);
    }

    fn release(snapshot: *Snapshot) void {
        if (snapshot.refs.fetchSub(1, .acq_rel) != 1) return;
        const allocator = snapshot.arena.child_allocator;
        snapshot.arena.deinit();
        allocator.destroy(snapshot);
    }
};

/// Owns one reference to an immutable registry snapshot.
pub const View = struct {
    snapshot: *Snapshot,

    pub fn deinit(view: *View) void {
        view.snapshot.release();
        view.* = undefined;
    }

    pub fn entries(view: View) []const Descriptor {
        return view.snapshot.entries;
    }

    pub fn visible(view: View) []const Descriptor {
        return view.snapshot.visible;
    }

    pub fn warnings(view: View) []const Warning {
        return view.snapshot.warnings;
    }

    pub fn get(view: View, name: []const u8) RegistryError!*const Descriptor {
        const offset = view.snapshot.by_name.get(name) orelse return error.NotFound;
        return &view.snapshot.entries[offset];
    }
};

pub const Registry = struct {
    allocator: Allocator,
    io: std.Io,
    digest: crypto.Digest,
    discovery: Discovery,
    reader: BodyReader,
    refresh_gate: std.Io.Mutex = .init,
    mutex: std.Io.Mutex = .init,
    active: ?*Snapshot = null,

    pub const service_id = "flows/registry/Registry";

    pub fn init(allocator: Allocator, io: std.Io, digest: crypto.Digest, scanner: Discovery, reader: BodyReader, ordered: []const Source) RegistryFailure!Registry {
        var registry: Registry = .{ .allocator = allocator, .io = io, .digest = digest, .discovery = scanner, .reader = reader };
        try registry.refresh(ordered);
        return registry;
    }

    /// Caller must stop refreshes before destroying the registry. Outstanding
    /// views retain their snapshots and may be released later.
    pub fn deinit(registry: *Registry) void {
        if (registry.active) |snapshot| snapshot.release();
        registry.* = undefined;
    }

    pub fn view(registry: *Registry) RegistryError!View {
        try registry.mutex.lock(registry.io);
        defer registry.mutex.unlock(registry.io);
        const snapshot = registry.active orelse return error.RegistryClosed;
        snapshot.retain();
        return .{ .snapshot = snapshot };
    }

    pub fn refresh(registry: *Registry, sources: []const Source) RegistryFailure!void {
        try registry.refresh_gate.lock(registry.io);
        defer registry.refresh_gate.unlock(registry.io);
        const fresh = try registry.buildSnapshot(sources);
        errdefer fresh.release();
        try registry.mutex.lock(registry.io);
        const prior = registry.active;
        registry.active = fresh;
        registry.mutex.unlock(registry.io);
        if (prior) |snapshot| snapshot.release();
    }

    fn buildSnapshot(registry: *Registry, sources: []const Source) RegistryFailure!*Snapshot {
        const snapshot = try registry.allocator.create(Snapshot);
        snapshot.* = .{ .arena = .init(registry.allocator) };
        errdefer snapshot.release();
        const owned = snapshot.arena.allocator();
        var results: std.ArrayList(Descriptor) = .empty;
        var filtered: std.ArrayList(Descriptor) = .empty;
        var notices: std.ArrayList(Warning) = .empty;
        for (sources) |source| {
            var scratch: std.heap.ArenaAllocator = .init(registry.allocator);
            defer scratch.deinit();
            const batch = registry.discovery.scan(registry.discovery.context, scratch.allocator(), registry.io, source) catch |err| switch (err) {
                error.RootMissing => if (source.optional_root) continue else return err,
                else => return err,
            };
            for (batch.warnings) |notice| try notices.append(owned, .{
                .code = notice.code,
                .path = try owned.dupe(u8, notice.path),
                .name = if (notice.name) |name| try owned.dupe(u8, name) else null,
                .message = try owned.dupe(u8, notice.message),
            });
            const lockfile_scope = if (source.lockfile_root) |root| struct { absolute: []const u8, locator: []const u8 }{
                .locator = try discovery.lockfileLocator(owned, source.root, root),
                .absolute = try owned.dupe(u8, root),
            } else null;
            if (lockfile_scope != null) snapshot.has_lockfile_sources = true;
            for (batch.entries) |item| {
                const name = try descriptor.requiredString(item, "name");
                if (snapshot.by_name.contains(name)) {
                    if (source.system) return error.SystemCollision;
                    try notices.append(owned, .{
                        .code = .duplicate_name,
                        .path = try owned.dupe(u8, try descriptor.requiredString(item, "path")),
                        .name = try owned.dupe(u8, name),
                        .message = "Duplicate flow name; keeping the first entry",
                    });
                    continue;
                }
                const entry = try Descriptor.admit(owned, item);
                if (lockfile_scope) |scope| {
                    const recorded = (try descriptor.lockfileIdentity(entry.value)) orelse return error.InvalidDescriptor;
                    if (!std.mem.eql(u8, entry.root, source.root) or !std.mem.eql(u8, entry.source, source.name) or
                        !std.mem.eql(u8, recorded.root, scope.locator)) return error.InvalidDescriptor;
                    try snapshot.lockfile_scopes.put(owned, entry.name, .{
                        .absolute = scope.absolute,
                        .locator = scope.locator,
                        .digest = recorded.digest,
                    });
                }
                try snapshot.by_name.put(owned, entry.name, results.items.len);
                try results.append(owned, entry);
                if (entry.model_invocable) try filtered.append(owned, entry);
            }
        }
        snapshot.entries = results.items;
        snapshot.warnings = notices.items;
        snapshot.visible = filtered.items;
        return snapshot;
    }

    pub fn loadBody(registry: *const Registry, allocator: Allocator, entry: Descriptor, expected_execution: ?[64]u8) RegistryError!Body {
        const pinned = entry.content_digest orelse return error.BodyUnavailable;
        if (expected_execution) |expected| {
            const actual = (try entry.executionDigest(allocator, registry.digest)) orelse return error.ExecutionChanged;
            if (!std.mem.eql(u8, &actual, &expected)) return error.ExecutionChanged;
        }
        try registry.verifyLockfiles(allocator, entry);
        const bytes = try registry.reader.read(registry.reader.context, allocator, registry.io, entry.root, entry.body_path, max_entry_bytes);
        errdefer allocator.free(bytes);
        if (bytes.len > max_entry_bytes) return error.BodyUnavailable;
        const actual = registry.digest.digest(bytes) catch return error.DigestFailed;
        if (!std.mem.eql(u8, &actual, &pinned)) return error.BodyUnavailable;
        return .{ .bytes = bytes, .kind = entry.body_kind };
    }

    fn verifyLockfiles(registry: *const Registry, allocator: Allocator, entry: Descriptor) RegistryError!void {
        const recorded = try descriptor.lockfileIdentity(entry.value);
        var current = try @constCast(registry).view();
        defer current.deinit();
        if (current.snapshot.has_lockfile_sources) {
            // An undiscovered alias cannot bypass a configured lockfile scope.
            const trusted = current.get(entry.name) catch return error.BodyUnavailable;
            if (!std.mem.eql(u8, entry.root, trusted.root) or !std.mem.eql(u8, entry.source, trusted.source) or
                !std.mem.eql(u8, entry.path, trusted.path) or !std.mem.eql(u8, entry.body_path, trusted.body_path)) return error.BodyUnavailable;
        }
        const scope = current.snapshot.lockfile_scopes.get(entry.name) orelse {
            if (recorded != null) return error.BodyUnavailable;
            return;
        };
        const locked = recorded orelse return error.BodyUnavailable;
        if (!std.mem.eql(u8, locked.root, scope.locator) or !std.mem.eql(u8, &locked.digest, &scope.digest)) return error.BodyUnavailable;
        const measure = registry.reader.lockfiles orelse return error.BodyUnavailable;
        const measured = measure(registry.reader.context, allocator, registry.io, scope.absolute, registry.digest) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled, error.DigestFailed => |host| return host,
            else => return error.BodyUnavailable,
        };
        if (!std.mem.eql(u8, &measured, &locked.digest)) return error.BodyUnavailable;
    }
};

test {
    _ = LocalDiscovery;
    _ = markdown;
}

test {
    _ = descriptor;
    _ = discovery;
    _ = execution_snapshot;
    _ = execution_snapshot_publish;
    _ = execution_snapshot_restore;
    _ = snapshot_lease;
    _ = lockfiles;
    _ = module_resolver;
    _ = module_closure;
    _ = module_scan;
    _ = module_scan_verify;
    _ = module_metadata;
    _ = module_projector;
    _ = module_projector_files;
    _ = pack;
    _ = @import("registry/lockfile_scope_conformance.zig");
}

test "registry keeps source order, refuses system collisions, and leaves old views usable" {
    const Fixture = struct {
        changed: bool = false,
        reads: usize = 0,

        fn scan(_: ?*anyopaque, allocator: Allocator, _: std.Io, source: Source) DiscoveryError!SourceScan {
            if (std.mem.eql(u8, source.name, "absent")) return error.RootMissing;
            const digest = crypto.Digest.standard.digest("hello") catch return error.Unknown;
            const wire = try std.fmt.allocPrint(allocator,
                \\{{"name":"fixture","description":"","path":"{s}/fixture/flow.zig",
                \\  "body":{{"_tag":"Module","path":"{s}/fixture/flow.zig","contentDigest":"{s}"}},
                \\  "input":{{"_tag":"Module","path":"{s}/fixture/flow.zig","field":"input"}},
                \\  "output":{{"_tag":"None"}},
                \\  "effects":{{"reads":[],"writes":[],"mode":"hermetic","onConflict":"fail","tier":"sealed"}},
                \\  "frontmatter":{{}},"flows":[],"capabilities":["memory:read:z","memory:read:a"],
                \\  "model":{{"_id":"Option","_tag":"None"}},"placement":{{"_id":"Option","_tag":"None"}},
                \\  "modelInvocable":true,"provenance":{{"root":"{s}","source":"project"}}}}
            , .{ source.root, source.root, &digest, source.root, source.root });
            const item = std.json.parseFromSliceLeaky(Json, allocator, wire, .{}) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.Unknown,
            };
            const output = try allocator.alloc(Json, 1);
            output[0] = item;
            return .{ .entries = output };
        }

        fn read(context: ?*anyopaque, allocator: Allocator, _: std.Io, root: []const u8, path: []const u8, limit: usize) RegistryError![]u8 {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            if (!std.mem.startsWith(u8, path, root) or limit < 5) return error.BodyUnavailable;
            fixture.reads += 1;
            return allocator.dupe(u8, if (fixture.changed) "stale" else "hello");
        }
    };
    const allocator = std.testing.allocator;
    var fixture: Fixture = .{};
    const first: Source = .{ .name = "main", .root = "/main" };
    const second: Source = .{ .name = "other", .root = "/other" };
    var registry = try Registry.init(allocator, std.testing.io, .standard, .{
        .context = null,
        .scan = Fixture.scan,
    }, .{ .context = &fixture, .read = Fixture.read }, &.{ first, second });
    defer registry.deinit();
    var old = try registry.view();
    defer old.deinit();
    try std.testing.expectEqual(@as(usize, 1), old.entries().len);
    try std.testing.expectEqual(@as(usize, 1), old.visible().len);
    try std.testing.expectEqual(WarningCode.duplicate_name, old.warnings()[0].code);
    const prior = (try old.get("fixture")).*;
    const execution = (try prior.executionDigest(allocator, .standard)).?;
    const declaration = try prior.declarationDigest(allocator, .standard);
    var body = try registry.loadBody(allocator, prior, execution);
    defer body.deinit(allocator);
    try std.testing.expectEqualStrings("hello", body.bytes);
    fixture.changed = true;
    try std.testing.expectError(error.BodyUnavailable, registry.loadBody(allocator, prior, execution));
    try std.testing.expectError(error.ExecutionChanged, registry.loadBody(allocator, prior, @splat('0')));
    try std.testing.expectEqual(@as(usize, 2), fixture.reads);

    var reserved = second;
    reserved.system = true;
    try std.testing.expectError(error.SystemCollision, registry.refresh(&.{ first, reserved }));
    var retained = try registry.view();
    defer retained.deinit();
    try std.testing.expectEqualStrings("/main", (try retained.get("fixture")).root);

    try registry.refresh(&.{ .{ .name = "absent", .root = "/absent", .optional_root = true }, second });
    var fresh = try registry.view();
    defer fresh.deinit();
    const moved = (try fresh.get("fixture")).*;
    try std.testing.expectEqualStrings("/other", moved.root);
    try std.testing.expectEqualStrings("/main", (try old.get("fixture")).root);
    try std.testing.expectEqual(execution, (try moved.executionDigest(allocator, .standard)).?);
    const moved_declaration = try moved.declarationDigest(allocator, .standard);
    try std.testing.expect(!std.mem.eql(u8, &declaration, &moved_declaration));
}
