//! Static pack manifest, content identity, and discovery ordering.
const std = @import("std");
const registry = @import("../registry.zig");
const crypto = @import("../crypto.zig");
const canonical = @import("../canonical.zig");
const unicode = @import("../capability/resource.zig");
const file_service = @import("module_resolver_files.zig");
const scope = @import("module_projector_files.zig");
const range = @import("pack_range.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;

pub const manifest_name = "pack.json";
pub const max_manifest_bytes = 1024 * 1024;
pub const max_paths = 4096;
const max_files = 32_768;
const empty_paths: []const []const u8 = &.{};

pub const HostError = Allocator.Error || Io.Cancelable;
pub const PackError = error{ InvalidPack, IncompatiblePack, UnreadablePackRange };
pub const Manifest = struct {
    name: []const u8,
    version: []const u8,
    flows: []const []const u8,
    skills: ?[]const []const u8 = null,
    requires: ?Requires = null,
};
pub const Requires = struct { smithers: []const u8 };
pub const Origin = enum { local, installed };
pub const Installed = struct {
    manifest: Manifest,
    dir: []const u8,
    origin: Origin,
    warnings: []const registry.Warning = &.{},
};
pub const Read = struct { manifest: Manifest, dir: []const u8, warnings: []const registry.Warning };
pub const File = struct { path: []const u8, contents: []const u8 };

pub const Failure = struct {
    code: enum { invalid_pack, unreadable_pack_range, incompatible_pack },
    module: []const u8 = "Pack",
    method: []const u8,
    path: []const u8,
    message: []const u8,
    cause: ?anyerror = null,

    pub fn typed(self: Failure) PackError {
        return switch (self.code) {
            .invalid_pack => error.InvalidPack,
            .unreadable_pack_range => error.UnreadablePackRange,
            .incompatible_pack => error.IncompatiblePack,
        };
    }
};

pub fn Result(comptime T: type) type {
    return union(enum) { ok: T, failure: Failure };
}

pub const Access = struct {
    context: ?*anyopaque,
    /// Verify that the exact logical root names the caller's pinned authority.
    root: *const fn (?*anyopaque, Allocator, Io, []const u8) file_service.Error!void,
    /// Read only the fixed pack.json leaf, with caller-owned bytes.
    read_manifest: *const fn (?*anyopaque, Allocator, Io, []const u8, usize) file_service.Error!?[]u8,
    /// An absent leaf may be reported only after proving the applicable
    /// authority. Escaping, denied and unreadable paths carry typed failures.
    source: *const fn (?*anyopaque, Allocator, Io, []const u8, []const u8) file_service.Error!file_service.Kind,
    /// Read an exact pack-relative file under current authority.
    read_body: ?*const fn (?*anyopaque, Allocator, Io, []const u8, []const u8, usize) file_service.Error!?[]u8 = null,
};

/// Uses an operator-owned, canonical native directory and its same per-file
/// grant service. The real descriptor is owned by the borrowed Scope.
pub const ScopedAccess = struct {
    pinned: *scope.Scope,

    pub fn service(self: *ScopedAccess) Access {
        return .{ .context = self, .root = root, .read_manifest = manifest, .source = source, .read_body = body };
    }

    fn root(context: ?*anyopaque, allocator: Allocator, io: Io, label: []const u8) file_service.Error!void {
        const self: *ScopedAccess = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        if (!std.mem.eql(u8, self.pinned.root_label, label)) return error.PermissionDenied;
        try self.pinned.checkAuthority(allocator, io, "");
        try self.pinned.bindLocal(io, label, self.pinned.ceiling, self.pinned.grants);
    }

    fn manifest(context: ?*anyopaque, allocator: Allocator, io: Io, label: []const u8, limit: usize) file_service.Error!?[]u8 {
        return body(context, allocator, io, label, manifest_name, limit);
    }

    fn body(context: ?*anyopaque, allocator: Allocator, io: Io, label: []const u8, relative: []const u8, limit: usize) file_service.Error!?[]u8 {
        const self: *ScopedAccess = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        if (!validRelative(relative)) return error.InvalidModulePath;
        try root(context, allocator, io, label);
        const fs = self.pinned.service();
        return fs.read(fs.context, allocator, io, relative, limit);
    }

    fn source(context: ?*anyopaque, allocator: Allocator, io: Io, label: []const u8, relative: []const u8) file_service.Error!file_service.Kind {
        const self: *ScopedAccess = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        if (!validRelative(relative)) return error.InvalidModulePath;
        try root(context, allocator, io, label);
        const fs = self.pinned.service();
        return fs.kind(fs.context, io, relative);
    }
};

/// Read and project the Effect Manifest schema. The caller supplies the arena
/// for the owned manifest values and diagnostics.
pub fn read(allocator: Allocator, io: Io, access: Access, dir: []const u8) HostError!Result(Read) {
    try io.checkCancel();
    const label = canonicalRoot(allocator, dir) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .failure = try failure(allocator, .invalid_pack, "read", dir, err, "the pack root must be an absolute path") },
    };
    const location = try join(allocator, label, manifest_name);
    access.root(access.context, allocator, io, label) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |host| return host,
        else => return .{ .failure = try readFailure(allocator, location, err) },
    };
    const input = access.read_manifest(access.context, allocator, io, label, max_manifest_bytes) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |host| return host,
        else => return .{ .failure = try readFailure(allocator, location, err) },
    } orelse return .{ .failure = try readFailure(allocator, location, error.FileNotFound) };
    defer allocator.free(input);
    if (input.len > max_manifest_bytes) return .{ .failure = try readFailure(allocator, location, error.ModuleFileTooLarge) };

    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const a = scratch.allocator();
    const text = @import("module_closure.zig").decode(a, input, max_manifest_bytes) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .failure = try malformed(allocator, location, err) },
    };
    const parsed = boundedJson(a, text) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .failure = try malformed(allocator, location, err) },
    };
    if (parsed != .object)
        return .{ .failure = try badManifest(allocator, location) };
    const object = parsed.object;
    for ([_][]const u8{ "flows", "skills" }) |field| {
        const entries = object.get(field) orelse continue;
        if (entries != .array) continue;
        for (entries.array.items) |entry| {
            if (entry != .string or validRelative(entry.string)) continue;
            const quoted = try std.json.Stringify.valueAlloc(a, entry.string, .{});
            const description = try std.fmt.allocPrint(a, "the pack manifest at \"{s}\" contains unsafe {s} entry {s}", .{ location, field, quoted });
            return .{ .failure = try failure(allocator, .invalid_pack, "read", location, null, description) };
        }
    }
    const manifest = (try decode(allocator, object)) orelse return .{ .failure = try badManifest(allocator, location) };
    var warnings: std.ArrayList(registry.Warning) = .empty;
    const keys = try a.dupe([]const u8, object.keys());
    std.mem.sort([]const u8, keys, {}, byObjectKey);
    for (keys) |key| {
        if (knownKey(key)) continue;
        const message = try std.fmt.allocPrint(allocator, "Unknown pack manifest key: {s}", .{key});
        try warnings.append(allocator, .{ .path = location, .code = .unknown_pack_key, .message = message });
    }
    try io.checkCancel();
    return .{ .ok = .{ .manifest = manifest, .dir = try allocator.dupe(u8, dir), .warnings = warnings.items } };
}

pub fn compatible(declared: []const u8, runtime_version: []const u8) bool {
    return range.match(declared, runtime_version) == .compatible;
}

pub fn checkCompatible(allocator: Allocator, pack: *const Installed, runtime_version: []const u8) HostError!Result(void) {
    const requires = pack.manifest.requires orelse return .{ .ok = {} };
    const match = range.match(requires.smithers, runtime_version);
    if (match == .compatible) return .{ .ok = {} };
    const location = try diagnosticPath(allocator, pack.dir);
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const a = scratch.allocator();
    const reason = switch (match) {
        .unreadable => blk: {
            const quoted = try std.json.Stringify.valueAlloc(a, requires.smithers, .{});
            break :blk try std.fmt.allocPrint(a, "pack \"{s}@{s}\" requires smithers range {s}, which could not be parsed", .{ pack.manifest.name, pack.manifest.version, quoted });
        },
        .incompatible => try std.fmt.allocPrint(a, "pack \"{s}@{s}\" requires smithers {s}, and this runtime is {s}", .{ pack.manifest.name, pack.manifest.version, requires.smithers, runtime_version }),
        .compatible => unreachable,
    };
    return .{ .failure = try failure(allocator, if (match == .unreadable) .unreadable_pack_range else .incompatible_pack, "checkCompatible", location, null, reason) };
}

pub fn digest(allocator: Allocator, digester: crypto.Digest, manifest: Manifest, files: []const File) (Allocator.Error || crypto.DigestError || error{InvalidPack})![64]u8 {
    if (!validManifest(manifest) or files.len > max_files) return error.InvalidPack;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const a = scratch.allocator();
    const measured = try a.alloc(Measured, files.len);
    var bytes_remaining: usize = 128 * 1024 * 1024;
    var paths_remaining: usize = 8 * 1024 * 1024;
    for ([_][]const []const u8{ manifest.flows, manifest.skills orelse empty_paths }) |paths| {
        for (paths) |path| {
            if (path.len > paths_remaining) return error.InvalidPack;
            paths_remaining -= path.len;
        }
    }
    for (files, measured) |file, *pin| {
        if (!validRelative(file.path) or file.path.len > paths_remaining or file.contents.len > bytes_remaining or
            !std.unicode.utf8ValidateSlice(file.contents)) return error.InvalidPack;
        paths_remaining -= file.path.len;
        bytes_remaining -= file.contents.len;
        pin.* = .{ .path = file.path, .contents = try digester.digest(file.contents) };
    }
    std.mem.sort(Measured, measured, {}, measuredLess);
    var file_list = try std.json.Array.initCapacity(a, files.len);
    for (measured) |*pin| {
        var value: std.json.ObjectMap = .empty;
        try value.put(a, "path", .{ .string = pin.path });
        try value.put(a, "contents", .{ .string = &pin.contents });
        file_list.appendAssumeCapacity(.{ .object = value });
    }
    var value: std.json.ObjectMap = .empty;
    try value.put(a, "name", .{ .string = manifest.name });
    try value.put(a, "version", .{ .string = manifest.version });
    try value.put(a, "flows", try strings(a, manifest.flows));
    try value.put(a, "skills", try strings(a, manifest.skills orelse empty_paths));
    if (manifest.requires) |requires| {
        var requirement: std.json.ObjectMap = .empty;
        try requirement.put(a, "smithers", .{ .string = requires.smithers });
        try value.put(a, "requires", .{ .object = requirement });
    } else try value.put(a, "requires", .null);
    try value.put(a, "files", .{ .array = file_list });
    const encoded = canonical.serialize(a, .{ .object = value }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidPack,
    };
    return digester.digest(encoded);
}

pub fn sources(allocator: Allocator, io: Io, pack: *const Installed, access: Access) HostError!Result([]const registry.Source) {
    const root = canonicalRoot(allocator, pack.dir) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .failure = try failure(allocator, .invalid_pack, "sources", pack.dir, err, "the pack root must be an absolute path") },
    };
    const location = try join(allocator, root, manifest_name);
    const manifest = pack.manifest;
    if (!validText(manifest.name) or !validText(manifest.version) or manifest.flows.len +| (manifest.skills orelse empty_paths).len > max_paths)
        return .{ .failure = try failure(allocator, .invalid_pack, "sources", location, null, "the pack manifest exceeds its source limits") };
    const name = try std.fmt.allocPrint(allocator, "pack:{s}", .{manifest.name});
    const output = try allocator.alloc(registry.Source, manifest.flows.len + (manifest.skills orelse empty_paths).len);
    var index: usize = 0;
    for ([_][]const []const u8{ manifest.flows, manifest.skills orelse empty_paths }) |group| {
        for (group) |relative| {
            try io.checkCancel();
            if (!validRelative(relative) or root.len +| relative.len +| 1 > Io.Dir.max_path_bytes)
                return .{ .failure = try unsafeSource(allocator, pack, location, relative, null) };
            prove(allocator, io, access, root, relative) catch |err| switch (err) {
                error.OutOfMemory, error.Canceled => |host| return host,
                else => return .{ .failure = try unsafeSource(allocator, pack, location, relative, err) },
            };
            output[index] = .{
                .name = name,
                .root = try join(allocator, root, relative),
                .confinement_root = root,
                .undeclared_capabilities = .none,
            };
            index += 1;
        }
    }
    return .{ .ok = output };
}

pub const Scan = struct { pack: *const Installed, entries: []const Json, warnings: []const registry.Warning };
pub const Config = struct { pack: *const Installed, access: Access };

/// The actual scanner inputs of a row, independent of its serialized provenance.
pub const Binding = struct {
    pack_root: []const u8,
    source_root: []const u8,
    source_name: []const u8,
    access: Access,

    pub fn read(binding: Binding, allocator: Allocator, io: Io, path: []const u8, limit: usize) file_service.Error![]u8 {
        const read_body = binding.access.read_body orelse return error.PermissionDenied;
        const source_path = relativeUnder(binding.pack_root, binding.source_root) orelse return error.InvalidModulePath;
        const relative = relativeUnder(binding.pack_root, path) orelse return error.InvalidModulePath;
        if (!inside(binding.source_root, path)) return error.InvalidModulePath;
        try binding.checkSource(allocator, io, source_path);
        const bytes = (try read_body(binding.access.context, allocator, io, binding.pack_root, relative, limit)) orelse return error.ModuleFileUnreadable;
        errdefer allocator.free(bytes);
        if (bytes.len > limit) return error.ModuleFileTooLarge;
        try binding.checkSource(allocator, io, source_path);
        return bytes;
    }

    fn checkSource(binding: Binding, allocator: Allocator, io: Io, relative: []const u8) file_service.Error!void {
        const access = binding.access;
        try access.root(access.context, allocator, io, binding.pack_root);
        if (try access.source(access.context, allocator, io, binding.pack_root, relative) != .directory)
            return error.ModuleFileUnreadable;
    }
};

pub const BoundScan = struct { catalog: registry.SourceScan, bindings: []const Binding };

/// The discovery service must keep the supplied confinement root in force
/// through enumeration and reads. The scoped access proof is checked around
/// every scan. Returned entries and diagnostics are owned by the caller arena.
pub fn scan(allocator: Allocator, io: Io, packs: []const Config, runtime_version: []const u8, lockfile_root: ?[]const u8, discovery: registry.Discovery) HostError!Result(registry.SourceScan) {
    return switch (try scanBound(allocator, io, packs, runtime_version, lockfile_root, discovery)) {
        .ok => |bound| .{ .ok = bound.catalog },
        .failure => |refusal| .{ .failure = refusal },
    };
}

pub fn scanBound(allocator: Allocator, io: Io, packs: []const Config, runtime_version: []const u8, lockfile_root: ?[]const u8, discovery: registry.Discovery) HostError!Result(BoundScan) {
    for (packs) |config| {
        try io.checkCancel();
        switch (try checkCompatible(allocator, config.pack, runtime_version)) {
            .ok => {},
            .failure => |refusal| return .{ .failure = refusal },
        }
    }
    const scanned = try allocator.alloc(Scan, packs.len);
    const bindings = try allocator.alloc([]const Binding, packs.len);
    for (packs, scanned, bindings) |config, *slot, *origins| {
        var pack_entries: std.ArrayList(Json) = .empty;
        var pack_bindings: std.ArrayList(Binding) = .empty;
        var warnings: std.ArrayList(registry.Warning) = .empty;
        try warnings.appendSlice(allocator, config.pack.warnings);
        const roots = switch (try sources(allocator, io, config.pack, config.access)) {
            .ok => |directories| directories,
            .failure => |refusal| return .{ .failure = refusal },
        };
        if (roots.len == 0) {
            // `sources` still validates an empty manifest's root syntax.
            const boundary = canonicalRoot(allocator, config.pack.dir) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidPack => return .{ .failure = try scanFailure(allocator, config.pack, config.pack.dir, err) },
            };
            config.access.root(config.access.context, allocator, io, boundary) catch |err| switch (err) {
                error.OutOfMemory, error.Canceled => |host| return host,
                else => return .{ .failure = try scanFailure(allocator, config.pack, boundary, err) },
            };
        }
        for (roots) |declared| {
            var source = declared;
            source.lockfile_root = lockfile_root;
            const boundary = source.confinement_root.?;
            const origin: Binding = .{ .pack_root = boundary, .source_root = source.root, .source_name = source.name, .access = config.access };
            const relative = relativeUnder(boundary, source.root) orelse return .{ .failure = try scanFailure(allocator, config.pack, source.root, error.InvalidDescriptor) };
            prove(allocator, io, config.access, boundary, relative) catch |err| switch (err) {
                error.OutOfMemory, error.Canceled => |host| return host,
                else => return .{ .failure = try scanFailure(allocator, config.pack, source.root, err) },
            };
            const found = discovery.scan(discovery.context, allocator, io, source) catch |err| switch (err) {
                error.OutOfMemory, error.Canceled => |host| return host,
                else => return .{ .failure = try scanFailure(allocator, config.pack, source.root, err) },
            };
            origin.checkSource(allocator, io, relative) catch |err| switch (err) {
                error.OutOfMemory, error.Canceled => |host| return host,
                else => return .{ .failure = try scanFailure(allocator, config.pack, source.root, err) },
            };
            for (found.entries) |value| {
                if (!try scopedDescriptor(allocator, source, value))
                    return .{ .failure = try scanFailure(allocator, config.pack, source.root, error.InvalidDescriptor) };
            }
            try pack_entries.appendSlice(allocator, found.entries);
            try pack_bindings.appendNTimes(allocator, origin, found.entries.len);
            try warnings.appendSlice(allocator, found.warnings);
        }
        slot.* = .{ .pack = config.pack, .entries = pack_entries.items, .warnings = warnings.items };
        origins.* = pack_bindings.items;
    }
    const merged = mergeInternal(allocator, scanned, bindings) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .failure = try failure(allocator, .invalid_pack, "make", "", err, "pack scan returned an invalid descriptor") },
    };
    try io.checkCancel();
    return .{ .ok = merged };
}

/// Inputs and result share the caller arena, except copied diagnostics and pack identities.
pub fn merge(allocator: Allocator, scans: []const Scan) (Allocator.Error || error{InvalidDescriptor})!registry.SourceScan {
    return (try mergeInternal(allocator, scans, null)).catalog;
}

fn mergeInternal(allocator: Allocator, scans: []const Scan, bindings: ?[]const []const Binding) (Allocator.Error || error{InvalidDescriptor})!BoundScan {
    const Selected = struct { path: []const u8, pack: *const Installed };
    var kept: std.StringHashMapUnmanaged(Selected) = .empty;
    defer kept.deinit(allocator);
    var entries: std.ArrayList(Json) = .empty;
    var selected_bindings: std.ArrayList(Binding) = .empty;
    var warnings: std.ArrayList(registry.Warning) = .empty;
    for ([_]Origin{ .local, .installed }) |origin| {
        for (scans, 0..) |item, scan_index| {
            if (item.pack.origin != origin) continue;
            for (item.warnings) |notice| try warnings.append(allocator, .{
                .code = notice.code,
                .path = try allocator.dupe(u8, notice.path),
                .name = if (notice.name) |name| try allocator.dupe(u8, name) else null,
                .message = try allocator.dupe(u8, notice.message),
            });
            for (item.entries, 0..) |value, entry_index| {
                const name = registry.descriptor.requiredString(value, "name") catch return error.InvalidDescriptor;
                const path = registry.descriptor.requiredString(value, "path") catch return error.InvalidDescriptor;
                if (kept.get(name)) |existing| {
                    const message = if (existing.pack == item.pack)
                        try std.fmt.allocPrint(allocator, "Duplicate flow name \"{s}\" in {s}@{s} ({s}); keeping first entry from \"{s}\"", .{
                            name, item.pack.manifest.name, item.pack.manifest.version, @tagName(origin), existing.path,
                        })
                    else
                        try std.fmt.allocPrint(allocator, "Flow \"{s}\" from {s}@{s} ({s}) shadows the one from {s}@{s} ({s}); the shadowed definition is not loaded", .{
                            name,                    existing.pack.manifest.name, existing.pack.manifest.version, @tagName(existing.pack.origin),
                            item.pack.manifest.name, item.pack.manifest.version,  @tagName(origin),
                        });
                    try warnings.append(allocator, .{ .code = if (existing.pack == item.pack) .duplicate_name else .shadowed, .path = path, .name = name, .message = message });
                    continue;
                }
                try kept.put(allocator, name, .{ .path = path, .pack = item.pack });
                try entries.append(allocator, try attribute(allocator, value, item.pack));
                if (bindings) |origins| try selected_bindings.append(allocator, origins[scan_index][entry_index]);
            }
        }
    }
    return .{ .catalog = .{ .entries = entries.items, .warnings = warnings.items }, .bindings = selected_bindings.items };
}

pub fn attribute(allocator: Allocator, value: Json, pack: *const Installed) (Allocator.Error || error{InvalidDescriptor})!Json {
    const original = registry.descriptor.field(value, "provenance") orelse return error.InvalidDescriptor;
    const source = registry.descriptor.requiredString(original, "source") catch return error.InvalidDescriptor;
    const root = original.object.get("root") orelse return error.InvalidDescriptor;
    if (root != .string) return error.InvalidDescriptor;
    var provenance: std.json.ObjectMap = .empty;
    try provenance.put(allocator, "source", .{ .string = source });
    try provenance.put(allocator, "root", root);
    var identity: std.json.ObjectMap = .empty;
    try identity.put(allocator, "name", .{ .string = try allocator.dupe(u8, pack.manifest.name) });
    try identity.put(allocator, "version", .{ .string = try allocator.dupe(u8, pack.manifest.version) });
    try identity.put(allocator, "origin", .{ .string = @tagName(pack.origin) });
    try provenance.put(allocator, "pack", .{ .object = identity });
    var attributed = try value.object.clone(allocator);
    try attributed.put(allocator, "provenance", .{ .object = provenance });
    return .{ .object = attributed };
}

fn scopedDescriptor(allocator: Allocator, source: registry.Source, value: Json) Allocator.Error!bool {
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const a = scratch.allocator();
    const entry = registry.Descriptor.decodeWire(a, value) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return false,
    };
    if (!std.mem.eql(u8, entry.root, source.root) or !std.mem.eql(u8, entry.source, source.name) or
        !inside(source.root, entry.body_path) or !inside(source.root, entry.path)) return false;
    const boundary = source.confinement_root orelse return false;
    for ([_][]const u8{ "input", "output" }) |field| {
        const schema = entry.value.object.get(field).?.object;
        if (std.mem.eql(u8, schema.get("_tag").?.string, "Module") and
            !inside(boundary, schema.get("path").?.string)) return false;
    }
    const body = entry.value.object.get("body").?.object;
    if (body.get("imports")) |imports| {
        const directory = std.fs.path.dirnamePosix(entry.body_path) orelse return false;
        for (imports.array.items) |member| {
            // Digestless imports carry the pinned descriptor's diagnostics.
            if (!member.object.contains("contentDigest")) continue;
            const path = member.object.get("path").?.string;
            if (path.len == 0 or path[0] == '/' or path.len > Io.Dir.max_path_bytes or
                std.mem.indexOfAny(u8, path, "\x00\\") != null or
                (path.len > 1 and std.ascii.isAlphabetic(path[0]) and path[1] == ':')) return false;
            const absolute = try std.fs.path.resolveAllocPosix(a, &.{ directory, path });
            if (!inside(boundary, absolute)) return false;
        }
    }
    return true;
}

fn inside(root: []const u8, path: []const u8) bool {
    return relativeUnder(root, path) != null;
}

fn relativeUnder(root: []const u8, path: []const u8) ?[]const u8 {
    if (std.mem.eql(u8, root, "/")) return if (path.len > 1 and path[0] == '/' and validRelative(path[1..])) path[1..] else null;
    if (path.len <= root.len or !std.mem.startsWith(u8, path, root) or path[root.len] != '/') return null;
    const relative = path[root.len + 1 ..];
    return if (validRelative(relative)) relative else null;
}

fn prove(allocator: Allocator, io: Io, access: Access, root: []const u8, relative: []const u8) file_service.Error!void {
    try access.root(access.context, allocator, io, root);
    _ = try access.source(access.context, allocator, io, root, relative);
}

pub fn validRelative(path: []const u8) bool {
    return path.len <= Io.Dir.max_path_bytes and file_service.validRelative(path) and
        !(path.len > 1 and std.ascii.isAlphabetic(path[0]) and path[1] == ':');
}

fn canonicalRoot(allocator: Allocator, dir: []const u8) (Allocator.Error || error{InvalidPack})![]const u8 {
    if (dir.len == 0 or dir[0] != '/' or dir.len > Io.Dir.max_path_bytes or !std.unicode.utf8ValidateSlice(dir) or std.mem.indexOfAny(u8, dir, "\x00\\") != null)
        return error.InvalidPack;
    return std.fs.path.resolveAllocPosix(allocator, &.{dir});
}

fn diagnosticPath(allocator: Allocator, dir: []const u8) Allocator.Error![]const u8 {
    const normalized = canonicalRoot(allocator, dir) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidPack => dir,
    };
    return join(allocator, normalized, manifest_name);
}

fn failure(allocator: Allocator, code: @FieldType(Failure, "code"), method: []const u8, path: []const u8, cause: ?anyerror, description: []const u8) Allocator.Error!Failure {
    const module = if (std.mem.eql(u8, method, "make")) "Registry" else "Pack";
    return .{
        .code = code,
        .module = module,
        .method = method,
        .path = try allocator.dupe(u8, path),
        .message = try std.fmt.allocPrint(allocator, "{s}: {s}.{s}: {s}", .{ @tagName(code), module, method, description }),
        .cause = cause,
    };
}

fn readFailure(allocator: Allocator, location: []const u8, cause: anyerror) Allocator.Error!Failure {
    const description = try std.fmt.allocPrint(allocator, "the pack manifest at \"{s}\" could not be read", .{location});
    return failure(allocator, .invalid_pack, "read", location, cause, description);
}

fn malformed(allocator: Allocator, location: []const u8, cause: anyerror) Allocator.Error!Failure {
    const description = try std.fmt.allocPrint(allocator, "the pack manifest at \"{s}\" is not valid JSON", .{location});
    return failure(allocator, .invalid_pack, "read", location, cause, description);
}

fn badManifest(allocator: Allocator, location: []const u8) Allocator.Error!Failure {
    const description = try std.fmt.allocPrint(allocator, "the pack manifest at \"{s}\" is not a valid manifest", .{location});
    return failure(allocator, .invalid_pack, "read", location, null, description);
}

fn unsafeSource(allocator: Allocator, pack: *const Installed, location: []const u8, relative: []const u8, cause: ?anyerror) Allocator.Error!Failure {
    const quoted = try std.json.Stringify.valueAlloc(allocator, relative, .{});
    const description = try std.fmt.allocPrint(allocator, "pack \"{s}@{s}\" at \"{s}\" declares unsafe source entry {s}", .{ pack.manifest.name, pack.manifest.version, location, quoted });
    return failure(allocator, .invalid_pack, "sources", location, cause, description);
}

fn scanFailure(allocator: Allocator, pack: *const Installed, path: []const u8, cause: anyerror) Allocator.Error!Failure {
    const description = try std.fmt.allocPrint(allocator, "pack \"{s}@{s}\" declares a source at \"{s}\" that could not be scanned", .{ pack.manifest.name, pack.manifest.version, path });
    return failure(allocator, .invalid_pack, "make", path, cause, description);
}

fn join(allocator: Allocator, root: []const u8, leaf: []const u8) Allocator.Error![]const u8 {
    const separator = if (root.len == 0 or std.mem.endsWith(u8, root, "/")) "" else "/";
    return std.mem.concat(allocator, u8, &.{ root, separator, leaf });
}

fn boundedJson(allocator: Allocator, text: []const u8) (Allocator.Error || error{InvalidJson})!Json {
    var tokenizer = std.json.Scanner.initCompleteInput(allocator, text);
    defer tokenizer.deinit();
    for (0..32_768) |_| {
        const token = tokenizer.next() catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidJson,
        };
        if (tokenizer.stackHeight() > 64) return error.InvalidJson;
        if (token == .end_of_document) return std.json.parseFromSliceLeaky(Json, allocator, text, .{
            .allocate = .alloc_always,
            .duplicate_field_behavior = .use_last,
            .parse_numbers = false,
        }) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.InvalidJson,
        };
    }
    return error.InvalidJson;
}

fn decode(allocator: Allocator, object: std.json.ObjectMap) Allocator.Error!?Manifest {
    const name = nonempty(object.get("name")) orelse return null;
    const version = nonempty(object.get("version")) orelse return null;
    const flows = (try decodePaths(allocator, object.get("flows") orelse return null)) orelse return null;
    const skills = if (object.get("skills")) |value| (try decodePaths(allocator, value)) orelse return null else null;
    if (flows.len + (skills orelse empty_paths).len > max_paths) return null;
    const requires: ?Requires = if (object.get("requires")) |value| blk: {
        if (value != .object) return null;
        const runtime = value.object.get("smithers") orelse return null;
        if (runtime != .string or runtime.string.len > Io.Dir.max_path_bytes) return null;
        break :blk .{ .smithers = try allocator.dupe(u8, runtime.string) };
    } else null;
    return .{ .name = try allocator.dupe(u8, name), .version = try allocator.dupe(u8, version), .flows = flows, .skills = skills, .requires = requires };
}

fn decodePaths(allocator: Allocator, value: Json) Allocator.Error!?[]const []const u8 {
    if (value != .array or value.array.items.len > max_paths) return null;
    for (value.array.items) |element| if (element != .string or !validRelative(element.string)) return null;
    const paths = try allocator.alloc([]const u8, value.array.items.len);
    for (paths, value.array.items) |*path, element| path.* = try allocator.dupe(u8, element.string);
    return paths;
}

fn validManifest(manifest: Manifest) bool {
    if (!validText(manifest.name) or !validText(manifest.version) or manifest.flows.len +| (manifest.skills orelse empty_paths).len > max_paths)
        return false;
    for ([_][]const []const u8{ manifest.flows, manifest.skills orelse empty_paths }) |paths|
        for (paths) |path| if (!validRelative(path)) return false;
    return if (manifest.requires) |requires| std.unicode.utf8ValidateSlice(requires.smithers) and requires.smithers.len <= Io.Dir.max_path_bytes else true;
}

fn validText(text: []const u8) bool {
    return text.len != 0 and text.len <= Io.Dir.max_path_bytes and std.unicode.utf8ValidateSlice(text);
}

fn nonempty(input: ?Json) ?[]const u8 {
    const value = input orelse return null;
    return if (value == .string and validText(value.string)) value.string else null;
}

fn knownKey(key: []const u8) bool {
    for ([_][]const u8{ "name", "version", "flows", "skills", "requires" }) |known|
        if (std.mem.eql(u8, key, known)) return true;
    return false;
}

fn byObjectKey(_: void, left: []const u8, right: []const u8) bool {
    const a = arrayIndex(left) orelse return false;
    const b = arrayIndex(right) orelse return true;
    return a < b;
}

fn arrayIndex(key: []const u8) ?u32 {
    if (key.len == 0 or key.len > 10 or (key.len > 1 and key[0] == '0')) return null;
    for (key) |char| if (!std.ascii.isDigit(char)) return null;
    const index = std.fmt.parseInt(u32, key, 10) catch return null;
    return if (index == std.math.maxInt(u32)) null else index;
}

const Measured = struct { path: []const u8, contents: [64]u8 };
fn measuredLess(_: void, left: Measured, right: Measured) bool {
    const order = unicode.utf16Order(left.path, right.path);
    return if (order == .eq) std.mem.order(u8, &left.contents, &right.contents) == .lt else order == .lt;
}

fn strings(allocator: Allocator, values: []const []const u8) Allocator.Error!Json {
    var result = try std.json.Array.initCapacity(allocator, values.len);
    for (values) |value| result.appendAssumeCapacity(.{ .string = value });
    return .{ .array = result };
}

test {
    _ = @import("pack_conformance.zig");
}
