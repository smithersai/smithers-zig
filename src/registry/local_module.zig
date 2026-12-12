//! Operator-selected static Module authority for native registry discovery.
const std = @import("std");
const registry = @import("../registry.zig");
const cap = @import("../capability.zig");
const crypto = @import("../crypto.zig");
const kernel = @import("../kernel.zig");
const closure = @import("module_closure.zig");
const discovery = @import("discovery.zig");
const projector = @import("module_projector.zig");
const scoped = @import("module_projector_files.zig");
const files = @import("module_resolver_files.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = registry.DiscoveryError;

pub const StaticModules = struct {
    source_name: []const u8,
    source_root: []const u8,
    scope: *scoped.Scope,
    analyzer: closure.Analyzer,
    limits: closure.Limits = .{},

    pub fn selects(self: *const StaticModules, source: registry.Source) bool {
        return !source.skills_only and std.mem.eql(u8, self.source_name, source.name) and std.mem.eql(u8, self.source_root, source.root);
    }

    pub fn bind(self: *const StaticModules, io: Io, source: registry.Source, ceiling: *const cap.CapabilitySet, grants: kernel.GrantStore) files.Error!void {
        if (!self.selects(source)) return error.PermissionDenied;
        try self.scope.bindLocal(io, source.confinement_root orelse source.root, ceiling, grants);
    }

    pub fn relative(self: *const StaticModules, absolute: []const u8) files.Error![]const u8 {
        const root = self.scope.root_label;
        if (std.mem.eql(u8, root, absolute)) return "";
        const offset = if (std.mem.eql(u8, root, "/")) @as(usize, 1) else root.len + 1;
        if (absolute.len <= offset or !std.mem.startsWith(u8, absolute, root) or absolute[offset - 1] != '/')
            return error.PermissionDenied;
        const name = absolute[offset..];
        if (!files.validRelative(name)) return error.InvalidModulePath;
        return name;
    }

    pub fn authorize(self: *const StaticModules, allocator: Allocator, io: Io, path: []const u8) files.Error!void {
        try self.scope.checkAuthority(allocator, io, try self.relative(path));
    }
};

pub const ModuleProjector = struct {
    config: *const StaticModules,
    ceiling: *const cap.CapabilitySet,
    grants: kernel.GrantStore,
    digest: crypto.Digest,

    pub fn service(self: *ModuleProjector) discovery.Projector {
        return .{ .context = self, .project = project };
    }

    fn project(context: ?*anyopaque, allocator: Allocator, io: Io, entry: discovery.Entry) Error!discovery.Projection {
        const self: *ModuleProjector = @ptrCast(@alignCast(context orelse return error.Unknown));
        if (!self.config.selects(entry.source) or !isModule(entry.filename)) {
            return warning(allocator, entry, .unsupported_module_metadata, "Module metadata requires a configured projector");
        }
        self.checkEntry(allocator, io, entry) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |host| return host,
            else => return warning(allocator, entry, .outside_root, "Module entry authority changed before metadata projection"),
        };
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        var admission: Admission = .{
            .projector = self,
            .evidence = .{ .arena = scratch.allocator(), .scoped_files = self.config.scope.service() },
        };
        var attached: projector.Projector = .{
            .measure_closure = .{ .context = &admission, .measure = Admission.measure },
            .digest = self.digest,
        };
        const delegate = attached.service();
        const projected = try delegate.project(delegate.context, allocator, io, entry);
        if (projected.descriptor != null) admission.check(allocator, io, entry) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |host| return host,
            else => return warning(allocator, entry, .outside_root, "Module closure authority changed before catalog admission"),
        };
        return projected;
    }

    fn checkEntry(self: ModuleProjector, allocator: Allocator, io: Io, entry: discovery.Entry) files.Error!void {
        try self.config.authorize(allocator, io, entry.directory);
        try self.config.authorize(allocator, io, entry.path);
        try self.config.bind(io, entry.source, self.ceiling, self.grants);
    }
};

const Admission = struct {
    projector: *const ModuleProjector,
    evidence: Evidence,

    fn measure(context: ?*anyopaque, allocator: Allocator, io: Io, entry: discovery.Entry) anyerror!closure.Snapshot {
        const admission: *Admission = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        const self = admission.projector;
        try self.checkEntry(allocator, io, entry);
        const measured: closure.Service = .{
            .resolver = .{ .root_label = self.config.scope.root_label, .files = admission.evidence.service() },
            .analyzer = self.config.analyzer,
            .digest = self.digest,
            .limits = self.config.limits,
        };
        var result = try measured.measure(allocator, io, try self.config.relative(entry.path), entry.content_digest);
        errdefer result.deinit();
        try admission.check(allocator, io, entry);
        return result;
    }

    fn check(admission: *const Admission, allocator: Allocator, io: Io, entry: discovery.Entry) files.Error!void {
        // Recheck all data and negative lookups before accepting the graph.
        const self = admission.projector;
        for (admission.evidence.accessed.keys()) |path| try self.config.scope.checkAuthority(allocator, io, path);
        try self.checkEntry(allocator, io, entry);
    }
};

const Evidence = struct {
    arena: Allocator,
    scoped_files: files.Files,
    accessed: std.StringArrayHashMapUnmanaged(void) = .empty,
    remaining_path_bytes: usize = 4 * 1024 * 1024,

    fn service(self: *Evidence) files.Files {
        return .{ .context = self, .kind = kind, .read = read };
    }

    fn remember(self: *Evidence, relative: []const u8) files.Error!void {
        if (self.accessed.contains(relative)) return;
        if (relative.len > self.remaining_path_bytes or self.accessed.count() >= 32_768)
            return error.ModuleFileUnreadable;
        self.remaining_path_bytes -= relative.len;
        try self.accessed.put(self.arena, try self.arena.dupe(u8, relative), {});
    }

    fn kind(context: ?*anyopaque, io: Io, name: []const u8) files.Error!files.Kind {
        const self: *Evidence = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        const result = try self.scoped_files.kind(self.scoped_files.context, io, name);
        try self.remember(name);
        return result;
    }

    fn read(context: ?*anyopaque, allocator: Allocator, io: Io, name: []const u8, maximum: usize) files.Error!?[]u8 {
        const self: *Evidence = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        const result = self.scoped_files.read(self.scoped_files.context, allocator, io, name, maximum) catch |err| {
            if (err == error.ModuleFileTooLarge) try self.remember(name);
            return err;
        };
        errdefer if (result) |bytes| allocator.free(bytes);
        try self.remember(name);
        return result;
    }
};

pub fn isModule(name: []const u8) bool {
    return std.mem.eql(u8, name, "flow.ts") or std.mem.eql(u8, name, "flow.vibe");
}

fn warning(allocator: Allocator, entry: discovery.Entry, code: registry.WarningCode, message: []const u8) Error!discovery.Projection {
    const notices = try allocator.alloc(registry.Warning, 1);
    notices[0] = .{ .path = entry.path, .code = code, .message = message };
    return .{ .warnings = notices };
}
