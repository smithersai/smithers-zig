const std = @import("std");
const builtin = @import("builtin");
const scoped = @import("module_projector_files.zig");
const files = @import("module_resolver_files.zig");
const resolver = @import("module_resolver.zig");
const cap = @import("../capability.zig");
const kernel = @import("../kernel.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;

const Trace = struct {
    denied: ?[]const u8 = null,
    moved_at: ?usize = null,
    revoke_on_read: bool = false,
    permission_calls: usize = 0,
    identity_calls: usize = 0,
    stat_calls: usize = 0,
    read_calls: usize = 0,
    last_grant: [128]u8 = undefined,
    grant_len: usize = 0,
    last_file: [128]u8 = undefined,
    file_len: usize = 0,

    fn exact(raw: ?*anyopaque, _: std.mem.Allocator, _: std.Io, claim: cap.Capability, _: std.json.Value) kernel.HostError!void {
        const self: *Trace = @ptrCast(@alignCast(raw.?));
        if (claim.action != .@"fs:read" or claim.resource.len > self.last_grant.len) return error.InvalidResource;
        self.permission_calls += 1;
        self.grant_len = claim.resource.len;
        @memcpy(self.last_grant[0..self.grant_len], claim.resource);
        if (self.denied) |path| if (std.mem.eql(u8, path, claim.resource)) return error.PermissionRequired;
    }

    fn identity(raw: ?*anyopaque, _: std.Io) scoped.Error!void {
        const self: *Trace = @ptrCast(@alignCast(raw.?));
        self.identity_calls += 1;
        if (self.moved_at) |call| if (call == self.identity_calls) return error.ModuleFileChanged;
    }

    fn kind(raw: ?*anyopaque, _: std.Io, path: []const u8) scoped.Error!files.Kind {
        const self: *Trace = @ptrCast(@alignCast(raw.?));
        self.stat_calls += 1;
        try self.record(path);
        return if (std.mem.endsWith(u8, path, "readable.ts")) .file else .missing;
    }

    fn read(raw: ?*anyopaque, alloc: std.mem.Allocator, _: std.Io, path: []const u8, max: usize) scoped.Error!?[]u8 {
        const self: *Trace = @ptrCast(@alignCast(raw.?));
        self.read_calls += 1;
        try self.record(path);
        if (self.revoke_on_read) self.denied = self.last_grant[0..self.grant_len];
        if (std.mem.endsWith(u8, path, "package.json")) return null;
        const bytes = "fixture";
        if (bytes.len > max) return error.ModuleFileTooLarge;
        return try alloc.dupe(u8, bytes);
    }

    fn record(self: *Trace, path: []const u8) scoped.Error!void {
        if (path.len > self.last_file.len) return error.InvalidModulePath;
        self.file_len = path.len;
        @memcpy(self.last_file[0..self.file_len], path);
    }

    fn scope(self: *Trace, ceiling: *const cap.CapabilitySet) scoped.Scope {
        return .{
            .allocator = allocator,
            .root_label = "/workspace/allowed",
            .ceiling = ceiling,
            .grants = .{ .context = self, .check = exact },
            .backend = .{ .injected = .{
                .identity = .{ .context = self, .check = identity },
                .files = .{ .context = self, .kind = kind, .read = read },
            } },
        };
    }
};

test "placement-scoped module files authorize exact probes and deny before filesystem or identity callbacks" {
    const allowed = try cap.CapabilityPattern.init(.@"fs:read", "/workspace/allowed/task/**");
    var ceiling = try cap.CapabilitySet.fromPatterns(allocator, &.{allowed});
    defer ceiling.deinit();
    var trace: Trace = .{ .denied = "/workspace/allowed/task/denied.ts" };
    var scope = trace.scope(&ceiling);
    defer scope.deinit();
    const fs = scope.service();

    try std.testing.expectError(error.InvalidModulePath, fs.kind(fs.context, io, "task/../escape"));
    try std.testing.expectError(error.PermissionDenied, fs.kind(fs.context, io, "outside/secret.ts"));
    try std.testing.expectEqual(@as(usize, 0), trace.permission_calls);
    try std.testing.expectError(error.PermissionDenied, fs.kind(fs.context, io, "task/denied.ts"));
    try std.testing.expectError(error.PermissionDenied, fs.read(fs.context, allocator, io, "task/denied.ts", 8));
    try std.testing.expectEqual(@as(usize, 2), trace.permission_calls);
    try std.testing.expectEqualStrings("/workspace/allowed/task/denied.ts", trace.last_grant[0..trace.grant_len]);
    try std.testing.expectEqual(@as(usize, 0), trace.identity_calls + trace.stat_calls + trace.read_calls);

    const found = try fs.kind(fs.context, io, "task/readable.ts");
    try std.testing.expect(found == .file);
    try std.testing.expectEqual(@as(usize, 2), trace.identity_calls);
    try std.testing.expectEqualStrings("task/readable.ts", trace.last_file[0..trace.file_len]);
    try std.testing.expectEqualStrings("/workspace/allowed/task/readable.ts", trace.last_grant[0..trace.grant_len]);
    const bytes = (try fs.read(fs.context, allocator, io, "task/readable.ts", 8)).?;
    defer allocator.free(bytes);
    try std.testing.expectEqualStrings("fixture", bytes);
    try std.testing.expectEqual(@as(usize, 4), trace.identity_calls);

    trace.denied = "/workspace/allowed/task/readable.ts";
    try std.testing.expectError(error.PermissionDenied, fs.read(fs.context, allocator, io, "task/readable.ts", 8));
    try std.testing.expectEqual(@as(usize, 1), trace.read_calls);
    try std.testing.expectEqual(@as(usize, 4), trace.identity_calls);
}

test "placement-scoped module files refuse denied config as authority failure and never probe fallback" {
    const allowed = try cap.CapabilityPattern.init(.@"fs:read", "/workspace/allowed/**");
    var ceiling = try cap.CapabilitySet.fromPatterns(allocator, &.{allowed});
    defer ceiling.deinit();
    var trace: Trace = .{ .denied = "/workspace/allowed/package.json" };
    var scope = trace.scope(&ceiling);
    defer scope.deinit();
    const port: resolver.Resolver = .{ .files = scope.service(), .root_label = scope.root_label };
    try std.testing.expectError(error.PermissionDenied, port.resolve(allocator, io, "task/flow.ts", "effect/Effect"));
    // The authorized missing task/package.json is visited first. Denial of
    // the root config ends resolution before tsconfig or host fallback.
    try std.testing.expectEqual(@as(usize, 3), trace.permission_calls);
    try std.testing.expectEqual(@as(usize, 1), trace.read_calls);
    try std.testing.expectEqual(@as(usize, 2), trace.identity_calls);
    try std.testing.expectEqual(@as(usize, 0), trace.stat_calls);
    try std.testing.expectEqualStrings("task/package.json", trace.last_file[0..trace.file_len]);
    try std.testing.expectEqualStrings("/workspace/allowed/package.json", trace.last_grant[0..trace.grant_len]);
}

test "placement-scoped module files discard read bytes if the observed identity changes" {
    const allowed = try cap.CapabilityPattern.init(.@"fs:read", "/workspace/allowed/**");
    var ceiling = try cap.CapabilitySet.fromPatterns(allocator, &.{allowed});
    defer ceiling.deinit();
    var trace: Trace = .{ .moved_at = 2 };
    var scope = trace.scope(&ceiling);
    defer scope.deinit();
    const fs = scope.service();
    try std.testing.expectError(error.ModuleFileChanged, fs.read(fs.context, allocator, io, "task/readable.ts", 8));
    try std.testing.expectEqual(@as(usize, 1), trace.read_calls);
}

test "placement-scoped module files discard bytes if the grant is revoked during a read" {
    const allowed = try cap.CapabilityPattern.init(.@"fs:read", "/workspace/allowed/**");
    var ceiling = try cap.CapabilitySet.fromPatterns(allocator, &.{allowed});
    defer ceiling.deinit();
    var trace: Trace = .{ .revoke_on_read = true };
    var scope = trace.scope(&ceiling);
    defer scope.deinit();
    const fs = scope.service();
    try std.testing.expectError(error.PermissionDenied, fs.read(fs.context, allocator, io, "task/readable.ts", 8));
    try std.testing.expectEqual(@as(usize, 1), trace.read_calls);
    try std.testing.expectEqual(@as(usize, 2), trace.permission_calls);
}

test "placement-scoped module files bind the physical directory and refuse a renamed root" {
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    try scratch.dir.createDirPath(io, "root/task");
    try scratch.dir.writeFile(io, .{ .sub_path = "root/task/readable.ts", .data = "original" });
    try scratch.dir.symLink(io, "readable.ts", "root/task/alias.ts", .{});
    const allowed = try cap.CapabilityPattern.init(.@"fs:read", "/workspace/allowed/**");
    var ceiling = try cap.CapabilitySet.fromPatterns(allocator, &.{allowed});
    defer ceiling.deinit();
    var trace: Trace = .{};
    const root = try scratch.dir.openDir(io, "root", .{ .follow_symlinks = false });
    var scope = scoped.Scope.open(allocator, io, root, "/workspace/allowed", &ceiling, .{ .context = &trace, .check = Trace.exact }) catch |err| {
        root.close(io);
        return err;
    };
    root.close(io);
    defer scope.deinit();
    const fs = scope.service();
    const bytes = (try fs.read(fs.context, allocator, io, "task/readable.ts", 8)).?;
    defer allocator.free(bytes);
    try std.testing.expectEqualStrings("original", bytes);
    try std.testing.expectError(error.UnsafeModulePath, fs.kind(fs.context, io, "task/alias.ts"));
    try scratch.dir.rename("root", scratch.dir, "retained", io);
    try scratch.dir.createDirPath(io, "root/task");
    try scratch.dir.writeFile(io, .{ .sub_path = "root/task/readable.ts", .data = "replacement" });
    try std.testing.expectError(error.ModuleFileChanged, fs.kind(fs.context, io, "task/readable.ts"));
    try std.testing.expectError(error.ModuleFileChanged, fs.read(fs.context, allocator, io, "task/readable.ts", 16));
}
