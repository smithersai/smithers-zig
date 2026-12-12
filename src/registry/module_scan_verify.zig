//! Verifies retained compilation and static links without consulting live files.
const std = @import("std");
const closure = @import("module_closure.zig");
const descriptor = @import("descriptor.zig");
const files = @import("module_resolver_files.zig");
const model = @import("execution_snapshot_publish_model.zig");
const resolver = @import("module_resolver.zig");
const scanner = @import("module_scan.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const Limits = struct {
    modules: usize = 4096,
    path_bytes: usize = 4096,
    raw_bytes: usize = 64 * 1024 * 1024,
    source_bytes: usize = 64 * 1024 * 1024,
    sites: usize = 50_000,
    links: usize = 50_000,
};

pub const Verifier = struct {
    scan_source: scanner.Scanner = .{},
    limits: Limits = .{},

    pub fn validator(self: *Verifier) model.Validator {
        return .{ .context = self, .verify = verifyCallback };
    }

    pub fn verify(self: Verifier, allocator: Allocator, io: Io, module_body: bool, entry: []const u8, modules: []const model.Module) anyerror!void {
        if (modules.len > self.limits.modules) return error.SnapshotLimit;
        var known: Membership = .{};
        defer known.paths.deinit(allocator);
        var raw_remaining = self.limits.raw_bytes;
        var source_remaining = self.limits.source_bytes;
        var links_remaining = self.limits.links;
        for (modules) |module| {
            try io.checkCancel();
            if (module.path.len > self.limits.path_bytes or module.bytes.len > raw_remaining or
                module.source.len > source_remaining or module.links.len > links_remaining)
                return error.SnapshotLimit;
            raw_remaining -= module.bytes.len;
            source_remaining -= module.source.len;
            links_remaining -= module.links.len;
            if (module.path.len <= 1 or module.path[0] != '/' or !files.validRelative(module.path[1..]))
                return error.CompilationChanged;
            const member = try known.paths.getOrPut(allocator, module.path[1..]);
            if (member.found_existing) return error.CompilationChanged;
        }
        if (entry.len <= 1 or entry[0] != '/' or !known.paths.contains(entry[1..])) return error.CompilationChanged;

        const retained: resolver.Resolver = .{
            .files = .{ .context = &known, .kind = Membership.probe, .read = Membership.reject },
            .root_label = "/",
            .options = .{ .path_bytes = self.limits.path_bytes },
        };
        var sites_remaining = self.limits.sites;
        for (modules) |module| {
            try io.checkCancel();
            var scratch: std.heap.ArenaAllocator = .init(allocator);
            defer scratch.deinit();
            const temp = scratch.allocator();
            const raw = closure.decode(temp, module.bytes, self.limits.source_bytes) catch |err| switch (err) {
                error.ModuleClosureLimit => return error.SnapshotLimit,
                else => |cause| return cause,
            };
            if (!module_body) {
                if (module.links.len != 0 or !std.mem.eql(u8, raw, module.source)) return error.CompilationChanged;
                continue;
            }
            const compile = std.mem.endsWith(u8, module.path, ".mdx");
            const evidence = try self.scan_source.scan(temp, io, module.path, raw, compile);
            if (evidence.sites.len > sites_remaining) return error.SnapshotLimit;
            sites_remaining -= evidence.sites.len;
            const expected = evidence.compiled orelse raw;
            if (evidence.unparsed or !std.mem.eql(u8, module.source, expected)) return error.CompilationChanged;
            try verifyLinks(temp, io, retained, &known, module, evidence.sites);
        }
        try io.checkCancel();
    }

    fn verifyCallback(context: ?*anyopaque, allocator: Allocator, io: Io, declaration: descriptor.Descriptor, entry: []const u8, modules: []const model.Module) anyerror!void {
        const self: *const Verifier = @ptrCast(@alignCast(context orelse return error.CompilationChanged));
        return self.verify(allocator, io, declaration.body_kind == .Module, entry, modules);
    }
};

const Membership = struct {
    paths: std.StringHashMapUnmanaged(void) = .empty,

    fn probe(context: ?*anyopaque, io: Io, path: []const u8) files.Error!files.Kind {
        const self: *const Membership = @ptrCast(@alignCast(context orelse return error.UnsupportedModuleFileSystem));
        try io.checkCancel();
        return if (self.paths.contains(path)) .file else .missing;
    }

    fn reject(_: ?*anyopaque, _: Allocator, _: Io, _: []const u8, _: usize) files.Error!?[]u8 {
        return error.UnsupportedModuleFileSystem;
    }
};

fn verifyLinks(allocator: Allocator, io: Io, retained: resolver.Resolver, known: *const Membership, module: model.Module, sites: []const closure.Site) anyerror!void {
    var consumed: usize = 0;
    for (sites) |site| {
        if (site.load != .static) continue;
        try io.checkCancel();
        const span = site.load.static;
        const local = std.mem.startsWith(u8, site.literal, "./") or std.mem.startsWith(u8, site.literal, "../");
        const imports = std.mem.startsWith(u8, site.literal, "#");
        if (!local and !imports) continue;
        var resolution: ?resolver.Resolution = null;
        defer if (resolution) |*value| value.deinit();
        if (local) {
            resolution = try retained.resolve(allocator, io, module.path[1..], site.literal);
            if (resolution.?.targets.len == 0) {
                // Pinned ModuleClosure.linked assigns no link when the
                // retained graph has no member for a relative literal.
                continue;
            }
        }
        if (consumed == module.links.len) return error.CompilationChanged;
        const link = module.links[consumed];
        if (link.start != span.start or link.end != span.end or link.target.len <= 1 or link.target[0] != '/' or
            !known.paths.contains(link.target[1..])) return error.CompilationChanged;
        if (resolution) |value| if (!std.mem.eql(u8, value.targets[0], link.target[1..]))
            return error.CompilationChanged;
        consumed += 1;
    }
    if (consumed != module.links.len) return error.CompilationChanged;
}

test {
    _ = @import("module_scan_verify_conformance.zig");
}
