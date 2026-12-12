//! Detached static ModuleClosure measurement over a scoped resolver.
const std = @import("std");
const crypto = @import("../crypto.zig");
const order = @import("../capability/resource.zig");
const resolver = @import("module_resolver.zig");
const file_service = @import("module_resolver_files.zig");
const model = @import("execution_snapshot_publish_model.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const Limits = struct {
    helpers: usize = 512,
    helper_bytes: usize = 16 * 1024 * 1024,
    entry_bytes: usize = 4 * 1024 * 1024,
    source_bytes: usize = 32 * 1024 * 1024,
    sites: usize = 32_768,
    io_operations: usize = 131_072,
    io_bytes: usize = 64 * 1024 * 1024,
};

pub const Error = resolver.Error || crypto.DigestError || error{
    EntryUnavailable,
    EntryDigestChanged,
    ModuleClosureLimit,
    InvalidStaticAnalysis,
    StaticAnalysisFailed,
    UnpinnableModuleClosure,
};

pub const Span = struct { start: u32, end: u32 };

pub const Site = struct {
    literal: []const u8,
    load: union(enum) {
        static: Span,
        runtime,
        // A TSImportType known to be erased, or a literal found by an
        // alternate lexer reading. Both contribute to measured membership.
        pin,
    },
};

pub const Analysis = struct {
    /// Required for MDX helpers. Other files retain their decoded source.
    compiled: ?[]const u8 = null,
    sites: []const Site = &.{},
    computed: usize = 0,
    unparsed: bool = false,
};

pub const Analyzer = struct {
    context: ?*anyopaque,
    /// This is a trusted static compiler/lexer capability. It supplies UTF-16
    /// token ranges for the returned source, and must never evaluate a module.
    /// Output is borrowed for this module turn or may use the supplied scratch allocator.
    inspect: *const fn (?*anyopaque, Allocator, Io, []const u8, []const u8, bool) anyerror!Analysis,
};

pub const Import = struct { path: []const u8, digest: [64]u8 };

pub const Issue = struct {
    module: []const u8,
    literal: []const u8,
    reason: union(enum) {
        resolution: resolver.Problem,
        computed: usize,
        unparsed,
        runtime_project_module,
        ambiguous_package_import,
        mapped_static_alias,
        mapped_mdx_runtime,
        native_addon,
    },
};

pub const Snapshot = struct {
    arena: std.heap.ArenaAllocator,
    entry_digest: [64]u8,
    /// Entry first, then the order in which the closure first found each file.
    modules: []const model.Module,
    /// Successful helper pins relative to the entry directory, sorted as JS strings.
    imports: []const Import,
    host_imports: []const []const u8,
    issues: []const Issue,

    pub fn deinit(snapshot: *Snapshot) void {
        snapshot.arena.deinit();
        snapshot.* = undefined;
    }

    /// Publication still verifies the descriptor and all detached compilation.
    pub fn detached(snapshot: Snapshot, descriptor: std.json.Value) Error!model.Closure {
        if (snapshot.issues.len != 0) return error.UnpinnableModuleClosure;
        const entry = snapshot.modules[0];
        return .{ .descriptor = descriptor, .entry = entry.path, .entry_bytes = entry.bytes, .modules = snapshot.modules };
    }
};

pub const Service = struct {
    resolver: resolver.Resolver,
    analyzer: Analyzer,
    digest: crypto.Digest,
    limits: Limits = .{},

    pub fn measure(self: Service, allocator: Allocator, io: Io, entry: []const u8, approved: ?[64]u8) Error!Snapshot {
        if (!file_service.validRelative(entry) or self.resolver.root_label.len == 0 or
            self.resolver.root_label[0] != '/' or
            (self.resolver.root_label.len > 1 and !file_service.validRelative(self.resolver.root_label[1..])))
            return error.InvalidModulePath;
        var arena = std.heap.ArenaAllocator.init(allocator);
        errdefer arena.deinit();
        const owned = arena.allocator();
        var budget: BudgetedFiles = .{ .base = self.resolver.files, .remaining = self.limits.io_operations, .bytes = self.limits.io_bytes };
        var scoped = self.resolver;
        scoped.files = .{ .context = &budget, .kind = BudgetedFiles.kind, .read = BudgetedFiles.read };
        var walk: Walk = .{ .allocator = owned, .io = io, .service = self, .resolver = scoped, .budget = &budget, .entry_dir = file_service.directory(entry) };
        try walk.enqueue(entry);
        const entry_digest = try walk.measureModule(allocator, 0, approved);
        while (walk.modules.items.len < walk.pending.items.len) {
            _ = try walk.measureModule(allocator, walk.modules.items.len, null);
        }
        std.mem.sort(Import, walk.imports.items, {}, struct {
            fn less(_: void, left: Import, right: Import) bool {
                return order.utf16Order(left.path, right.path) == .lt;
            }
        }.less);
        const host = walk.host.keys();
        std.mem.sort([]const u8, host, {}, struct {
            fn less(_: void, left: []const u8, right: []const u8) bool {
                return order.utf16Order(left, right) == .lt;
            }
        }.less);
        try io.checkCancel();
        return .{
            .arena = arena,
            .entry_digest = entry_digest,
            .modules = walk.modules.items,
            .imports = walk.imports.items,
            .host_imports = host,
            .issues = walk.issues.items,
        };
    }
};

const Walk = struct {
    allocator: Allocator,
    io: Io,
    service: Service,
    resolver: resolver.Resolver,
    budget: *BudgetedFiles,
    entry_dir: []const u8,
    pending: std.ArrayList([]const u8) = .empty,
    seen: std.StringHashMapUnmanaged(void) = .empty,
    modules: std.ArrayList(model.Module) = .empty,
    imports: std.ArrayList(Import) = .empty,
    issues: std.ArrayList(Issue) = .empty,
    host: std.StringArrayHashMapUnmanaged(void) = .empty,
    helper_bytes: usize = 0,
    source_bytes: usize = 0,
    sites: usize = 0,

    fn enqueue(self: *Walk, relative: []const u8) Error!void {
        if (relative.len > self.resolver.options.path_bytes) return error.ModuleClosureLimit;
        const known = try self.seen.getOrPut(self.allocator, relative);
        if (known.found_existing) return;
        if (self.pending.items.len != 0 and self.pending.items.len - 1 >= @min(self.service.limits.helpers, 512))
            return error.ModuleClosureLimit;
        const path = try self.allocator.dupe(u8, relative);
        known.key_ptr.* = path;
        try self.pending.append(self.allocator, path);
    }

    fn measureModule(self: *Walk, scratch_allocator: Allocator, index: usize, approved: ?[64]u8) Error![64]u8 {
        try self.io.checkCancel();
        const relative = self.pending.items[index];
        const maximum = if (index == 0) self.service.limits.entry_bytes else @min(self.service.limits.helper_bytes, 16 * 1024 * 1024) - self.helper_bytes;
        const bytes = BudgetedFiles.read(self.budget, self.allocator, self.io, relative, maximum) catch |err| switch (err) {
            error.ModuleFileTooLarge => return error.ModuleClosureLimit,
            else => |cause| return self.budget.failure(cause),
        } orelse return if (index == 0) error.EntryUnavailable else error.ModuleFileChanged;
        if (index != 0) self.helper_bytes += bytes.len;
        const digest = try self.service.digest.digest(bytes);
        if (approved) |expected| if (!std.mem.eql(u8, &expected, &digest)) return error.EntryDigestChanged;
        const path = try self.absolute(relative);
        const recorded = if (index == 0) "." else try relativeFrom(self.allocator, self.entry_dir, relative);
        if (index != 0) try self.imports.append(self.allocator, .{ .path = recorded, .digest = digest });
        if (std.mem.endsWith(u8, relative, ".node")) {
            try self.addHost(recorded);
            try self.issue(recorded, "", .native_addon);
            try self.modules.append(self.allocator, .{ .path = path, .bytes = bytes, .source = "" });
            return digest;
        }
        var scratch = std.heap.ArenaAllocator.init(scratch_allocator);
        defer scratch.deinit();
        const a = scratch.allocator();
        const decoded = try decode(a, bytes, self.service.limits.source_bytes - self.source_bytes);
        const compile = index != 0 and std.mem.endsWith(u8, relative, ".mdx");
        const analyzer = self.service.analyzer;
        const result = analyzer.inspect(analyzer.context, a, self.io, path, decoded, compile) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.StaticAnalysisFailed,
        };
        try self.io.checkCancel();
        const source = if (compile) result.compiled orelse return error.InvalidStaticAnalysis else decoded;
        if ((!compile and result.compiled != null) or !std.unicode.utf8ValidateSlice(source))
            return error.InvalidStaticAnalysis;
        if (source.len > self.service.limits.source_bytes - self.source_bytes or result.sites.len > self.service.limits.sites - self.sites)
            return error.ModuleClosureLimit;
        self.source_bytes += source.len;
        self.sites += result.sites.len;
        if (result.unparsed) {
            try self.issue(recorded, "", .unparsed);
        } else if (result.computed != 0) {
            try self.issue(recorded, "", .{ .computed = result.computed });
        }

        var links: std.ArrayList(model.Link) = .empty;
        var ranges: Ranges = .{ .iterator = std.unicode.Utf8View.initUnchecked(source).iterator() };
        var resolutions: std.StringHashMapUnmanaged(resolver.Resolution) = .empty;
        defer {
            var iterator = resolutions.valueIterator();
            while (iterator.next()) |row| row.deinit();
        }
        for (result.sites) |site| {
            try self.io.checkCancel();
            if (site.literal.len > self.resolver.options.path_bytes) return error.ModuleClosureLimit;
            if (site.load == .static) try ranges.validate(site.load.static);
            const row = try resolutions.getOrPut(a, site.literal);
            if (!row.found_existing) {
                row.value_ptr.* = self.resolver.resolve(a, self.io, relative, site.literal) catch |err| {
                    _ = resolutions.remove(site.literal);
                    return self.budget.failure(err);
                };
                if (row.value_ptr.host_import) try self.addHost(site.literal);
                for (row.value_ptr.problems) |problem| {
                    try self.issue(recorded, site.literal, .{
                        .resolution = .{ .reason = problem.reason, .detail = try self.allocator.dupe(u8, problem.detail) },
                    });
                }
            }
            const resolved = row.value_ptr.*;
            if (compile and std.mem.eql(u8, site.literal, "@smthrs/registry/Prompt/jsx-runtime") and resolved.targets.len > 0) {
                try self.issue(recorded, site.literal, .mapped_mdx_runtime);
                continue;
            }
            for (resolved.targets) |target| try self.enqueue(target);
            try self.linkSite(recorded, site, resolved, &links);
        }
        if (compile) {
            const filename = std.fs.path.basename(relative);
            const declaration = try std.mem.concat(a, u8, &.{ "./", filename[0 .. filename.len - 4], ".d.mdx.ts" });
            var resolved = self.resolver.resolve(a, self.io, relative, declaration) catch |err| return self.budget.failure(err);
            defer resolved.deinit();
            for (resolved.targets) |target| try self.enqueue(target);
        }
        try self.modules.append(self.allocator, .{
            .path = path,
            .bytes = bytes,
            .source = try self.allocator.dupe(u8, source),
            .links = links.items,
        });
        return digest;
    }

    fn linkSite(self: *Walk, recorded: []const u8, site: Site, resolved: resolver.Resolution, links: *std.ArrayList(model.Link)) Error!void {
        const relative = std.mem.startsWith(u8, site.literal, "./") or std.mem.startsWith(u8, site.literal, "../");
        const package_import = std.mem.startsWith(u8, site.literal, "#");
        switch (site.load) {
            .pin => {},
            .runtime => if (relative or resolved.targets.len != 0) try self.issue(recorded, site.literal, .runtime_project_module),
            .static => |span| {
                if ((relative and resolved.targets.len == 1) or
                    (package_import and resolved.package_targets == 1 and resolved.targets.len == 1 and resolved.problems.len == 0))
                {
                    try links.append(self.allocator, .{ .start = span.start, .end = span.end, .target = try self.absolute(resolved.targets[0]) });
                } else if (package_import) {
                    try self.issue(recorded, site.literal, .ambiguous_package_import);
                } else if (!relative and resolved.targets.len > 0) {
                    try self.issue(recorded, site.literal, .mapped_static_alias);
                }
            },
        }
    }

    fn addHost(self: *Walk, name: []const u8) Error!void {
        const known = try self.host.getOrPut(self.allocator, name);
        if (!known.found_existing) known.key_ptr.* = try self.allocator.dupe(u8, name);
    }

    fn issue(self: *Walk, importer: []const u8, literal: []const u8, reason: @FieldType(Issue, "reason")) Error!void {
        if (self.issues.items.len >= self.service.limits.sites) return error.ModuleClosureLimit;
        try self.issues.append(self.allocator, .{ .module = importer, .literal = try self.allocator.dupe(u8, literal), .reason = reason });
    }

    fn absolute(self: *Walk, relative: []const u8) Error![]const u8 {
        const root = self.resolver.root_label;
        const separator = if (root.len == 1) "" else "/";
        if (root.len +| separator.len +| relative.len > self.resolver.options.path_bytes) return error.ModuleClosureLimit;
        return std.mem.concat(self.allocator, u8, &.{ root, separator, relative });
    }
};

const BudgetedFiles = struct {
    base: file_service.Files,
    remaining: usize,
    bytes: usize,
    exhausted: bool = false,

    fn claim(self: *BudgetedFiles) file_service.Error!void {
        if (self.remaining == 0) return self.exhaust();
        self.remaining -= 1;
    }

    fn exhaust(self: *BudgetedFiles) file_service.Error {
        self.exhausted = true;
        return error.ModuleFileUnreadable;
    }

    fn failure(self: *const BudgetedFiles, err: Error) Error {
        return if (self.exhausted) error.ModuleClosureLimit else err;
    }

    fn kind(context: ?*anyopaque, io: Io, path: []const u8) file_service.Error!file_service.Kind {
        const self: *BudgetedFiles = @ptrCast(@alignCast(context orelse return error.UnsupportedModuleFileSystem));
        try self.claim();
        return self.base.kind(self.base.context, io, path);
    }

    fn read(context: ?*anyopaque, allocator: Allocator, io: Io, path: []const u8, max: usize) file_service.Error!?[]u8 {
        const self: *BudgetedFiles = @ptrCast(@alignCast(context orelse return error.UnsupportedModuleFileSystem));
        try self.claim();
        const bytes = self.base.read(self.base.context, allocator, io, path, @min(max, self.bytes)) catch |err| {
            if (err == error.ModuleFileTooLarge and max > self.bytes) return self.exhaust();
            return err;
        } orelse return null;
        if (bytes.len > @min(max, self.bytes)) {
            allocator.free(bytes);
            return self.exhaust();
        }
        self.bytes -= bytes.len;
        return bytes;
    }
};

const Ranges = struct {
    iterator: std.unicode.Utf8Iterator,
    units: u32 = 0,

    fn validate(cursor: *Ranges, span: Span) Error!void {
        if (span.end <= span.start or span.start < cursor.units) return error.InvalidStaticAnalysis;
        try cursor.advance(span.start);
        const begin = cursor.iterator.i;
        try cursor.advance(span.end);
        const literal = cursor.iterator.bytes[begin..cursor.iterator.i];
        if (literal.len < 2 or (literal[0] != '"' and literal[0] != '\'' and literal[0] != '`') or
            literal[0] != literal[literal.len - 1]) return error.InvalidStaticAnalysis;
    }

    fn advance(cursor: *Ranges, to: u32) Error!void {
        while (cursor.units < to) {
            const point = cursor.iterator.nextCodepoint() orelse return error.InvalidStaticAnalysis;
            cursor.units = std.math.add(u32, cursor.units, if (point > 0xffff) 2 else 1) catch return error.InvalidStaticAnalysis;
        }
        if (cursor.units != to) return error.InvalidStaticAnalysis;
    }
};

fn relativeFrom(allocator: Allocator, from: []const u8, to: []const u8) Allocator.Error![]const u8 {
    var left = std.mem.tokenizeScalar(u8, from, '/');
    var right = std.mem.tokenizeScalar(u8, to, '/');
    while (left.peek()) |component| {
        const target = right.peek() orelse break;
        if (!std.mem.eql(u8, target, component)) break;
        _ = left.next();
        _ = right.next();
    }
    var result: std.ArrayList(u8) = .empty;
    defer result.deinit(allocator);
    while (left.next()) |_| try result.appendSlice(allocator, "../");
    try result.appendSlice(allocator, right.rest());
    return result.toOwnedSlice(allocator);
}

/// WHATWG TextDecoder replacement and the leading UTF-8 BOM rule.
pub fn decode(allocator: Allocator, input: []const u8, remaining: usize) Error![]const u8 {
    const bytes = if (std.mem.startsWith(u8, input, "\xef\xbb\xbf")) input[3..] else input;
    if (bytes.len > remaining) return error.ModuleClosureLimit;
    if (std.unicode.utf8ValidateSlice(bytes)) return bytes;
    var result: std.ArrayList(u8) = .empty;
    defer result.deinit(allocator);
    var position: usize = 0;
    while (position < bytes.len) {
        const lead = bytes[position];
        const width: usize = switch (lead) {
            0x00...0x7f => 1,
            0xc2...0xdf => 2,
            0xe0...0xef => 3,
            0xf0...0xf4 => 4,
            else => 0,
        };
        const lower: u8 = switch (lead) {
            0xe0 => 0xa0,
            0xf0 => 0x90,
            else => 0x80,
        };
        const upper: u8 = switch (lead) {
            0xed => 0x9f,
            0xf4 => 0x8f,
            else => 0xbf,
        };
        var next = position + 1;
        while (next < bytes.len and next - position < width) : (next += 1) {
            const first = next == position + 1;
            if (bytes[next] < (if (first) lower else 0x80) or bytes[next] > (if (first) upper else 0xbf))
                break;
        }
        const chunk = if (next - position == width) bytes[position..next] else "\xef\xbf\xbd";
        if (chunk.len > remaining - result.items.len) return error.ModuleClosureLimit;
        try result.appendSlice(allocator, chunk);
        position = next;
    }
    return result.toOwnedSlice(allocator);
}

test {
    _ = @import("module_closure_conformance.zig");
}
