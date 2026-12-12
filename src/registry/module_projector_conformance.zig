const std = @import("std");
const builtin = @import("builtin");
const registry = @import("../registry.zig");
const discovery = @import("discovery.zig");
const markdown = @import("markdown.zig");
const closure = @import("module_closure.zig");
const scanner = @import("module_scan.zig");
const file_service = @import("module_resolver_files.zig");
const projector = @import("module_projector.zig");
const crypto = @import("../crypto.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;
const root = "/repo/flows";
const plain = "export default Flow.make('Tag', { description: 'Detached plain', capabilities: [], prompt: promptBody });\n";
const with_helper =
    \\import { Schema as S } from 'effect';
    \\import { fixture } from '../shared/tool.js';
    \\'use local';
    \\export default Flow.make('Tag', { description: 'Detached fixture', name: 'old', capabilities: ['fs:read:docs'], payload: { query: S.String }, effects: { reads: ['docs/**'] }, budget: { tokens: 80, onExceeded: 'park' }, model: ['fast', 'fallback'], modelInvocable: false });
    \\
;
const helper = "export const fixture = 7;\n";

const Blobs = struct {
    const Row = struct { path: []const u8, bytes: []const u8 };
    rows: []const Row,

    fn kind(context: ?*anyopaque, _: std.Io, path: []const u8) file_service.Error!file_service.Kind {
        const self: *const Blobs = @ptrCast(@alignCast(context orelse return error.UnsupportedModuleFileSystem));
        for (self.rows) |row| {
            if (std.mem.eql(u8, path, row.path)) return .file;
            if (std.mem.startsWith(u8, row.path, path) and row.path.len > path.len and row.path[path.len] == '/') return .directory;
        }
        return .missing;
    }

    fn read(context: ?*anyopaque, alloc: std.mem.Allocator, _: std.Io, path: []const u8, maximum: usize) file_service.Error!?[]u8 {
        const self: *const Blobs = @ptrCast(@alignCast(context orelse return error.UnsupportedModuleFileSystem));
        for (self.rows) |row| {
            if (!std.mem.eql(u8, path, row.path)) continue;
            if (row.bytes.len > maximum) return error.ModuleFileTooLarge;
            return try alloc.dupe(u8, row.bytes);
        }
        return null;
    }

    fn files(self: *Blobs) file_service.Files {
        return .{ .context = self, .kind = kind, .read = read };
    }
};

fn candidate(path: []const u8, source: []const u8) !discovery.Entry {
    const directory = std.fs.path.dirnamePosix(path).?;
    return .{
        .path = path,
        .filename = std.fs.path.basenamePosix(path),
        .directory = directory,
        .root = root,
        .path_name = directory[root.len + 1 ..],
        .source = .{ .name = "project", .root = root },
        .metadata = source,
        .content_digest = try crypto.Digest.standard.digest(source),
    };
}

fn scoped(files: file_service.Files, analyzer: *scanner.Scanner) projector.ScopedMeasure {
    return .{ .closure_service = .{
        .resolver = .{ .root_label = root, .files = files },
        .analyzer = analyzer.analyzer(),
        .digest = .standard,
    } };
}

test "guarded Module projector reproduces pinned plain and measured declaration and execution identities" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var blobs: Blobs = .{ .rows = &.{
        .{ .path = "plain/flow.ts", .bytes = plain },
        .{ .path = "task/flow.ts", .bytes = with_helper },
        .{ .path = "shared/tool.ts", .bytes = helper },
    } };
    var analyzer: scanner.Scanner = .{};
    var port = scoped(blobs.files(), &analyzer);
    var adapter: projector.Projector = .{ .measure_closure = port.port(), .digest = .standard };
    var mixed: markdown.Projector = .{ .frontmatter = markdown.local_frontmatter, .module = adapter.service() };
    const discover = mixed.service();
    var entry = try candidate(root ++ "/plain/flow.ts", plain);
    // Supply the actual discovery prefix, while binding the full file digest.
    entry.metadata = plain[0 .. plain.len - 1];
    const first = try discover.project(discover.context, a, io, entry);
    try std.testing.expectEqual(@as(usize, 0), first.warnings.len);
    const descriptor = try registry.Descriptor.decodeWire(a, first.descriptor.?);
    try std.testing.expectEqualStrings("e950de7e181232bb048b3a23532fb5993a95e70930d3f0399959c403ceac2bf1", &try descriptor.declarationDigest(a, .standard));
    try std.testing.expectEqualStrings("48e351fff21d80f6bb4ff6b179a20ee03bfdbff0fe45eec894cd9864ff577270", &(try descriptor.executionDigest(a, .standard)).?);
    const first_body = descriptor.value.object.get("body").?.object;
    try std.testing.expect(first_body.get("prompt").?.bool);
    try std.testing.expect(!first_body.contains("imports") and !first_body.contains("hostImports"));

    const result = try discover.project(discover.context, a, io, try candidate(root ++ "/task/flow.ts", with_helper));
    try std.testing.expectEqual(@as(usize, 1), result.warnings.len);
    try std.testing.expect(result.warnings[0].code == .name_field_ignored);
    const projected = try registry.Descriptor.decodeWire(a, result.descriptor.?);
    try std.testing.expectEqualStrings("11f3a78d90045d5fa5458286d90e7bd27d28792b5e522b38fff3747f6cfdaf3f", &(try projected.executionDigest(a, .standard)).?);
    // The pinned declaration hasher requires nested ModuleImport class rows
    // to be projected to ordinary wire objects before canonical hashing.
    try std.testing.expectEqualStrings("b6eff8b7b4a4de305062dfefed13251e7d93ebdf2524e2ae2e5af867752b6366", &try projected.declarationDigest(a, .standard));
    const body = projected.value.object.get("body").?.object;
    try std.testing.expectEqualStrings("../shared/tool.ts", body.get("imports").?.array.items[0].object.get("path").?.string);
    try std.testing.expectEqualStrings("9b4585a6e43e683af4a0ab87aa53b45019c4ed0d9c849b6ed52a67d503028d59", body.get("imports").?.array.items[0].object.get("contentDigest").?.string);
    try std.testing.expectEqualStrings("effect", body.get("hostImports").?.array.items[0].string);
    try std.testing.expect(!projected.model_invocable);
    try std.testing.expectEqual(@as(i64, 80), projected.value.object.get("budget").?.object.get("tokens").?.integer);
    try std.testing.expectEqualStrings("string", projected.value.object.get("input").?.object.get("document").?.object.get("schema").?.object.get("properties").?.object.get("query").?.object.get("type").?.string);
}

test "guarded Module projector refuses unknown authority before invoking measurement" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const NoRead = struct {
        calls: usize = 0,
        fn measure(raw: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: discovery.Entry) anyerror!closure.Snapshot {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            self.calls += 1;
            return error.UnexpectedRead;
        }
    };
    var reads: NoRead = .{};
    var adapter: projector.Projector = .{ .measure_closure = .{ .context = &reads, .measure = NoRead.measure }, .digest = .standard };
    const discover = adapter.service();
    for ([_][]const u8{
        "export default Flow.make('Tag', { description: 'Fixture', capabilities: decide() });",
        "export default Flow.make('Tag', { description: 'Fixture', flows: names, capabilities: ['fs:read:docs'] });",
        "export default Flow.make('Tag', { description: 'Fixture', budget: 42 });",
        "export default Flow.make('Tag', { description: 'Fixture', model: choose() });",
        "export default Flow.make('Tag', { description: 'Fixture', ...unknown });",
    }) |source| {
        const result = try discover.project(discover.context, arena.allocator(), io, try candidate(root ++ "/task/flow.ts", source));
        try std.testing.expect(result.descriptor == null);
        try std.testing.expect(result.warnings.len != 0);
    }
    try std.testing.expectEqual(@as(usize, 0), reads.calls);
}

test "guarded Module projector independently checks the selected metadata prefix and snapshot helper pins" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    var blobs: Blobs = .{ .rows = &.{
        .{ .path = "task/flow.ts", .bytes = with_helper },
        .{ .path = "shared/tool.ts", .bytes = helper },
    } };
    var analyzer: scanner.Scanner = .{};
    var source = scoped(blobs.files(), &analyzer);
    const Evidence = struct {
        underlying: projector.Measure,
        corruption: enum { clean, pin, scope, cancel } = .clean,

        fn measure(context: ?*anyopaque, alloc: std.mem.Allocator, host_io: std.Io, entry: discovery.Entry) anyerror!closure.Snapshot {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            if (self.corruption == .cancel) return error.Canceled;
            var result = try self.underlying.measure(self.underlying.context, alloc, host_io, entry);
            errdefer result.deinit();
            switch (self.corruption) {
                .pin => {
                    const pins = try result.arena.allocator().dupe(closure.Import, result.imports);
                    pins[0].digest = @splat('f');
                    result.imports = pins;
                },
                .scope => {
                    const modules = try result.arena.allocator().dupe(@TypeOf(result.modules[0]), result.modules);
                    modules[1].path = "/repo/flows-other/tool.ts";
                    result.modules = modules;
                },
                .clean, .cancel => {},
            }
            return result;
        }
    };
    var evidence: Evidence = .{ .underlying = source.port() };
    var adapter: projector.Projector = .{
        .measure_closure = .{ .context = &evidence, .measure = Evidence.measure },
        .digest = .standard,
    };
    const discover = adapter.service();
    const valid = try candidate(root ++ "/task/flow.ts", with_helper);
    var changed = valid;
    changed.metadata = "export default Flow.make('Tag', { description: 'A different prefix' });";
    var result = try discover.project(discover.context, arena.allocator(), io, changed);
    try std.testing.expect(result.descriptor == null and result.warnings[0].code == .unreadable);
    changed = valid;
    changed.content_digest = @splat('0');
    result = try discover.project(discover.context, arena.allocator(), io, changed);
    try std.testing.expect(result.descriptor == null and result.warnings[result.warnings.len - 1].code == .unreadable);

    evidence.corruption = .pin;
    result = try discover.project(discover.context, arena.allocator(), io, valid);
    try std.testing.expect(result.descriptor == null and result.warnings[result.warnings.len - 1].code == .unsupported_module_metadata);
    evidence.corruption = .scope;
    result = try discover.project(discover.context, arena.allocator(), io, valid);
    try std.testing.expect(result.descriptor == null and result.warnings[result.warnings.len - 1].code == .outside_root);
    evidence.corruption = .cancel;
    try std.testing.expectError(error.Canceled, discover.project(discover.context, arena.allocator(), io, valid));
}

test "guarded Module projector returns diagnostics for an escaping import and native physical source change" {
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    var directory = std.testing.tmpDir(.{});
    defer directory.cleanup();
    try directory.dir.createDirPath(io, "task");
    const escaped = "import \"../../outside.ts\"; export default Flow.make('Tag', { description: 'Fixture' });";
    try directory.dir.writeFile(io, .{ .sub_path = "task/flow.ts", .data = escaped });
    var pinned: @import("module_resolver.zig").PinnedFiles = .{ .root = directory.dir };
    var analyzer: scanner.Scanner = .{};
    var source = scoped(pinned.files(), &analyzer);
    var adapter: projector.Projector = .{ .measure_closure = source.port(), .digest = .standard };
    const discover = adapter.service();
    const entry = try candidate(root ++ "/task/flow.ts", escaped);
    const refusal = try discover.project(discover.context, arena.allocator(), io, entry);
    try std.testing.expect(refusal.descriptor == null and refusal.warnings[0].code == .outside_root);
    try directory.dir.writeFile(io, .{ .sub_path = "task/flow.ts", .data = plain });
    const rewritten = try discover.project(discover.context, arena.allocator(), io, entry);
    try std.testing.expect(rewritten.descriptor == null and rewritten.warnings[0].code == .unreadable);
}

test "guarded Module projector yields a pinned catalog entry through the ordinary discovery walker" {
    const Catalog = struct {
        closes: usize = 0,

        fn open(raw: ?*anyopaque, _: std.mem.Allocator, _: std.Io, source: registry.Source) registry.DiscoveryError!discovery.Directory {
            if (!std.mem.eql(u8, source.root, root)) return error.InvalidRoot;
            return .{ .context = raw, .path = root, .identity = 1, .list = list, .child = child, .read = noRead, .close = close };
        }

        fn list(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, limit: usize) registry.DiscoveryError![]const discovery.Node {
            if (limit == 0) return error.LimitExceeded;
            return &.{.{ .name = "task", .kind = .directory }};
        }

        fn child(raw: ?*anyopaque, _: std.mem.Allocator, _: std.Io, path: []const u8) registry.DiscoveryError!discovery.Directory {
            if (!std.mem.eql(u8, path, "task")) return error.RootMissing;
            return .{ .context = raw, .path = root ++ "/task", .identity = 2, .list = task, .child = noChild, .read = read, .close = close };
        }

        fn task(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, limit: usize) registry.DiscoveryError![]const discovery.Node {
            if (limit == 0) return error.LimitExceeded;
            return &.{.{ .name = "flow.ts", .kind = .file, .size = with_helper.len }};
        }

        fn read(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, path: []const u8, limit: usize) registry.DiscoveryError![]const u8 {
            if (!std.mem.eql(u8, path, "flow.ts")) return error.ReadFailed;
            if (with_helper.len > limit) return error.LimitExceeded;
            return with_helper;
        }

        fn noRead(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: []const u8, _: usize) registry.DiscoveryError![]const u8 {
            return error.ReadFailed;
        }

        fn noChild(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: []const u8) registry.DiscoveryError!discovery.Directory {
            return error.RootMissing;
        }

        fn close(raw: ?*anyopaque, _: std.Io) void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            self.closes += 1;
        }

        fn body(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: []const u8, _: []const u8, _: usize) registry.RegistryError![]u8 {
            return error.BodyUnavailable;
        }
    };
    var blobs: Blobs = .{ .rows = &.{
        .{ .path = "task/flow.ts", .bytes = with_helper },
        .{ .path = "shared/tool.ts", .bytes = helper },
    } };
    var catalog: Catalog = .{};
    var analyzer: scanner.Scanner = .{};
    var measured = scoped(blobs.files(), &analyzer);
    var module: projector.Projector = .{ .measure_closure = measured.port(), .digest = .standard };
    var mixed: markdown.Projector = .{ .frontmatter = markdown.local_frontmatter, .module = module.service() };
    var walker: discovery.Walker = .{
        .files = .{ .context = &catalog, .open = Catalog.open },
        .projector = mixed.service(),
        .digest = .standard,
    };
    var owner = try registry.Registry.init(allocator, io, .standard, walker.service(), .{ .context = null, .read = Catalog.body }, &.{.{ .name = "project", .root = root }});
    defer owner.deinit();
    var view = try owner.view();
    defer view.deinit();
    const entry = try view.get("task");
    try std.testing.expectEqual(@as(usize, 2), catalog.closes);
    try std.testing.expectEqual(@as(usize, 1), view.entries().len);
    try std.testing.expectEqualStrings("11f3a78d90045d5fa5458286d90e7bd27d28792b5e522b38fff3747f6cfdaf3f", &(try entry.executionDigest(allocator, .standard)).?);
}
