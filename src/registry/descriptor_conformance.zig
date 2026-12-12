//! Cross-checks for the pinned Descriptor.ts and Effect 4.1.1 identity formats.
const std = @import("std");
const crypto = @import("../crypto.zig");
const registry = @import("../registry.zig");
const descriptor = @import("descriptor.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;
const old_import_digest = "dfb76a847c8a25d5119f05bbf903dc890a10de8c9cf2dbe3aecb94cd0121660e";
const colocated_execution = "8031d46e86a5794852c05ee28e015972f313b02efe518695f0857ca689ed75db";
const module_execution = "5a259edbcf11993195c694468f0c58bb470b12c32c44ac050abe779d4570af9b";
const module_lockfiles = "af45314a8a7cff86a2eb1073b95f9bc85fad1640809e031318555ce2f4bcf760";
const native_module =
    \\{"name":"fixture","description":"","path":"/main/fixture/flow.zig",
    \\"body":{"_tag":"Module","path":"/main/fixture/flow.zig","contentDigest":"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"},
    \\"input":{"_tag":"Module","path":"/main/fixture/flow.zig","field":"input"},"output":{"_tag":"None"},
    \\"effects":{"reads":[],"writes":[],"mode":"hermetic","onConflict":"fail","tier":"sealed"},"frontmatter":{},
    \\"flows":[],"capabilities":["memory:read:z","memory:read:a"],"model":{"_id":"Option","_tag":"None"},"placement":{"_id":"Option","_tag":"None"},
    \\"modelInvocable":true,"provenance":{"root":"/main","source":"project"}}
;

fn parse(scratch: std.mem.Allocator, value: []const u8) !std.json.Value {
    return std.json.parseFromSliceLeaky(std.json.Value, scratch, value, .{});
}

test "descriptor identities match installing Markdown discovery with and without Options" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const cases = [_]struct { frontmatter: []const u8, execution: []const u8, declaration: []const u8 }{
        .{
            .frontmatter = "{\"description\":\"Local prompt\",\"capabilities\":[]}",
            .execution = "933c550e980c1c6802c8f7042ca3e029be554f7c36be07b9423dd3e5985423df",
            .declaration = "cd013f6faa5a8c8f0706dda3f0f552edbfd724bc34d6dcd73456c23eca1bafa2",
        },
        .{
            .frontmatter = "{\"description\":\"Local prompt\",\"capabilities\":[\"fs:read:docs\",\"Read\"],\"model\":[\"small\",\"fallback\"],\"placement\":\"local\"}",
            .execution = "7bf594738aff53451d9fb8c24991f9833559275d882d62cd9b05f691f299160e",
            .declaration = "011284f90fbb2b1e5a29ef41cfab0057f18719d92e8f8015a7a82dd5b46e0ddc",
        },
    };
    var projector: registry.markdown.Projector = .{ .frontmatter = registry.markdown.json_frontmatter };
    const service = projector.service();
    const root = "/fixtures/flows";
    const folder = root ++ "/task";
    for (cases) |case| {
        const source = try std.fmt.allocPrint(scratch, "---\n{s}\n---\nSample prompt.", .{case.frontmatter});
        const projected = try service.project(service.context, scratch, io, .{
            .filename = "flow.mdx",
            .path = folder ++ "/flow.mdx",
            .directory = folder,
            .root = root,
            .path_name = "task",
            .metadata = source,
            .content_digest = try crypto.Digest.standard.digest(source),
            .source = .{ .name = "project", .root = root },
        });
        try std.testing.expectEqual(@as(usize, 0), projected.warnings.len);
        const value = projected.descriptor orelse return error.MissingFixture;
        const discovered = try descriptor.Descriptor.admit(scratch, value);
        const wire = try descriptor.Descriptor.decodeWire(scratch, value);
        try std.testing.expect(wire.value.object.get("model").?.object.get("_id") == null);
        for ([_]descriptor.Descriptor{ discovered, wire }) |flow| {
            try std.testing.expectEqualStrings(case.execution, &(try flow.executionDigest(allocator, .standard)).?);
            try std.testing.expectEqualStrings(case.declaration, &try flow.declarationDigest(allocator, .standard));
        }
    }
}

test "descriptor identities preserve existing optionless native module and partial-host pins" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const previous = try parse(scratch, native_module);
    const native = try descriptor.Descriptor.admit(scratch, previous);
    try std.testing.expectEqualStrings("5a3f123d26304f1369d9551facedfaa91d1de5a7e230525d9cb58da6049bc293", &(try native.executionDigest(allocator, .standard)).?);
    try std.testing.expectEqualStrings("07240af6879f7243e92ebeffd935c682b9a330d9373a9cc09720cea6c2410427", &try native.declarationDigest(allocator, .standard));

    const partial = try parse(scratch, native_module);
    const incomplete_body = partial.object.getPtr("body").?;
    incomplete_body.object.getPtr("_tag").?.* = .{ .string = "Markdown" };
    partial.object.getPtr("effects").?.* = .{ .object = .empty };
    try std.testing.expectError(error.InvalidDescriptor, descriptor.Descriptor.decodeWire(scratch, partial));
    const compatible = try descriptor.Descriptor.admit(scratch, partial);
    try std.testing.expectEqualStrings("a3fdfa5056cf732a59565dd12e45b426e9e3c7672458e42d1017cc2c5a27bb10", &(try compatible.executionDigest(allocator, .standard)).?);
}

test "descriptor identities verify a pinned upstream module through normal Registry loading" {
    const Fixture = struct {
        reads: usize = 0,

        fn scan(_: ?*anyopaque, scratch: std.mem.Allocator, _: std.Io, _: registry.Source) registry.DiscoveryError!registry.SourceScan {
            const manifest = parse(scratch, @embedFile("execution_snapshot_fixture.json")) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.ReadFailed,
            };
            const entries = try scratch.alloc(std.json.Value, 1);
            entries[0] = manifest.object.get("descriptor").?;
            // A same-directory locator is empty in native discovery.
            entries[0].object.getPtr("lockfiles").?.object.getPtr("root").?.* = .{ .string = "" };
            return .{ .entries = entries };
        }

        fn open(context: ?*anyopaque, arena: std.mem.Allocator, _: std.Io, root: []const u8, path: []const u8, limit: usize) registry.RegistryError![]u8 {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.BodyUnavailable));
            if (!std.mem.eql(u8, root, "/old/project") or !std.mem.eql(u8, path, "/old/project/task/flow.ts") or limit < "source bytes".len)
                return error.BodyUnavailable;
            fixture.reads += 1;
            return arena.dupe(u8, "source bytes");
        }

        fn measure(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, root: []const u8, _: crypto.Digest) registry.LockfileReadError![64]u8 {
            if (!std.mem.eql(u8, root, "/old/project")) return error.LockfileScopeDenied;
            return module_lockfiles.*;
        }
    };
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const wire = try parse(arena.allocator(), @embedFile("execution_snapshot_fixture.json"));
    const decoded = try descriptor.Descriptor.admit(arena.allocator(), wire.object.get("descriptor").?);
    try std.testing.expectEqualStrings(module_execution, &(try decoded.executionDigest(allocator, .standard)).?);

    var fixture: Fixture = .{};
    var authority = try registry.Registry.init(allocator, io, .standard, .{ .context = null, .scan = Fixture.scan }, .{
        .context = &fixture,
        .read = Fixture.open,
        .lockfiles = Fixture.measure,
    }, &.{.{ .name = "project", .root = "/old/project", .lockfile_root = "/old/project" }});
    defer authority.deinit();
    var view = try authority.view();
    defer view.deinit();
    const module = (try view.get("task")).*;
    try std.testing.expectEqualStrings(colocated_execution, &(try module.executionDigest(allocator, .standard)).?);
    try std.testing.expectError(error.ExecutionChanged, authority.loadBody(allocator, module, old_import_digest.*));
    try std.testing.expectEqual(@as(usize, 0), fixture.reads);
    var body = try authority.loadBody(allocator, module, colocated_execution.*);
    defer body.deinit(allocator);
    try std.testing.expectEqualStrings("source bytes", body.bytes);
    try std.testing.expectEqual(@as(usize, 1), fixture.reads);
}
