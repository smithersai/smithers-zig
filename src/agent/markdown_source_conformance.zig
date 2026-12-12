const std = @import("std");
const builtin = @import("builtin");
const artifacts = @import("../artifacts.zig");
const capability = @import("../capability.zig");
const crypto = @import("../crypto.zig");
const registry = @import("../registry.zig");
const historical = @import("../registry/historical_source.zig");
const restore = @import("../registry/execution_snapshot_restore.zig");
const markdown = @import("markdown_source.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const allocator = std.testing.allocator;
const io = std.testing.io;
const flow = "release-notes";
const project_source: registry.Source = .{ .name = "project", .root = "/workspace/flows" };
const old_dir = "/workspace/flows/original";
const new_dir = "/workspace/flows/revised";
const approved_text = "---\n{\"description\":\"Original metadata\",\"capabilities\":[\"fs:read:fixture/original\"],\"model\":\"original-seat\"}\n---\nSummarize the approved text.\n";
const current_text = "---\n{\"description\":\"Revised metadata\",\"capabilities\":[\"fs:read:fixture/revised\"],\"model\":\"revised-seat\"}\n---\nSummarize the revised text.\n";
const inherited_text = "---\n{\"description\":\"Omitted ceiling\"}\n---\nFixture body.\n";
const empty_text = "---\n{\"description\":\"Empty ceiling\",\"capabilities\":[]}\n---\nFixture body.\n";
const wildcard_text = "---\n{\"description\":\"Explicit wildcard\",\"capabilities\":[\"*\"]}\n---\nFixture body.\n";
const model_resource = "fixture/model";

const Live = struct {
    text: []const u8,
    directory: []const u8,

    fn scan(context: ?*anyopaque, alloc: Allocator, host: Io, source: registry.Source) registry.DiscoveryError!registry.SourceScan {
        const live: *Live = @ptrCast(@alignCast(context.?));
        return .{ .entries = try alloc.dupe(std.json.Value, &.{try live.project(alloc, host, source)}) };
    }

    fn project(live: Live, alloc: Allocator, host: Io, source: registry.Source) registry.DiscoveryError!std.json.Value {
        var projector: registry.markdown.Projector = .{ .frontmatter = registry.markdown.json_frontmatter };
        const service = projector.service();
        const digest = crypto.Digest.standard.digest(live.text) catch return error.Unknown;
        const output = try service.project(service.context, alloc, host, .{
            .filename = "flow.mdx",
            .path = try std.fmt.allocPrint(alloc, "{s}/flow.mdx", .{live.directory}),
            .directory = live.directory,
            .root = source.root,
            .path_name = flow,
            .metadata = live.text,
            .content_digest = digest,
            .source = source,
        });
        return output.descriptor orelse error.ReadFailed;
    }

    fn body(context: ?*anyopaque, alloc: Allocator, host: Io, root: []const u8, path: []const u8, limit: usize) registry.RegistryError![]u8 {
        const live: *Live = @ptrCast(@alignCast(context.?));
        try host.checkCancel();
        if (!std.mem.eql(u8, root, project_source.root) or !std.mem.startsWith(u8, path, live.directory) or limit < live.text.len) return error.BodyUnavailable;
        if (!std.mem.eql(u8, path[live.directory.len..], "/flow.mdx")) return error.BodyUnavailable;
        return alloc.dupe(u8, live.text);
    }
};

fn execution(host: *registry.Registry) ![64]u8 {
    var view = try host.view();
    defer view.deinit();
    return (try (try view.get(flow)).executionDigest(allocator, .standard)).?;
}

test "Markdown source separates omitted and empty executable ceilings from current host model admission" {
    var live: Live = .{ .text = inherited_text, .directory = new_dir };
    var host = try registry.Registry.init(allocator, io, .standard, .{ .context = &live, .scan = Live.scan }, .{ .context = &live, .read = Live.body }, &.{project_source});
    defer host.deinit();
    var grant = try capability.CapabilitySet.fromPatterns(allocator, &.{
        try capability.parsePattern("fs:read:fixture/**"), try capability.parsePattern("model:call:" ++ model_resource),
    });
    defer grant.deinit();
    const reader: markdown.Reader = .{ .sources = .{ .registry = &host }, .digest = .standard };
    var request: markdown.Request = .{
        .flow = flow,
        .execution = try execution(&host),
        .prompt = try crypto.Digest.standard.digest("Fixture body.\n"),
        .phase = .current_admission,
        .authority = &grant,
    };
    var inherited = try reader.load(allocator, io, request);
    defer inherited.deinit();
    try std.testing.expect(!inherited.archived());
    const can_read = try capability.parse("fs:read:fixture/example");
    const cannot_read = try capability.parse("fs:read:external/example");
    try std.testing.expect(inherited.executableAuthority().allows(can_read));
    try std.testing.expect(!inherited.executableAuthority().allows(cannot_read));
    try inherited.requireHostModel(model_resource);
    try std.testing.expectError(error.CapabilityOutsideGrant, inherited.requireHostModel("fixture/other-model"));
    live.text = empty_text;
    try host.refresh(&.{project_source});
    request.execution = try execution(&host);
    var empty = try reader.load(allocator, io, request);
    defer empty.deinit();
    try std.testing.expect(!empty.executableAuthority().allows(can_read));
    try std.testing.expect(!empty.executableAuthority().allows(try capability.parse("model:call:" ++ model_resource)));
    try empty.requireHostModel(model_resource);
    try std.testing.expectError(error.CapabilityOutsideGrant, empty.requireHostModel("fixture/other-model"));
    request.prompt = @splat('0');
    try std.testing.expectError(error.ExecutionIdentityConflict, reader.load(allocator, io, request));
    request.prompt = null;
    live.text = wildcard_text;
    try host.refresh(&.{project_source});
    request.execution = try execution(&host);
    try std.testing.expectError(error.CapabilityOutsideGrant, reader.load(allocator, io, request));

    var restricted_source = project_source;
    restricted_source.undeclared_capabilities = .none;
    live.text = inherited_text;
    try host.refresh(&.{restricted_source});
    request.execution = try execution(&host);
    var restricted = try reader.load(allocator, io, request);
    defer restricted.deinit();
    try std.testing.expect(!restricted.executableAuthority().allows(can_read));
    try restricted.requireHostModel(model_resource);
}

const Archive = struct {
    indexes: Io.Dir,
    artifacts: artifacts.Store,
    lock_root: Io.Dir,
    approved: [64]u8 = undefined,
    authorizations: usize = 0,
    granted: bool = true,

    fn restorer(archive: *Archive, host: Io) restore.Restorer {
        return .{
            .reader = .{ .executions = archive.indexes, .store = archive.artifacts, .runtime = artifacts.runtime(host, .standard), .digest = .standard },
            .lockfiles = .{ .context = archive, .measure = measure },
            .validator = .{ .context = null, .verify = verify },
        };
    }

    fn authorize(context: ?*anyopaque, _: Allocator, host: Io, name: []const u8, digest: [64]u8) historical.Error!?restore.Restorer {
        const archive: *Archive = @ptrCast(@alignCast(context.?));
        try host.checkCancel();
        archive.authorizations += 1;
        if (!archive.granted or !std.mem.eql(u8, flow, name) or !std.mem.eql(u8, &archive.approved, &digest)) return null;
        return archive.restorer(host);
    }

    fn measure(context: ?*anyopaque, alloc: Allocator, host: Io) anyerror![64]u8 {
        const archive: *Archive = @ptrCast(@alignCast(context.?));
        const reader: registry.lockfiles.Reader = .{ .root = archive.lock_root, .digest = .standard };
        return reader.measure(alloc, host);
    }

    fn verify(_: ?*anyopaque, _: Allocator, host: Io, entry: registry.Descriptor, path: []const u8, modules: []const restore.Module) anyerror!void {
        try host.checkCancel();
        if (entry.body_kind != .Markdown or modules.len != 1 or modules[0].links.len != 0 or
            !std.mem.eql(u8, path, old_dir ++ "/flow.mdx") or !std.mem.eql(u8, modules[0].bytes, approved_text) or
            !std.mem.eql(u8, modules[0].source, approved_text)) return error.CompilationChanged;
    }
};

test "Markdown source uses retained prompt, base directory, model and claims only during exact approved replay" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    try scratch.dir.createDir(io, "executions", .default_dir);
    const indexes = try scratch.dir.openDir(io, "executions", .{ .follow_symlinks = false });
    defer indexes.close(io);
    const runtime = artifacts.runtime(io, .standard);
    var files = try artifacts.filesystem.FileStore.open(runtime, scratch.dir, "objects", .{ .max_blob_bytes = .limited(32 * 1024) });
    defer files.deinit(runtime);
    var archive: Archive = .{ .indexes = indexes, .artifacts = files.store(), .lock_root = scratch.dir };
    var lease: registry.snapshot_lease.Service = .{ .root = indexes, .entropy = .system };
    const restorer = archive.restorer(io);
    const writer: registry.execution_snapshot_publish.Publisher = .{
        .executions = indexes,
        .store = files.store(),
        .runtime = runtime,
        .digest = .standard,
        .lockfiles = restorer.lockfiles,
        .validator = restorer.validator,
        .lease = lease.asPublisherLease(),
        .random = .system,
    };
    var fixture: std.heap.ArenaAllocator = .init(allocator);
    defer fixture.deinit();
    const fixture_mem = fixture.allocator();
    const previous: Live = .{ .text = approved_text, .directory = old_dir };
    const descriptor = try previous.project(fixture_mem, io, project_source);
    const path = old_dir ++ "/flow.mdx";
    const pinned = try writer.pin(allocator, .{
        .descriptor = descriptor,
        .entry = path,
        .entry_bytes = approved_text,
        .modules = &.{.{ .path = path, .bytes = approved_text, .source = approved_text }},
    });
    try std.testing.expect(pinned == .ok);
    archive.approved = pinned.ok.execution;

    var live: Live = .{ .text = current_text, .directory = new_dir };
    var host = try registry.Registry.init(allocator, io, .standard, .{ .context = &live, .scan = Live.scan }, .{ .context = &live, .read = Live.body }, &.{project_source});
    defer host.deinit();
    var grant = try capability.CapabilitySet.fromPatterns(allocator, &.{
        try capability.parsePattern("fs:read:fixture/**"), try capability.parsePattern("model:call:" ++ model_resource),
    });
    defer grant.deinit();
    const reader: markdown.Reader = .{ .sources = .{ .registry = &host, .archive = .{ .context = &archive, .authorize = Archive.authorize } }, .digest = .standard };
    var request: markdown.Request = .{
        .flow = flow,
        .execution = archive.approved,
        .prompt = try crypto.Digest.standard.digest("Summarize the approved text.\n"),
        .phase = .current_admission,
        .authority = &grant,
    };
    try std.testing.expectError(error.ExecutionChanged, reader.load(allocator, io, request));
    try std.testing.expectEqual(@as(usize, 0), archive.authorizations);
    var current = request;
    current.execution = try execution(&host);
    current.prompt = try crypto.Digest.standard.digest("Summarize the revised text.\n");
    var admitted = try reader.load(allocator, io, current);
    defer admitted.deinit();
    try std.testing.expect(!admitted.archived());
    try std.testing.expectEqualStrings(current_text, admitted.bytes());
    try std.testing.expectEqualStrings("Revised metadata", try registry.descriptor.requiredString(admitted.descriptor().value, "description"));
    request.phase = .approved_execution;
    archive.granted = false;
    try std.testing.expectError(error.ExecutionChanged, reader.load(allocator, io, request));
    archive.granted = true;
    var other = request;
    other.execution = @splat('0');
    try std.testing.expectError(error.ExecutionChanged, reader.load(allocator, io, other));
    other = request;
    other.flow = "another";
    try std.testing.expectError(error.ExecutionChanged, reader.load(allocator, io, other));
    var chosen = try reader.load(allocator, io, request);
    defer chosen.deinit();
    try std.testing.expect(chosen.archived());
    try std.testing.expectEqualStrings(approved_text, chosen.bytes());
    try std.testing.expectEqualStrings("Original metadata", try registry.descriptor.requiredString(chosen.descriptor().value, "description"));
    const model = registry.descriptor.field(chosen.descriptor().value, "model").?;
    try std.testing.expectEqualStrings("original-seat", try registry.descriptor.requiredString(model, "value"));
    try std.testing.expect(chosen.executableAuthority().allows(try capability.parse("fs:read:fixture/original")));
    try std.testing.expect(!chosen.executableAuthority().allows(try capability.parse("fs:read:fixture/revised")));
    try chosen.requireHostModel(model_resource);

    var args: std.json.ObjectMap = .empty;
    try args.put(fixture_mem, "args", .{ .string = "One paragraph." });
    const prompt = try chosen.render(allocator, io, .{ .object = args });
    defer allocator.free(prompt);
    try std.testing.expectEqualStrings(
        "Summarize the approved text.\n\n\nSupporting skill resources are available relative to this skill directory but are not loaded into context unless needed:\n" ++
            "<skill_resources>\n- Base directory: " ++ old_dir ++ "\n- Resolve relative resource paths from this directory and read only the files you need.\n</skill_resources>\n\nOne paragraph.",
        prompt,
    );
    var narrowed = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.parsePattern("fs:read:fixture/revised")});
    defer narrowed.deinit();
    request.authority = &narrowed;
    try std.testing.expectError(error.CapabilityOutsideGrant, reader.load(allocator, io, request));
    var no_model = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.parsePattern("fs:read:fixture/original")});
    defer no_model.deinit();
    request.authority = &no_model;
    var without_model = try reader.load(allocator, io, request);
    defer without_model.deinit();
    try std.testing.expect(without_model.executableAuthority().allows(try capability.parse("fs:read:fixture/original")));
    try std.testing.expectError(error.CapabilityOutsideGrant, without_model.requireHostModel(model_resource));
}
