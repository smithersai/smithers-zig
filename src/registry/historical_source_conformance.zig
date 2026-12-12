const std = @import("std");
const builtin = @import("builtin");
const artifacts = @import("../artifacts.zig");
const crypto = @import("../crypto.zig");
const registry = @import("../registry.zig");
const historical = @import("historical_source.zig");
const restore = @import("execution_snapshot_restore.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const allocator = std.testing.allocator;
const io = std.testing.io;
const name = "task";
const source: registry.Source = .{ .name = "project", .root = "/project/flows" };
const selected: []const registry.Source = &.{source};
const approved_dir = "/project/flows/approved";
const latest_dir = "/project/flows/latest";
const approved_body = "---\n{\"description\":\"Approved description\",\"capabilities\":[]}\n---\nApproved words.\n";
const latest_body = "---\n{\"description\":\"Latest description\",\"capabilities\":[]}\n---\nLatest words.\n";

const Live = struct {
    version: enum { approved, latest, absent } = .approved,
    failure: ?registry.RegistryError = null,
    reads: usize = 0,

    fn scanner(live: *Live) registry.Discovery {
        return .{ .context = live, .scan = scan };
    }

    fn reader(live: *Live) registry.BodyReader {
        return .{ .context = live, .read = read };
    }

    fn scan(context: ?*anyopaque, alloc: Allocator, host: Io, configured: registry.Source) registry.DiscoveryError!registry.SourceScan {
        const live: *Live = @ptrCast(@alignCast(context.?));
        if (live.version == .absent) return .{};
        const value = try project(alloc, host, configured, live.version == .approved);
        return .{ .entries = try alloc.dupe(std.json.Value, &.{value}) };
    }

    fn project(alloc: Allocator, host: Io, configured: registry.Source, approved: bool) registry.DiscoveryError!std.json.Value {
        const directory = if (approved) approved_dir else latest_dir;
        const body = if (approved) approved_body else latest_body;
        const digest = crypto.Digest.standard.digest(body) catch return error.Unknown;
        var projector: registry.markdown.Projector = .{ .frontmatter = registry.markdown.json_frontmatter };
        const port = projector.service();
        const entry = try port.project(port.context, alloc, host, .{
            .filename = "flow.mdx",
            .path = try std.fmt.allocPrint(alloc, "{s}/flow.mdx", .{directory}),
            .directory = directory,
            .root = configured.root,
            .path_name = name,
            .metadata = body,
            .content_digest = digest,
            .source = configured,
        });
        return entry.descriptor orelse error.ReadFailed;
    }

    fn read(context: ?*anyopaque, alloc: Allocator, host: Io, root: []const u8, path: []const u8, limit: usize) registry.RegistryError![]u8 {
        const live: *Live = @ptrCast(@alignCast(context.?));
        try host.checkCancel();
        live.reads += 1;
        if (live.failure) |failure| return failure;
        if (!std.mem.eql(u8, root, source.root)) return error.BodyUnavailable;
        const body = if (std.mem.eql(u8, path, approved_dir ++ "/flow.mdx")) approved_body else if (std.mem.eql(u8, path, latest_dir ++ "/flow.mdx")) latest_body else return error.BodyUnavailable;
        if (limit < body.len) return error.BodyUnavailable;
        return alloc.dupe(u8, body);
    }
};

fn checkSource(value: *const historical.Source, description: []const u8, directory: []const u8, body: []const u8) !void {
    const entry = value.descriptor();
    try std.testing.expectEqualStrings(name, entry.name);
    try std.testing.expectEqual(.Markdown, entry.body_kind);
    try std.testing.expectEqualStrings(description, try registry.descriptor.requiredString(entry.value, "description"));
    try std.testing.expectEqualStrings(directory, try registry.descriptor.requiredString(registry.descriptor.field(entry.value, "body").?, "baseDirectory"));
    try std.testing.expectEqualStrings(body, value.bytes());
}

fn refusal(result: historical.Result) !historical.Failure {
    return switch (result) {
        .failure => |failure| failure,
        .ok => |value| blk: {
            var unexpected = value;
            unexpected.deinit();
            break :blk error.TestExpectedError;
        },
    };
}

test "historical source retains a coherent live selection across refresh and registry close" {
    var live: Live = .{};
    var owned = scope: {
        var host = try registry.Registry.init(allocator, io, .standard, live.scanner(), live.reader(), selected);
        defer host.deinit();
        const reader: historical.Reader = .{ .registry = &host };
        var value = try reader.load(allocator, name, null);
        errdefer value.deinit();
        const execution = (try value.descriptor().executionDigest(allocator, .standard)).?;
        live.version = .latest;
        try host.refresh(selected);
        try std.testing.expectError(error.ExecutionChanged, reader.load(allocator, name, execution));
        try std.testing.expectError(error.NotFound, reader.load(allocator, "other", null));
        try std.testing.expectError(error.ExecutionChanged, reader.load(allocator, "other", execution));
        try std.testing.expectError(error.ExecutionChanged, reader.load(allocator, name, @splat('Z')));
        try std.testing.expectEqual(@as(usize, 1), live.reads);
        break :scope value;
    };
    defer owned.deinit();
    try checkSource(&owned, "Approved description", approved_dir, approved_body);
    try std.testing.expect(owned.closure() == null);
}

const ArchiveFixture = struct {
    temporary: std.testing.TmpDir,
    indexes: Io.Dir,
    files: artifacts.filesystem.FileStore,
    execution: [64]u8 = undefined,
    manifest: artifacts.Digest = undefined,
    artifact_reads: usize = 0,
    source_reads: usize = 0,
    lock_reads: usize = 0,
    authority_calls: usize = 0,
    scopes_granted: usize = 0,
    allow: bool = true,
    allow_other_name: bool = false,
    lock_checked: bool = false,

    fn open() !ArchiveFixture {
        var temporary = std.testing.tmpDir(.{});
        errdefer temporary.cleanup();
        try temporary.dir.createDir(io, "executions", .default_dir);
        const indexes = try temporary.dir.openDir(io, "executions", .{ .follow_symlinks = false });
        errdefer indexes.close(io);
        const files = try artifacts.filesystem.FileStore.open(runtime(io), temporary.dir, "objects", .{ .max_blob_bytes = .limited(8 * 1024 * 1024) });
        return .{ .temporary = temporary, .indexes = indexes, .files = files };
    }

    fn deinit(fixture: *ArchiveFixture) void {
        fixture.files.deinit(runtime(io));
        fixture.indexes.close(io);
        fixture.temporary.cleanup();
    }

    fn install(fixture: *ArchiveFixture) !void {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const value = try Live.project(arena.allocator(), io, source, true);
        var lease: registry.snapshot_lease.Service = .{ .root = fixture.indexes, .entropy = .system };
        const writer: registry.execution_snapshot_publish.Publisher = .{
            .executions = fixture.indexes,
            .store = fixture.files.store(),
            .runtime = runtime(io),
            .digest = .standard,
            .lockfiles = .{ .context = fixture, .measure = measure },
            .validator = .{ .context = null, .verify = verify },
            .lease = lease.asPublisherLease(),
            .random = .system,
        };
        const path = approved_dir ++ "/flow.mdx";
        const result = try writer.pin(allocator, .{
            .descriptor = value,
            .entry = path,
            .entry_bytes = approved_body,
            .modules = &.{.{ .path = path, .bytes = approved_body, .source = approved_body }},
        });
        try std.testing.expect(result == .ok);
        fixture.execution = result.ok.execution;
        fixture.manifest = result.ok.manifest;
        fixture.reset();
    }

    fn reset(fixture: *ArchiveFixture) void {
        fixture.artifact_reads = 0;
        fixture.source_reads = 0;
        fixture.lock_reads = 0;
        fixture.authority_calls = 0;
        fixture.scopes_granted = 0;
        fixture.lock_checked = false;
    }

    fn runtime(host: Io) artifacts.Runtime {
        return artifacts.runtime(host, .standard);
    }

    fn authorize(context: ?*anyopaque, _: Allocator, host: Io, requested: []const u8, expected: [64]u8) historical.Error!?restore.Restorer {
        const fixture: *ArchiveFixture = @ptrCast(@alignCast(context.?));
        fixture.authority_calls += 1;
        try host.checkCancel();
        if (!fixture.allow or (!fixture.allow_other_name and !std.mem.eql(u8, requested, name)) or !std.mem.eql(u8, &expected, &fixture.execution)) return null;
        fixture.scopes_granted += 1;
        return .{
            .reader = .{
                .executions = fixture.indexes,
                .store = .{ .context = fixture, .vtable = &.{ .put = put, .get = get, .has = has, .find_missing = findMissing } },
                .runtime = runtime(host),
                .digest = .standard,
            },
            .lockfiles = .{ .context = fixture, .measure = measure },
            .validator = .{ .context = null, .verify = verify },
        };
    }

    fn measure(context: ?*anyopaque, alloc: Allocator, host: Io) anyerror![64]u8 {
        const fixture: *ArchiveFixture = @ptrCast(@alignCast(context.?));
        fixture.lock_reads += 1;
        const locks: registry.lockfiles.Reader = .{ .root = fixture.temporary.dir, .digest = .standard };
        const measured = try locks.measure(alloc, host);
        fixture.lock_checked = true;
        return measured;
    }

    fn verify(_: ?*anyopaque, _: Allocator, host: Io, entry: registry.Descriptor, path: []const u8, modules: []const restore.Module) anyerror!void {
        try host.checkCancel();
        if (entry.body_kind != .Markdown or modules.len != 1 or modules[0].links.len != 0 or
            !std.mem.eql(u8, path, approved_dir ++ "/flow.mdx") or !std.mem.eql(u8, modules[0].bytes, approved_body) or
            !std.mem.eql(u8, modules[0].source, approved_body)) return error.CompilationChanged;
    }

    fn get(context: *anyopaque, host: artifacts.Runtime, alloc: Allocator, address: artifacts.Digest) artifacts.ArtifactStoreError!artifacts.Read {
        const fixture: *ArchiveFixture = @ptrCast(@alignCast(context));
        fixture.artifact_reads += 1;
        if (address.eql(fixture.manifest)) {
            if (fixture.lock_checked) return error.TransportFailed;
        } else {
            fixture.source_reads += 1;
            if (!fixture.lock_checked) return error.TransportFailed;
        }
        const store = fixture.files.store();
        return store.vtable.get(store.context, host, alloc, address);
    }

    fn put(context: *anyopaque, host: artifacts.Runtime, alloc: Allocator, address: artifacts.Digest, bytes: []const u8) artifacts.ArtifactStoreError!void {
        const fixture: *ArchiveFixture = @ptrCast(@alignCast(context));
        const store = fixture.files.store();
        return store.vtable.put(store.context, host, alloc, address, bytes);
    }

    fn has(context: *anyopaque, host: artifacts.Runtime, alloc: Allocator, address: artifacts.Digest) artifacts.ArtifactStoreError!bool {
        const fixture: *ArchiveFixture = @ptrCast(@alignCast(context));
        const store = fixture.files.store();
        return store.vtable.has(store.context, host, alloc, address);
    }

    fn findMissing(context: *anyopaque, host: artifacts.Runtime, alloc: Allocator, addresses: []const artifacts.Digest) artifacts.ArtifactStoreError![]artifacts.Digest {
        const fixture: *ArchiveFixture = @ptrCast(@alignCast(context));
        const store = fixture.files.store();
        return store.vtable.find_missing(store.context, host, alloc, addresses);
    }
};

test "historical source gates exact approvals and restores pinned metadata and bytes after live changes" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    var retained = archive: {
        var fixture = try ArchiveFixture.open();
        defer fixture.deinit();
        try fixture.install();
        const expected = fixture.execution;
        var live: Live = .{};
        var host = try registry.Registry.init(allocator, io, .standard, live.scanner(), live.reader(), selected);
        defer host.deinit();
        const reader: historical.Reader = .{ .registry = &host, .archive = .{ .context = &fixture, .authorize = ArchiveFixture.authorize } };
        var current = try reader.load(allocator, name, expected);
        defer current.deinit();
        try checkSource(&current, "Approved description", approved_dir, approved_body);
        try std.testing.expect(current.closure() == null);
        try std.testing.expectEqual(@as(usize, 0), fixture.authority_calls);

        // A matching live read failure still needs a separately authorized
        // historical lookup. Do not use the archive for ordinary live reads.
        live.failure = error.BodyUnavailable;
        fixture.allow = false;
        try std.testing.expectError(error.BodyUnavailable, reader.load(allocator, name, null));
        const denied = try refusal(reader.loadDetailed(allocator, name, expected));
        try std.testing.expectEqual(error.ExecutionChanged, denied.code);
        try std.testing.expectEqual(error.BodyUnavailable, denied.live_verification.?);
        try std.testing.expectEqual(.unavailable, denied.snapshot.?.code);
        try std.testing.expectEqual(@as(usize, 1), fixture.authority_calls);
        try std.testing.expectEqual(@as(usize, 0), fixture.scopes_granted + fixture.artifact_reads);
        fixture.allow = true;
        live.failure = error.Canceled;
        try std.testing.expectError(error.Canceled, reader.load(allocator, name, expected));
        try std.testing.expectEqual(@as(usize, 1), fixture.authority_calls);
        live.failure = error.BodyUnavailable;
        var same_digest = try reader.load(allocator, name, expected);
        defer same_digest.deinit();
        try std.testing.expect(same_digest.closure() != null);
        try checkSource(&same_digest, "Approved description", approved_dir, approved_body);
        try std.testing.expectEqual(@as(usize, 2), fixture.artifact_reads);
        try std.testing.expectEqual(@as(usize, 1), fixture.source_reads);

        live.failure = null;
        live.version = .latest;
        try host.refresh(selected);
        var latest = try reader.load(allocator, name, null);
        defer latest.deinit();
        try checkSource(&latest, "Latest description", latest_dir, latest_body);
        const previously_read = live.reads;

        fixture.reset();
        var historical_approval = try reader.load(allocator, name, expected);
        defer historical_approval.deinit();
        try checkSource(&historical_approval, "Approved description", approved_dir, approved_body);
        try std.testing.expectEqual(expected, historical_approval.closure().?.execution);
        try std.testing.expectEqual(previously_read, live.reads);

        fixture.reset();
        try std.testing.expectError(error.ExecutionChanged, reader.load(allocator, "other", expected));
        try std.testing.expectError(error.ExecutionChanged, reader.load(allocator, name, @splat('0')));
        try std.testing.expectEqual(@as(usize, 2), fixture.authority_calls);
        try std.testing.expectEqual(@as(usize, 0), fixture.scopes_granted + fixture.artifact_reads);
        try std.testing.expectEqual(previously_read, live.reads);

        // Refuse an archive that claims the approved ID under another name,
        // including when an overly broad trusted gate supplies a scope.
        fixture.allow_other_name = true;
        try std.testing.expectError(error.ExecutionChanged, reader.load(allocator, "other", expected));
        try std.testing.expectEqual(@as(usize, 2), fixture.artifact_reads);
        fixture.allow_other_name = false;

        fixture.reset();
        live.version = .absent;
        try host.refresh(selected);
        var approved = try reader.load(allocator, name, expected);
        errdefer approved.deinit();
        try checkSource(&approved, "Approved description", approved_dir, approved_body);
        try std.testing.expectEqual(expected, approved.closure().?.execution);
        try std.testing.expectEqual(@as(usize, 1), fixture.lock_reads);
        try std.testing.expectEqual(@as(usize, 2), fixture.artifact_reads);
        try std.testing.expectEqual(previously_read, live.reads);
        break :archive approved;
    };
    defer retained.deinit();
    try checkSource(&retained, "Approved description", approved_dir, approved_body);
    try std.testing.expectEqual(@as(usize, 1), retained.closure().?.modules.len);
}

test "historical source reports exact archive failures and checks lockfiles before every module CAS read" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    var fixture = try ArchiveFixture.open();
    defer fixture.deinit();
    try fixture.install();
    const approved = fixture.execution;
    var live: Live = .{ .version = .latest };
    var host = try registry.Registry.init(allocator, io, .standard, live.scanner(), live.reader(), selected);
    defer host.deinit();
    const reader: historical.Reader = .{ .registry = &host, .archive = .{ .context = &fixture, .authorize = ArchiveFixture.authorize } };
    const foreign: [64]u8 = @splat('0');
    fixture.execution = foreign;
    var pointer: [66]u8 = undefined;
    const wire = try std.fmt.bufPrint(&pointer, "\"{s}\"", .{&fixture.manifest.text()});
    try fixture.indexes.writeFile(io, .{ .sub_path = &foreign ++ ".json", .data = wire });
    const wrong_id = try refusal(reader.loadDetailed(allocator, name, foreign));
    try std.testing.expectEqual(error.ExecutionChanged, wrong_id.code);
    try std.testing.expectEqual(.corrupt, wrong_id.snapshot.?.code);
    try std.testing.expectEqualStrings("Execution snapshot descriptor identity differs", wrong_id.snapshot.?.message);
    try std.testing.expectEqual(@as(usize, 1), fixture.artifact_reads);
    try std.testing.expectEqual(@as(usize, 0), fixture.lock_reads + fixture.source_reads + live.reads);

    fixture.reset();
    fixture.execution = approved;
    try fixture.temporary.dir.writeFile(io, .{ .sub_path = "pnpm-lock.yaml", .data = "lockfileVersion: 9\n" });
    const drift = try refusal(reader.loadDetailed(allocator, name, approved));
    try std.testing.expectEqual(error.ExecutionChanged, drift.code);
    try std.testing.expectEqual(.lockfile_changed, drift.snapshot.?.code);
    try std.testing.expect(drift.live_verification == null);
    try std.testing.expectEqual(@as(usize, 1), fixture.lock_reads);
    try std.testing.expectEqual(@as(usize, 1), fixture.artifact_reads);
    try std.testing.expectEqual(@as(usize, 0), fixture.source_reads + live.reads);

    fixture.reset();
    var filename: [69]u8 = undefined;
    const index = try std.fmt.bufPrint(&filename, "{s}.json", .{&approved});
    const payload = "PRIVATE_FIXTURE_DATA";
    try fixture.indexes.writeFile(io, .{ .sub_path = index, .data = "{\"note\":\"" ++ payload ++ "\"}" });
    const corrupt = try refusal(reader.loadDetailed(allocator, name, approved));
    try std.testing.expectEqual(error.ExecutionChanged, corrupt.code);
    try std.testing.expectEqual(.corrupt, corrupt.snapshot.?.code);
    try std.testing.expect(std.mem.indexOf(u8, corrupt.snapshot.?.message, payload) == null);
    try fixture.indexes.deleteFile(io, index);
    const missing = try refusal(reader.loadDetailed(allocator, name, approved));
    try std.testing.expectEqual(error.ExecutionChanged, missing.code);
    try std.testing.expectEqual(.missing, missing.snapshot.?.code);
    try std.testing.expect(missing.snapshot.?.index_missing.?);
    try std.testing.expectEqual(@as(usize, 0), fixture.artifact_reads + fixture.lock_reads + live.reads);
}
