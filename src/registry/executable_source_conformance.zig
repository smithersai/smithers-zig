//! Private CAS fixtures for verified source handed to a native reader.
const std = @import("std");
const builtin = @import("builtin");
const artifacts = @import("../artifacts.zig");
const crypto = @import("../crypto.zig");
const executable = @import("executable_source.zig");
const registry = @import("../registry.zig");
const restore = @import("execution_snapshot_restore.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const allocator = std.testing.allocator;
const io = std.testing.io;
const entry = "/fixture/flows/task/flow.ts";
const helper = "/fixture/flows/task/helper.ts";
const unlinked = "/fixture/flows/task/type-only.ts";
const entry_text = "/* 🌱 */\nimport \"./helper.ts\";\ntype Shape = import(\"./type-only.ts\").Shape;\n";
const helper_text = "import \"./flow.ts\";\n";
const unlinked_text = "import \"./helper.ts\";\nexport type Shape = string;\n";
const entry_span: executable.Span = .{ .start = 16, .end = 29 };
const type_span: executable.Span = .{ .start = 51, .end = 67 };
const helper_span: executable.Span = .{ .start = 7, .end = 18 };
const unlinked_span: executable.Span = .{ .start = 7, .end = 20 };

const Fixture = struct {
    temporary: std.testing.TmpDir,
    indexes: Io.Dir,
    files: artifacts.filesystem.FileStore,
    verifier: registry.module_scan_verify.Verifier = .{ .scan_source = .{ .types = .{ .context = null, .erased_imports = erasedType } } },
    manifest: ?artifacts.Digest = null,
    allowed: bool = true,
    scoped: usize = 0,
    manifests: usize = 0,
    source_reads: usize = 0,
    locks: usize = 0,

    fn init() !Fixture {
        var temporary = std.testing.tmpDir(.{});
        errdefer temporary.cleanup();
        try temporary.dir.createDir(io, "executions", .default_dir);
        const indexes = try temporary.dir.openDir(io, "executions", .{ .follow_symlinks = false });
        errdefer indexes.close(io);
        const files = try artifacts.filesystem.FileStore.open(runtime(io), temporary.dir, "objects", .{ .max_blob_bytes = .limited(256 * 1024) });
        return .{ .temporary = temporary, .indexes = indexes, .files = files };
    }

    fn deinit(fixture: *Fixture) void {
        fixture.files.deinit(runtime(io));
        fixture.indexes.close(io);
        fixture.temporary.cleanup();
    }

    fn service(fixture: *Fixture) executable.Archive {
        return .{ .context = fixture, .authorize = authorize };
    }

    fn resetTrace(fixture: *Fixture) void {
        fixture.scoped = 0;
        fixture.manifests = 0;
        fixture.source_reads = 0;
        fixture.locks = 0;
    }

    fn install(fixture: *Fixture, policy: enum { measured, computed, unresolved, host }) !executable.Expected {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const descriptor_text = try std.fmt.allocPrint(scratch,
            \\{{"name":"task","description":"Source fixture","body":{{"_tag":"Module","path":"{s}","contentDigest":"{s}","imports":[{{"path":"./helper.ts","contentDigest":"{s}"}},{{"path":"./type-only.ts","contentDigest":"{s}"}}{s}]{s}}},
            \\ "input":{{"_tag":"None"}},"output":{{"_tag":"None"}},"model":{{"_tag":"None"}},"placement":{{"_tag":"None"}},"flows":[],"capabilities":[],
            \\ "effects":{{"reads":[],"writes":[],"mode":"hermetic","onConflict":"serialize","tier":"sealed"}},"modelInvocable":true,
            \\ "path":"{s}","frontmatter":{{}},"provenance":{{"source":"project","root":"/fixture/flows"}}}}
        , .{
            entry,                                                              &try crypto.Digest.standard.digest(entry_text), &try crypto.Digest.standard.digest(helper_text),
            &try crypto.Digest.standard.digest(unlinked_text),
            switch (policy) {
                .computed => ",{\"path\":\"computed\",\"computed\":true}",
                .unresolved => ",{\"path\":\"./unresolved\"}",
                else => "",
            },
            if (policy == .host) ",\"hostImports\":[\"fixture-host\"]" else "", entry,
        });
        const declaration = try std.json.parseFromSliceLeaky(std.json.Value, scratch, descriptor_text, .{});
        var lease: registry.snapshot_lease.Service = .{ .root = fixture.indexes, .entropy = .system };
        const publisher: registry.execution_snapshot_publish.Publisher = .{
            .executions = fixture.indexes,
            .store = fixture.files.store(),
            .runtime = runtime(io),
            .digest = .standard,
            .lockfiles = .{ .context = fixture, .measure = measure },
            .validator = fixture.verifier.validator(),
            .lease = lease.asPublisherLease(),
            .random = .system,
        };
        const pinned = try publisher.pin(allocator, .{
            .descriptor = declaration,
            .entry = entry,
            .entry_bytes = entry_text,
            .modules = &.{
                .{ .path = entry, .bytes = entry_text, .source = entry_text, .links = &.{.{ .start = entry_span.start, .end = entry_span.end, .target = helper }} },
                .{ .path = helper, .bytes = helper_text, .source = helper_text, .links = &.{.{ .start = helper_span.start, .end = helper_span.end, .target = entry }} },
                .{ .path = unlinked, .bytes = unlinked_text, .source = unlinked_text, .links = &.{.{ .start = unlinked_span.start, .end = unlinked_span.end, .target = helper }} },
            },
        });
        try std.testing.expect(pinned == .ok);
        fixture.manifest = pinned.ok.manifest;
        fixture.resetTrace();
        return .{ .name = "task", .execution = pinned.ok.execution, .manifest = pinned.ok.manifest };
    }

    fn authorize(context: ?*anyopaque, _: Allocator, host: Io, _: executable.Expected) executable.Error!?restore.Restorer {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        try host.checkCancel();
        fixture.scoped += 1;
        if (!fixture.allowed) return null;
        return .{
            .reader = .{
                .executions = fixture.indexes,
                .store = .{ .context = fixture, .vtable = &.{ .put = put, .get = get, .has = has, .find_missing = findMissing } },
                .runtime = runtime(host),
                .digest = .standard,
            },
            .lockfiles = .{ .context = fixture, .measure = measure },
            .validator = fixture.verifier.validator(),
        };
    }

    fn erasedType(_: ?*anyopaque, _: Allocator, host: Io, path: []const u8, source: []const u8) anyerror![]const u32 {
        try host.checkCancel();
        if (!std.mem.eql(u8, path, entry) or !std.mem.eql(u8, source, entry_text)) return error.InvalidStaticEvidence;
        return &.{44};
    }

    fn measure(context: ?*anyopaque, scratch: Allocator, host: Io) anyerror![64]u8 {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        fixture.locks += 1;
        const reader: registry.lockfiles.Reader = .{ .root = fixture.temporary.dir, .digest = .standard };
        return reader.measure(scratch, host);
    }

    fn runtime(host: Io) artifacts.Runtime {
        return artifacts.runtime(host, .standard);
    }

    fn get(context: *anyopaque, host: artifacts.Runtime, arena: Allocator, digest: artifacts.Digest) artifacts.ArtifactStoreError!artifacts.Read {
        const fixture: *Fixture = @ptrCast(@alignCast(context));
        if (digest.eql(fixture.manifest.?)) {
            fixture.manifests += 1;
            if (fixture.locks != 0) return error.TransportFailed;
        } else {
            fixture.source_reads += 1;
            if (fixture.locks != 1) return error.TransportFailed;
        }
        const store = fixture.files.store();
        return store.vtable.get(store.context, host, arena, digest);
    }

    fn put(context: *anyopaque, host: artifacts.Runtime, arena: Allocator, digest: artifacts.Digest, bytes: []const u8) artifacts.ArtifactStoreError!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context));
        const store = fixture.files.store();
        return store.vtable.put(store.context, host, arena, digest, bytes);
    }

    fn has(context: *anyopaque, host: artifacts.Runtime, arena: Allocator, digest: artifacts.Digest) artifacts.ArtifactStoreError!bool {
        const fixture: *Fixture = @ptrCast(@alignCast(context));
        const store = fixture.files.store();
        return store.vtable.has(store.context, host, arena, digest);
    }

    fn findMissing(context: *anyopaque, host: artifacts.Runtime, arena: Allocator, digests: []const artifacts.Digest) artifacts.ArtifactStoreError![]artifacts.Digest {
        const fixture: *Fixture = @ptrCast(@alignCast(context));
        const store = fixture.files.store();
        return store.vtable.find_missing(store.context, host, arena, digests);
    }
};

test "executable source limits the native handoff to exact linked reachable modules" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    var retained = scoped: {
        var fixture = try Fixture.init();
        defer fixture.deinit();
        const expected = try fixture.install(.measured);
        var owned = try executable.open(fixture.service(), allocator, io, expected);
        errdefer owned.deinit();
        try std.testing.expectEqual(expected.execution, owned.execution);
        try std.testing.expect(expected.manifest.eql(owned.manifest));
        try std.testing.expectEqual(@as(usize, 1), fixture.scoped);
        try std.testing.expectEqual(@as(usize, 1), fixture.manifests);
        try std.testing.expectEqual(@as(usize, 1), fixture.locks);
        try std.testing.expectEqual(@as(usize, 3), fixture.source_reads);
        break :scoped owned;
    };
    defer retained.deinit();
    const source = retained.source();
    const start = try source.entry(io);
    try std.testing.expectEqualStrings(entry, start.identity.path);
    try std.testing.expectEqualStrings(entry_text, start.bytes);
    try std.testing.expectEqualStrings(entry_text, start.compiled);
    try std.testing.expectEqualStrings(&try crypto.Digest.standard.digest(entry_text), &start.identity.content.text());
    const linked = try source.follow(io, start.identity, entry_span);
    try std.testing.expectEqualStrings(helper, linked.identity.path);
    try std.testing.expectEqualStrings(helper_text, linked.bytes);
    const cycle = try source.follow(io, linked.identity, helper_span);
    try std.testing.expectEqualStrings(start.identity.path, cycle.identity.path);
    try std.testing.expect(start.identity.content.eql(cycle.identity.content));
    try std.testing.expectError(error.UnmeasuredLoadError, source.follow(io, start.identity, .{ .start = entry_span.start, .end = entry_span.end - 1 }));
    try std.testing.expectError(error.UnmeasuredLoadError, source.follow(io, start.identity, type_span));
    var stale = start.identity;
    stale.content.bytes = @splat(0);
    try std.testing.expectError(error.UnmeasuredLoadError, source.follow(io, stale, entry_span));
    const disconnected: executable.Identity = .{ .path = unlinked, .content = .{ .bytes = try crypto.Digest.standard.hash(unlinked_text) } };
    try std.testing.expectError(error.UnmeasuredLoadError, source.follow(io, disconnected, unlinked_span));
}

test "executable source fences the exact archive receipt and live locks before reading source CAS" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    var fixture = try Fixture.init();
    defer fixture.deinit();
    const expected = try fixture.install(.measured);
    fixture.allowed = false;
    try std.testing.expectError(error.ExecutionChanged, executable.open(fixture.service(), allocator, io, expected));
    try std.testing.expectEqual(@as(usize, 0), fixture.manifests + fixture.locks + fixture.source_reads);
    fixture.allowed = true;

    var wrong = expected;
    wrong.manifest.bytes = @splat(0);
    try std.testing.expectError(error.ExecutionChanged, executable.open(fixture.service(), allocator, io, wrong));
    try std.testing.expectEqual(@as(usize, 1), fixture.manifests);
    try std.testing.expectEqual(@as(usize, 0), fixture.locks + fixture.source_reads);
    fixture.resetTrace();
    wrong = expected;
    wrong.name = "different";
    try std.testing.expectError(error.ExecutionChanged, executable.open(fixture.service(), allocator, io, wrong));
    try std.testing.expectEqual(@as(usize, 1), fixture.manifests);
    try std.testing.expectEqual(@as(usize, 0), fixture.locks + fixture.source_reads);

    fixture.resetTrace();
    try fixture.temporary.dir.writeFile(io, .{ .sub_path = "pnpm-lock.yaml", .data = "lockfileVersion: 9\n" });
    try std.testing.expectError(error.BodyUnavailable, executable.open(fixture.service(), allocator, io, expected));
    try std.testing.expectEqual(@as(usize, 1), fixture.manifests);
    try std.testing.expectEqual(@as(usize, 1), fixture.locks);
    try std.testing.expectEqual(@as(usize, 0), fixture.source_reads);
}

test "executable source refuses computed, unresolved and host loads before reading modules" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    var fixture = try Fixture.init();
    defer fixture.deinit();
    const computed = try fixture.install(.computed);
    try std.testing.expectError(error.LoadGuardError, executable.open(fixture.service(), allocator, io, computed));
    try std.testing.expectEqual(@as(usize, 1), fixture.manifests);
    try std.testing.expectEqual(@as(usize, 0), fixture.source_reads + fixture.locks);
    const unresolved = try fixture.install(.unresolved);
    try std.testing.expectError(error.UnmeasuredLoadError, executable.open(fixture.service(), allocator, io, unresolved));
    try std.testing.expectEqual(@as(usize, 1), fixture.manifests);
    try std.testing.expectEqual(@as(usize, 0), fixture.source_reads + fixture.locks);
    const host = try fixture.install(.host);
    try std.testing.expectError(error.UnmeasuredLoadError, executable.open(fixture.service(), allocator, io, host));
    try std.testing.expectEqual(@as(usize, 1), fixture.manifests);
    try std.testing.expectEqual(@as(usize, 0), fixture.source_reads + fixture.locks);
}
