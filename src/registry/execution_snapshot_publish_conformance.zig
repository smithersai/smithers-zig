//! Real CAS/index publication and pinned Effect 4.1.1 manifest vectors.
const std = @import("std");
const builtin = @import("builtin");
const artifacts = @import("../artifacts.zig");
const crypto = @import("../crypto.zig");
const descriptor = @import("descriptor.zig");
const snapshot = @import("execution_snapshot.zig");
const publication = @import("execution_snapshot_publish.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;
const markdown_path = "/fixture/task/flow.mdx";
const markdown_raw = "---\n{\"description\":\"Local prompt\",\"capabilities\":[]}\n---\nSample prompt.";
const markdown_execution = "e63201a43074fabe27702e3731d8cbe44c154580ca68f95fdff80116cc6eb226";
const markdown_manifest = "b29d519a2e17f3570258dd6424c3db3407cfd828bcf8618747fa914cd8cf4366";
const markdown_content = "05ea44c44e2af82d2fa3f35898f0b7a05ef67874d916c27f72ed254a8bc06de9";
const empty_locks = "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945";
const module_locks = "af45314a8a7cff86a2eb1073b95f9bc85fad1640809e031318555ce2f4bcf760";
const markdown_wire =
    \\{"name":"task","description":"Local prompt","path":"/fixture/task/flow.mdx",
    \\ "body":{"_tag":"Markdown","path":"/fixture/task/flow.mdx","baseDirectory":"/fixture/task",
    \\         "contentDigest":"05ea44c44e2af82d2fa3f35898f0b7a05ef67874d916c27f72ed254a8bc06de9"},
    \\ "input":{"_tag":"MarkdownArgs"},"output":{"_tag":"MarkdownOutput"},"model":{"_tag":"None"},"placement":{"_tag":"None"},
    \\ "flows":[],"capabilities":[],"effects":{"reads":[],"writes":[],"mode":"hermetic","onConflict":"serialize","tier":"sealed"},
    \\ "modelInvocable":true,"frontmatter":{"description":"Local prompt","capabilities":[],"99":"x","2":"y","value":1e20},
    \\ "provenance":{"root":"/fixture","source":"project"}}
;

const Fixture = struct {
    temporary: std.testing.TmpDir,
    executions: std.Io.Dir,
    files: artifacts.filesystem.FileStore,
    lockfiles: [64]u8 = empty_locks.*,
    lockfile_calls: usize = 0,
    change_lockfiles: bool = false,
    guard: ?std.Io.File = null,
    guard_name: [69]u8 = undefined,
    acquisitions: usize = 0,
    released: usize = 0,
    validations: usize = 0,
    overwrite_after_detach: ?[]u8 = null,
    expected_link: ?publication.Link = null,
    refused: bool = false,
    lose: bool = false,
    fail_sync: bool = false,
    collision: enum { none, valid, malformed } = .none,

    fn init() !Fixture {
        if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
        var temp = std.testing.tmpDir(.{});
        errdefer temp.cleanup();
        try temp.dir.createDir(io, "executions", .default_dir);
        const executions = try temp.dir.openDir(io, "executions", .{ .follow_symlinks = false, .iterate = true });
        errdefer executions.close(io);
        const objects = try artifacts.filesystem.FileStore.open(artifacts.runtime(io, .standard), temp.dir, "objects", .{});
        return .{ .temporary = temp, .executions = executions, .files = objects };
    }

    fn deinit(fixture: *Fixture) void {
        if (fixture.guard) |file| file.close(io);
        fixture.files.deinit(artifacts.runtime(io, .standard));
        fixture.executions.close(io);
        fixture.temporary.cleanup();
    }

    fn publisher(fixture: *Fixture) publication.Publisher {
        return .{
            .executions = fixture.executions,
            .parents_to_sync = (&fixture.temporary.dir)[0..1],
            .store = fixture.files.store(),
            .runtime = artifacts.runtime(io, .standard),
            .digest = .standard,
            .lockfiles = .{ .context = fixture, .measure = measure },
            .validator = .{ .context = fixture, .verify = verify },
            .lease = .{ .context = fixture, .acquire = acquire },
            .random = .system,
            .sync = .{ .context = fixture, .file = syncFile, .directory = syncDirectory },
        };
    }

    fn acquire(context: ?*anyopaque, _: std.mem.Allocator, host_io: std.Io, dir: std.Io.Dir, name: []const u8) anyerror!publication.Lease.Guard {
        const fixture = fromContext(context);
        if (fixture.guard != null or dir.handle != fixture.executions.handle or name.len != 69 or !std.mem.endsWith(u8, name, ".lock"))
            return error.UnexpectedLease;
        fixture.guard = try dir.createFile(host_io, name, .{ .exclusive = true });
        fixture.guard_name = name[0..69].*;
        fixture.acquisitions += 1;
        if (fixture.overwrite_after_detach) |original| @memset(original, 'x');
        return .{ .context = fixture, .check = check, .release = release };
    }

    fn check(context: ?*anyopaque, host_io: std.Io) anyerror!void {
        const fixture = fromContext(context);
        const file = fixture.guard orelse return error.UnexpectedLease;
        if (fixture.lose) return error.UnexpectedLease;
        const live = try fixture.executions.statFile(host_io, &fixture.guard_name, .{ .follow_symlinks = false });
        if (live.inode != (try file.stat(host_io)).inode) return error.UnexpectedLease;
    }

    fn release(context: ?*anyopaque, host_io: std.Io) void {
        const fixture = fromContext(context);
        const file = fixture.guard orelse return;
        fixture.executions.deleteFile(host_io, &fixture.guard_name) catch |err| {
            std.log.warn("snapshot test lease could not be released: {s}", .{@errorName(err)});
        };
        file.close(host_io);
        fixture.guard = null;
        fixture.released += 1;
    }

    fn verify(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: descriptor.Descriptor, entry: []const u8, modules: []const publication.Module) anyerror!void {
        const fixture = fromContext(context);
        fixture.validations += 1;
        if (fixture.refused) return error.CompilationChanged;
        for (modules) |module| {
            if (!std.mem.eql(u8, module.bytes, module.source)) return error.CompilationChanged;
            const expected = if (std.mem.eql(u8, module.path, entry)) fixture.expected_link else null;
            if (expected) |link| {
                if (module.links.len != 1 or module.links[0].start != link.start or module.links[0].end != link.end or
                    !std.mem.eql(u8, module.links[0].target, link.target)) return error.CompilationChanged;
            } else if (module.links.len != 0) return error.CompilationChanged;
        }
    }

    fn measure(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io) anyerror![64]u8 {
        const fixture = fromContext(context);
        fixture.lockfile_calls += 1;
        return if (fixture.change_lockfiles and fixture.lockfile_calls > 1) module_locks.* else fixture.lockfiles;
    }

    fn syncFile(context: ?*anyopaque, host_io: std.Io, file: std.Io.File) anyerror!void {
        const fixture = fromContext(context);
        const collision = fixture.collision;
        if (collision != .none) {
            fixture.collision = .none;
            // Simulate a legacy publisher winning the atomic name without
            // sharing our fixture lease. The incoming index must be verified.
            const existing = if (collision == .valid) "\"" ++ markdown_manifest ++ "\"" else "{broken-json";
            try fixture.executions.writeFile(host_io, .{ .sub_path = markdown_execution ++ ".json", .data = existing });
        }
        return file.sync(host_io);
    }

    fn syncDirectory(context: ?*anyopaque, host_io: std.Io, dir: std.Io.Dir) anyerror!void {
        const fixture = fromContext(context);
        if (fixture.fail_sync) return error.InjectedSyncFailure;
        const native: publication.Sync = .{};
        return native.directory(native.context, host_io, dir);
    }

    fn fromContext(context: ?*anyopaque) *Fixture {
        return @ptrCast(@alignCast(context.?));
    }

    fn index(fixture: *Fixture, name: []const u8, destination: []u8) ![]const u8 {
        const file = try fixture.executions.openFile(io, name, .{ .follow_symlinks = false });
        defer file.close(io);
        return destination[0..try file.readPositionalAll(io, destination, 0)];
    }

    fn deleteBlob(fixture: *Fixture, address: []const u8) !void {
        var buffer: [67]u8 = undefined;
        const path = try std.fmt.bufPrint(&buffer, "{s}/{s}", .{ address[0..2], address });
        try fixture.files.root.deleteFile(io, path);
    }
};

fn parse(arena: std.mem.Allocator, wire: []const u8) !std.json.Value {
    return std.json.parseFromSliceLeaky(std.json.Value, arena, wire, .{});
}

fn markdown(value: std.json.Value) publication.Closure {
    return .{ .descriptor = value, .entry = markdown_path, .entry_bytes = markdown_raw, .modules = &.{
        .{ .path = markdown_path, .bytes = markdown_raw, .source = markdown_raw },
    } };
}

test "execution snapshot publication matches pinned Markdown CAS bytes and checks replay" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const source = markdown(try parse(arena.allocator(), markdown_wire));
    const publisher = fixture.publisher();
    const receipt = (try publisher.pin(allocator, source)).ok;
    try std.testing.expect(receipt.outcome == .published);
    try std.testing.expectEqualStrings(markdown_execution, &receipt.execution);
    try std.testing.expectEqualStrings(markdown_manifest, &receipt.manifest.text());
    var buffer: [80]u8 = undefined;
    try std.testing.expectEqualStrings("\"" ++ markdown_manifest ++ "\"", try fixture.index(markdown_execution ++ ".json", &buffer));
    const reader: snapshot.Reader = .{ .executions = fixture.executions, .store = publisher.store, .runtime = publisher.runtime, .digest = .standard };
    const roots = (try reader.roots(allocator, &.{markdown_execution})).ok;
    defer allocator.free(roots);
    try std.testing.expectEqualSlices(artifacts.Digest, &.{ receipt.manifest, try artifacts.Digest.parse(markdown_content) }, roots);
    try std.testing.expect((try publisher.pin(allocator, source)).ok.outcome == .retained);
    try std.testing.expectEqual(@as(usize, 2), fixture.acquisitions);
    try std.testing.expectEqual(@as(usize, 2), fixture.released);
    try std.testing.expectEqual(@as(usize, 3), fixture.validations);
}

test "execution snapshot publication matches pinned Module prompt manifest and recovers missing inputs" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    fixture.lockfiles = module_locks.*;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const manifest = try parse(scratch, @embedFile("execution_snapshot_fixture.json"));
    const value = manifest.object.get("descriptor").?;
    try value.object.getPtr("body").?.object.put(scratch, "prompt", .{ .bool = true });
    const source: publication.Closure = .{ .descriptor = value, .entry = "/old/project/task/flow.ts", .entry_bytes = "source bytes", .modules = &.{
        .{ .path = "/old/project/task/flow.ts", .bytes = "source bytes", .source = "source bytes" },
        .{ .path = "/old/project/task/helper.ts", .bytes = "helper bytes", .source = "helper bytes" },
    } };
    const publisher = fixture.publisher();
    const receipt = (try publisher.pin(allocator, source)).ok;
    try std.testing.expectEqualStrings("cedc93d93c97952da46aeda87bc420bcf4fbe381af27b5c2beba8f677ef2867c", &receipt.execution);
    try std.testing.expectEqualStrings("7691b635ac2750839355720ee1deda4e18987307e2bd165c0db9ddbfb0197e84", &receipt.manifest.text());
    const helper = "e251d79e2777da2fcedd46579b59d8238ba146849d005fe7ec257760860bb436";
    try fixture.deleteBlob(helper);
    const repaired = (try publisher.pin(allocator, source)).ok;
    try std.testing.expect(repaired.outcome == .recovered and repaired.manifest.eql(receipt.manifest));
    try std.testing.expect(try publisher.store.has(publisher.runtime, allocator, helper));

    var changed = source;
    changed.modules = &.{
        source.modules[0],
        .{ .path = "/old/project/task/helper.ts", .bytes = "changed", .source = "changed" },
    };
    const refused = (try publisher.pin(allocator, changed)).failure;
    try std.testing.expect(refused.code == .corrupt and refused.cause.? == error.HelperDigestChanged);
    try std.testing.expectEqual(@as(usize, 2), fixture.acquisitions);
}

test "execution snapshot publication refuses changed or unverified input and detects measured lockfile drift" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const source = markdown(try parse(arena.allocator(), markdown_wire));
    const publisher = fixture.publisher();
    var tampered = source;
    tampered.entry_bytes = "different";
    try std.testing.expectEqual(error.EntryDigestChanged, (try publisher.pin(allocator, tampered)).failure.cause.?);
    fixture.refused = true;
    try std.testing.expectEqual(error.CompilationChanged, (try publisher.pin(allocator, source)).failure.cause.?);
    try std.testing.expect(!(try publisher.store.has(publisher.runtime, allocator, markdown_content)));
    fixture.refused = false;
    fixture.lockfile_calls = 0;
    fixture.change_lockfiles = true;
    const drift = (try publisher.pin(allocator, source)).failure;
    try std.testing.expect(drift.code == .lockfile_changed);
    var buffer: [80]u8 = undefined;
    try std.testing.expectError(error.FileNotFound, fixture.index(markdown_execution ++ ".json", &buffer));
    try std.testing.expectEqual(fixture.acquisitions, fixture.released);
}

test "execution snapshot publication keeps a durable claim after sync uncertainty and verifies the exact winner" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const source = markdown(try parse(arena.allocator(), markdown_wire));
    const publisher = fixture.publisher();
    fixture.lose = true;
    try std.testing.expectEqual(error.SnapshotLeaseLost, (try publisher.pin(allocator, source)).failure.cause.?);
    var buffer: [80]u8 = undefined;
    try std.testing.expectError(error.FileNotFound, fixture.index(markdown_execution ++ ".json", &buffer));
    fixture.lose = false;
    fixture.fail_sync = true;
    const uncertain = (try publisher.pin(allocator, source)).failure;
    try std.testing.expect(uncertain.code == .unavailable and uncertain.cause.? == error.InjectedSyncFailure);
    try std.testing.expectEqualStrings("\"" ++ markdown_manifest ++ "\"", try fixture.index(markdown_execution ++ ".json", &buffer));
    fixture.fail_sync = false;
    try std.testing.expect((try publisher.pin(allocator, source)).ok.outcome == .retained);
    try fixture.executions.deleteFile(io, markdown_execution ++ ".json");
    fixture.collision = .valid;
    try std.testing.expect((try publisher.pin(allocator, source)).ok.outcome == .retained);
    try fixture.executions.deleteFile(io, markdown_execution ++ ".json");
    fixture.collision = .malformed;
    const corrupt = (try publisher.pin(allocator, source)).failure;
    try std.testing.expect(corrupt.code == .corrupt and corrupt.cause.? == error.InvalidSnapshotIndex);
    try std.testing.expectEqualStrings("{broken-json", try fixture.index(markdown_execution ++ ".json", &buffer));
    try std.testing.expectEqual(fixture.acquisitions, fixture.released);
    var entries = fixture.executions.iterate();
    while (try entries.next(io)) |entry| {
        try std.testing.expect(!std.mem.startsWith(u8, entry.name, ".snapshot-") and !std.mem.endsWith(u8, entry.name, ".lock"));
    }
}

test "execution snapshot publication refuses index links and collected manifests can be replaced from another checkout" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const source = markdown(try parse(scratch, markdown_wire));
    const publisher = fixture.publisher();
    try fixture.executions.writeFile(io, .{ .sub_path = "arbitrary", .data = "safe" });
    try fixture.executions.symLink(io, "arbitrary", markdown_execution ++ ".json", .{});
    const alias = (try publisher.pin(allocator, source)).failure;
    try std.testing.expect(alias.code == .unavailable and alias.cause.? == error.UnsafeIndex);
    var buffer: [80]u8 = undefined;
    try std.testing.expectEqualStrings("safe", try fixture.index("arbitrary", &buffer));
    try fixture.executions.deleteFile(io, markdown_execution ++ ".json");
    const first = (try publisher.pin(allocator, source)).ok;
    const moved_wire = try std.mem.replaceOwned(u8, scratch, markdown_wire, "/fixture", "/later");
    const moved: publication.Closure = .{
        .descriptor = try parse(scratch, moved_wire),
        .entry = "/later/task/flow.mdx",
        .entry_bytes = markdown_raw,
        .modules = &.{.{ .path = "/later/task/flow.mdx", .bytes = markdown_raw, .source = markdown_raw }},
    };
    const previous = (try publisher.pin(allocator, moved)).ok;
    try std.testing.expect(previous.outcome == .retained and previous.manifest.eql(first.manifest));
    try fixture.deleteBlob(markdown_manifest);
    const recovered = (try publisher.pin(allocator, moved)).ok;
    try std.testing.expect(recovered.outcome == .recovered and !recovered.manifest.eql(first.manifest));
    try std.testing.expectEqualStrings(markdown_execution, &recovered.execution);
    try std.testing.expect((try publisher.pin(allocator, source)).ok.outcome == .retained);
}

test "execution snapshot publication detaches caller bytes before leasing the index" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const original = try scratch.dupe(u8, markdown_raw);
    fixture.overwrite_after_detach = original;
    const source: publication.Closure = .{
        .descriptor = try parse(scratch, markdown_wire),
        .entry = markdown_path,
        .entry_bytes = original,
        .modules = &.{.{ .path = markdown_path, .bytes = original, .source = original }},
    };
    const receipt = (try fixture.publisher().pin(allocator, source)).ok;
    try std.testing.expectEqual(@as(u8, 'x'), original[0]);
    try std.testing.expectEqualStrings(markdown_manifest, &receipt.manifest.text());
}

test "execution snapshot publication checks retained compiled links even when their manifest hash verifies" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    fixture.lockfiles = module_locks.*;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const entry = "/old/project/task/flow.ts";
    const helper = "/old/project/task/helper.ts";
    const prefix = "/* 🌱 */\nimport ";
    const specifier = "\"./helper.ts\"";
    const source_text = prefix ++ specifier ++ ";\n";
    const start: u32 = @intCast(try std.unicode.calcUtf16LeLen(prefix));
    const width: u32 = specifier.len;
    const expected: publication.Link = .{ .start = start, .end = start + width, .target = helper };
    fixture.expected_link = expected;
    const manifest = try parse(scratch, @embedFile("execution_snapshot_fixture.json"));
    const wire = manifest.object.get("descriptor").?;
    const content_digest = try crypto.Digest.standard.digest(source_text);
    wire.object.getPtr("body").?.object.getPtr("contentDigest").?.* = .{ .string = &content_digest };
    const source: publication.Closure = .{ .descriptor = wire, .entry = entry, .entry_bytes = source_text, .modules = &.{
        .{ .path = entry, .bytes = source_text, .source = source_text, .links = &.{expected} },
        .{ .path = helper, .bytes = "helper bytes", .source = "helper bytes" },
    } };
    const publisher = fixture.publisher();
    const receipt = (try publisher.pin(allocator, source)).ok;
    const stored = try publisher.store.getAddress(publisher.runtime, allocator, receipt.manifest);
    defer stored.deinit(allocator);
    const needle = try std.fmt.allocPrint(scratch, "\"start\":{d}", .{start});
    const changed = try std.fmt.allocPrint(scratch, "\"start\":{d}", .{start + 1});
    const patched = try std.mem.replaceOwned(u8, scratch, stored.found, needle, changed);
    const bad_manifest = try publisher.store.put(publisher.runtime, allocator, patched);
    try std.testing.expect(!bad_manifest.eql(receipt.manifest));
    const name = try std.fmt.allocPrint(scratch, "{s}.json", .{&receipt.execution});
    const pointer = try std.fmt.allocPrint(scratch, "\"{s}\"", .{&bad_manifest.text()});
    try fixture.executions.writeFile(io, .{ .sub_path = name, .data = pointer });
    const refused = (try publisher.pin(allocator, source)).failure;
    try std.testing.expect(refused.code == .corrupt and refused.cause.? == error.CompilationChanged);
    var buffer: [80]u8 = undefined;
    try std.testing.expectEqualStrings(pointer, try fixture.index(name, &buffer));
}
