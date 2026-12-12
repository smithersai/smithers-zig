//! Physical CAS restoration fixtures from the pinned Effect/Babel oracle.
const std = @import("std");
const builtin = @import("builtin");
const artifacts = @import("../artifacts.zig");
const registry_snapshot = @import("execution_snapshot.zig");
const restore = @import("execution_snapshot_restore.zig");
const publication = @import("execution_snapshot_publish.zig");
const leases = @import("snapshot_lease.zig");
const descriptor = @import("descriptor.zig");
const crypto = @import("../crypto.zig");
const lockfiles = @import("lockfiles.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;
const entry = "/repo/flows/task/flow.ts";
const helper = "/repo/flows/task/helper.ts";
const extra = "/repo/flows/task/extra.ts";
const entry_source = "/* 🌱 */\nimport \"./helper.ts\";\n";
const helper_source = "export const n = 7;\n";
const entry_digest = "8c484d34b465364535f706fd39a2ab867bf9bafdbd435289d3ff8e2f1a7412ec";
const helper_digest = "36782563004097f329399eddad33c7318fc947d6fe7753f8bc7ac7173aee1c51";
const execution = "5efccbe57ed9898ff3aaade4c8d7b1c30af2e0b38703597e1ad1a5638ff4d581";
const manifest_address = "cd20fac98bc64540986b81e76b7f624547e8a37a756f62db74a82d31af32183a";
const empty_lockfiles = "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945";
const index = execution ++ ".json";

const Fixture = struct {
    temporary: std.testing.TmpDir,
    indexes: std.Io.Dir,
    files: artifacts.filesystem.FileStore,
    addresses: [16]artifacts.Digest = undefined,
    reads: usize = 0,
    measures: usize = 0,
    observed_before_measure: usize = 0,
    validated: usize = 0,
    validator_refusal: ?anyerror = null,

    fn init() !Fixture {
        if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
        var temporary = std.testing.tmpDir(.{});
        errdefer temporary.cleanup();
        try temporary.dir.createDir(io, "executions", .default_dir);
        const indexes = try temporary.dir.openDir(io, "executions", .{ .follow_symlinks = false });
        errdefer indexes.close(io);
        const files = try artifacts.filesystem.FileStore.open(runtime(), temporary.dir, "objects", .{
            .max_blob_bytes = .limited(16 * 1024 * 1024),
        });
        return .{ .temporary = temporary, .indexes = indexes, .files = files };
    }

    fn deinit(fixture: *Fixture) void {
        fixture.files.deinit(runtime());
        fixture.indexes.close(io);
        fixture.temporary.cleanup();
    }

    fn runtime() artifacts.Runtime {
        return artifacts.runtime(io, .standard);
    }

    fn restorer(fixture: *Fixture) restore.Restorer {
        return .{
            .reader = .{
                .executions = fixture.indexes,
                .store = .{ .context = fixture, .vtable = &.{ .put = put, .get = get, .has = has, .find_missing = findMissing } },
                .runtime = runtime(),
                .digest = .standard,
            },
            .lockfiles = .{ .context = fixture, .measure = measure },
            .validator = .{ .context = fixture, .verify = verify },
        };
    }

    fn installValid(fixture: *Fixture) !void {
        const store = fixture.files.store();
        const body = try store.put(runtime(), allocator, entry_source);
        const dependency = try store.put(runtime(), allocator, helper_source);
        try std.testing.expectEqualStrings(entry_digest, &body.text());
        try std.testing.expectEqualStrings(helper_digest, &dependency.text());
        const address = try fixture.install(wire);
        try std.testing.expectEqualStrings(manifest_address, &address.text());
    }

    fn install(fixture: *Fixture, bytes: []const u8) !artifacts.Digest {
        const address = try fixture.files.store().put(runtime(), allocator, bytes);
        var buffer: [66]u8 = undefined;
        const pointer = try std.fmt.bufPrint(&buffer, "\"{s}\"", .{&address.text()});
        try fixture.indexes.writeFile(io, .{ .sub_path = index, .data = pointer });
        return address;
    }

    fn putValue(fixture: *Fixture, value: std.json.Value) !artifacts.Digest {
        const bytes = try std.json.Stringify.valueAlloc(allocator, value, .{});
        defer allocator.free(bytes);
        return fixture.install(bytes);
    }

    fn resetTrace(fixture: *Fixture) void {
        fixture.reads = 0;
        fixture.measures = 0;
        fixture.observed_before_measure = 0;
        fixture.validated = 0;
    }

    fn addressRead(fixture: *Fixture, i: usize, expected: []const u8) !void {
        try std.testing.expect(i < fixture.reads);
        try std.testing.expectEqualStrings(expected, &fixture.addresses[i].text());
    }

    fn measure(context: ?*anyopaque, arena: std.mem.Allocator, host_io: std.Io) anyerror![64]u8 {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        fixture.observed_before_measure = fixture.reads;
        fixture.measures += 1;
        const reader: lockfiles.Reader = .{ .root = fixture.temporary.dir, .digest = .standard };
        return reader.measure(arena, host_io);
    }

    fn verify(context: ?*anyopaque, _: std.mem.Allocator, host_io: std.Io, declaration: descriptor.Descriptor, entry_path: []const u8, modules: []const restore.Module) anyerror!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        fixture.validated += 1;
        try host_io.checkCancel();
        if (fixture.validator_refusal) |reason| return reason;
        try std.testing.expect(declaration.body_kind == .Module);
        if (!std.mem.eql(u8, entry, entry_path)) return error.CompilationChanged;
        for (modules) |module| {
            if (!std.mem.eql(u8, module.source, module.bytes)) return error.CompilationChanged;
            if (std.mem.eql(u8, entry, module.path)) {
                if (module.links.len != 1 or module.links[0].start != 16 or module.links[0].end != 29 or
                    !std.mem.eql(u8, helper, module.links[0].target)) return error.CompilationChanged;
            } else if (module.links.len != 0) return error.CompilationChanged;
        }
    }

    fn put(context: *anyopaque, host: artifacts.Runtime, arena: std.mem.Allocator, address: artifacts.Digest, bytes: []const u8) artifacts.ArtifactStoreError!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context));
        const store = fixture.files.store();
        return store.vtable.put(store.context, host, arena, address, bytes);
    }

    fn get(context: *anyopaque, host: artifacts.Runtime, arena: std.mem.Allocator, address: artifacts.Digest) artifacts.ArtifactStoreError!artifacts.Read {
        const fixture: *Fixture = @ptrCast(@alignCast(context));
        if (fixture.reads == fixture.addresses.len) return error.TransportFailed;
        fixture.addresses[fixture.reads] = address;
        fixture.reads += 1;
        const store = fixture.files.store();
        return store.vtable.get(store.context, host, arena, address);
    }

    fn has(context: *anyopaque, host: artifacts.Runtime, arena: std.mem.Allocator, address: artifacts.Digest) artifacts.ArtifactStoreError!bool {
        const fixture: *Fixture = @ptrCast(@alignCast(context));
        const store = fixture.files.store();
        return store.vtable.has(store.context, host, arena, address);
    }

    fn findMissing(context: *anyopaque, host: artifacts.Runtime, arena: std.mem.Allocator, addresses: []const artifacts.Digest) artifacts.ArtifactStoreError![]artifacts.Digest {
        const fixture: *Fixture = @ptrCast(@alignCast(context));
        const store = fixture.files.store();
        return store.vtable.find_missing(store.context, host, arena, addresses);
    }
};

test "execution snapshot restore returns owned original module bytes and pinned UTF-16 links" {
    var owned = restored: {
        var fixture = try Fixture.init();
        defer fixture.deinit();
        try fixture.installValid();
        const result = try fixture.restorer().restore(allocator, execution);
        try std.testing.expect(result == .ok);
        try fixture.addressRead(0, manifest_address);
        try fixture.addressRead(1, entry_digest);
        try fixture.addressRead(2, helper_digest);
        try std.testing.expectEqual(@as(usize, 3), fixture.reads);
        try std.testing.expectEqual(@as(usize, 1), fixture.measures);
        try std.testing.expectEqual(@as(usize, 1), fixture.observed_before_measure);
        try std.testing.expectEqual(@as(usize, 1), fixture.validated);
        break :restored result.ok;
    };
    defer owned.deinit();
    try std.testing.expectEqualStrings(execution, &owned.execution);
    try std.testing.expectEqualStrings(manifest_address, &owned.manifest.text());
    try std.testing.expectEqualStrings("task", owned.descriptor.name);
    try std.testing.expectEqualStrings(entry, owned.entry);
    try std.testing.expectEqualStrings(entry_source, owned.bytes);
    try std.testing.expectEqual(@as(usize, 2), owned.modules.len);
    try std.testing.expect(owned.bytes.ptr == owned.modules[0].bytes.ptr);
    try std.testing.expectEqualStrings(entry_source, owned.modules[0].source);
    try std.testing.expectEqualStrings(helper_source, owned.modules[1].bytes);
    try std.testing.expectEqual(@as(u32, 16), owned.modules[0].links[0].start);
    try std.testing.expectEqual(@as(u32, 29), owned.modules[0].links[0].end);
    try std.testing.expectEqualStrings(helper, owned.modules[0].links[0].target);
}

test "execution snapshot restore refuses dependency drift before fetching source CAS" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    try fixture.installValid();
    try fixture.temporary.dir.writeFile(io, .{ .sub_path = "pnpm-lock.yaml", .data = "lockfileVersion: 9\n" });
    const refusal = (try fixture.restorer().restore(allocator, execution)).failure;
    try std.testing.expect(refusal.code == .lockfile_changed);
    try std.testing.expectEqualStrings("Project lockfiles changed after admission", refusal.message);
    try std.testing.expectEqual(@as(usize, 1), fixture.reads);
    try fixture.addressRead(0, manifest_address);
    try std.testing.expectEqual(@as(usize, 1), fixture.observed_before_measure);
    try std.testing.expectEqual(@as(usize, 0), fixture.validated);
}

test "execution snapshot restore distinguishes absent index, absent manifest and missing or corrupt source" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    const service = fixture.restorer();
    var refused = (try service.restore(allocator, execution)).failure;
    try std.testing.expect(refused.code == .missing and refused.index_missing.?);
    try std.testing.expectEqual(@as(usize, 0), fixture.reads);
    try std.testing.expectEqual(@as(usize, 0), fixture.measures);
    try fixture.indexes.writeFile(io, .{ .sub_path = index, .data = "\"" ++ manifest_address ++ "\"" });
    refused = (try service.restore(allocator, execution)).failure;
    try std.testing.expect(refused.code == .missing and refused.index_missing == null);
    try std.testing.expectEqualStrings("Cannot read execution snapshot", refused.message);
    try std.testing.expectEqual(@as(usize, 0), fixture.measures);
    fixture.resetTrace();

    try fixture.installValid();
    const helper_blob = helper_digest[0..2].* ++ "/" ++ helper_digest;
    try fixture.files.root.deleteFile(io, helper_blob);
    refused = (try service.restore(allocator, execution)).failure;
    try std.testing.expect(refused.code == .missing and refused.index_missing == null);
    try std.testing.expectEqualStrings("Cannot restore execution closure", refused.message);
    try fixture.addressRead(2, helper_digest);
    try fixture.files.root.writeFile(io, .{ .sub_path = helper_blob, .data = "unverified replacement" });
    refused = (try service.restore(allocator, execution)).failure;
    try std.testing.expect(refused.code == .corrupt and refused.cause.? == error.ArtifactCorruption);
    try std.testing.expectEqual(@as(usize, 0), fixture.validated);
}

test "execution snapshot restore refuses authenticated changes to closure membership, entry or helper bytes" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    try fixture.installValid();
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const service = fixture.restorer();

    const incomplete = try std.json.parseFromSliceLeaky(std.json.Value, scratch, wire, .{});
    try std.testing.expect(incomplete.object.getPtr("compiled").?.object.orderedRemove(helper));
    _ = try fixture.putValue(incomplete);
    try std.testing.expectEqualStrings("Incomplete execution closure", (try service.restore(allocator, execution)).failure.message);

    const surplus = try std.json.parseFromSliceLeaky(std.json.Value, scratch, wire, .{});
    try surplus.object.getPtr("modules").?.object.put(scratch, extra, .{ .string = helper_digest });
    const compiled = &surplus.object.getPtr("compiled").?.object;
    try compiled.put(scratch, extra, compiled.get(helper).?);
    _ = try fixture.putValue(surplus);
    try std.testing.expectEqualStrings("Execution closure size differs", (try service.restore(allocator, execution)).failure.message);

    const replacement = "export const n = 8;\n";
    const alternate = try fixture.files.store().put(Fixture.runtime(), allocator, replacement);
    const address = alternate.text();
    const changed = try std.json.parseFromSliceLeaky(std.json.Value, scratch, wire, .{});
    changed.object.getPtr("modules").?.object.getPtr(helper).?.* = .{ .string = &address };
    changed.object.getPtr("compiled").?.object.getPtr(helper).?.object.getPtr("source").?.* = .{ .string = replacement };
    _ = try fixture.putValue(changed);
    try std.testing.expectEqualStrings("Execution helper digest differs", (try service.restore(allocator, execution)).failure.message);

    const another_entry = try std.json.parseFromSliceLeaky(std.json.Value, scratch, wire, .{});
    another_entry.object.getPtr("modules").?.object.getPtr(entry).?.* = .{ .string = &address };
    const compilation = &another_entry.object.getPtr("compiled").?.object.getPtr(entry).?.object;
    compilation.getPtr("source").?.* = .{ .string = replacement };
    compilation.getPtr("links").?.* = .{ .array = std.json.Array.init(scratch) };
    _ = try fixture.putValue(another_entry);
    try std.testing.expectEqualStrings("Execution entry digest differs", (try service.restore(allocator, execution)).failure.message);
    try std.testing.expectEqual(@as(usize, 0), fixture.validated);
}

test "execution snapshot restore validates compiled link evidence and retains typed index or descriptor errors" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    try fixture.installValid();
    const service = fixture.restorer();
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const forged = try std.mem.replaceOwned(u8, scratch, wire, "\"start\":16", "\"start\":17");
    _ = try fixture.install(forged);
    try std.testing.expectEqualStrings("Execution source compilation or static links differ", (try service.restore(allocator, execution)).failure.message);
    try std.testing.expectEqual(@as(usize, 1), fixture.validated);
    fixture.resetTrace();
    const other = try std.mem.replaceOwned(u8, scratch, wire, "Pinned loader fixture", "Other declaration");
    _ = try fixture.install(other);
    try std.testing.expectEqualStrings("Execution snapshot descriptor identity differs", (try service.restore(allocator, execution)).failure.message);
    try std.testing.expectEqual(@as(usize, 0), fixture.measures);
    try std.testing.expectEqual(@as(usize, 0), fixture.validated);

    const bad_dependency = try std.mem.replaceOwned(u8, scratch, wire, "\"lockfileDigest\":\"" ++ empty_lockfiles, "\"lockfileDigest\":\"different");
    _ = try fixture.install(bad_dependency);
    try std.testing.expectEqualStrings("Execution snapshot lockfiles differ from its descriptor", (try service.restore(allocator, execution)).failure.message);
    try fixture.indexes.deleteFile(io, index);
    try fixture.indexes.symLink(io, "elsewhere", index, .{});
    fixture.resetTrace();
    const blocked = (try service.restore(allocator, execution)).failure;
    try std.testing.expect(blocked.code == .unavailable and blocked.index_missing == null);
    try std.testing.expectEqual(@as(usize, 0), fixture.reads);
    try std.testing.expectEqualStrings("Invalid execution digest", (try service.restore(allocator, "../outside")).failure.message);
}

test "execution snapshot restore opens real publication and preserves validator cancellation" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var lease: leases.Service = .{ .root = fixture.indexes, .entropy = .system };
    const service = fixture.restorer();
    const writer: publication.Publisher = .{
        .executions = fixture.indexes,
        .store = fixture.files.store(),
        .runtime = Fixture.runtime(),
        .digest = .standard,
        .lockfiles = service.lockfiles,
        .validator = service.validator,
        .lease = lease.asPublisherLease(),
        .random = .system,
    };
    const json = try std.json.parseFromSlice(std.json.Value, allocator, wire, .{});
    defer json.deinit();
    const receipt = (try writer.pin(allocator, .{
        .descriptor = json.value.object.get("descriptor").?,
        .entry = entry,
        .entry_bytes = entry_source,
        .modules = &.{
            .{ .path = entry, .bytes = entry_source, .source = entry_source, .links = &.{.{ .start = 16, .end = 29, .target = helper }} },
            .{ .path = helper, .bytes = helper_source, .source = helper_source },
        },
    })).ok;
    try std.testing.expectEqualStrings(execution, &receipt.execution);
    try std.testing.expectEqualStrings(manifest_address, &receipt.manifest.text());
    fixture.resetTrace();
    fixture.validator_refusal = error.Canceled;
    try std.testing.expectError(error.Canceled, service.restore(allocator, execution));
    fixture.validator_refusal = null;
    var recovered = (try service.restore(allocator, execution)).ok;
    defer recovered.deinit();
    try std.testing.expectEqualStrings(entry_source, recovered.bytes);
}

test "execution snapshot restore preserves raw Markdown bytes while bounding compiled source" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    const path = "/repo/flows/task/flow.mdx";
    const prompt = "A retained Markdown prompt.\n";
    const original = "\xef\xbb\xbf" ++ prompt;
    const TestValidator = struct {
        fn verify(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, value: descriptor.Descriptor, _: []const u8, modules: []const restore.Module) anyerror!void {
            if (value.body_kind != .Markdown or modules.len != 1 or modules[0].links.len != 0 or
                !std.mem.eql(u8, original, modules[0].bytes) or !std.mem.eql(u8, prompt, modules[0].source))
                return error.CompilationChanged;
        }
    };
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const sample = try std.json.parseFromSliceLeaky(std.json.Value, scratch, wire, .{});
    const declaration = sample.object.get("descriptor").?;
    const body = &declaration.object.getPtr("body").?.object;
    try body.put(scratch, "_tag", .{ .string = "Markdown" });
    try body.put(scratch, "path", .{ .string = path });
    try body.put(scratch, "baseDirectory", .{ .string = "/repo/flows/task" });
    const digest = try crypto.Digest.standard.digest(original);
    try body.put(scratch, "contentDigest", .{ .string = &digest });
    try std.testing.expect(body.orderedRemove("imports"));
    declaration.object.getPtr("path").?.* = .{ .string = path };
    var lease: leases.Service = .{ .root = fixture.indexes, .entropy = .system };
    var service = fixture.restorer();
    service.validator = .{ .context = null, .verify = TestValidator.verify };
    const writer: publication.Publisher = .{
        .executions = fixture.indexes,
        .store = fixture.files.store(),
        .runtime = Fixture.runtime(),
        .digest = .standard,
        .lockfiles = service.lockfiles,
        .validator = service.validator,
        .lease = lease.asPublisherLease(),
        .random = .system,
    };
    const admitted = (try writer.pin(allocator, .{
        .descriptor = declaration,
        .entry = path,
        .entry_bytes = original,
        .modules = &.{.{ .path = path, .bytes = original, .source = prompt }},
    })).ok;
    service.closure_limits.module_bytes = prompt.len - 1;
    const limited = (try service.restore(allocator, &admitted.execution)).failure;
    try std.testing.expect(limited.code == .corrupt and limited.cause.? == error.SnapshotLimit);
    try std.testing.expectEqual(@as(usize, 1), fixture.reads);
    fixture.resetTrace();
    service.closure_limits = .{};
    var restored = (try service.restore(allocator, &admitted.execution)).ok;
    defer restored.deinit();
    try std.testing.expectEqualStrings(original, restored.bytes);
    try std.testing.expectEqualStrings(prompt, restored.modules[0].source);
    try std.testing.expectEqual(@as(usize, 2), fixture.reads);
}

// Compact manifest emitted by the pinned Effect/Babel oracle.
const wire =
    \\{"executionDigest":"5efccbe57ed9898ff3aaade4c8d7b1c30af2e0b38703597e1ad1a5638ff4d581","entry":"/repo/flows/task/flow.ts","descriptor":{"name":"task","description":"Pinned loader fixture","body":{"_tag":"Module","path":"/repo/flows/task/flow.ts","contentDigest":"8c484d34b465364535f706fd39a2ab867bf9bafdbd435289d3ff8e2f1a7412ec","imports":[{"path":"./helper.ts","contentDigest":"36782563004097f329399eddad33c7318fc947d6fe7753f8bc7ac7173aee1c51"},{"path":"computed-only","computed":true}]},"input":{"_tag":"None"},"output":{"_tag":"None"},"model":{"_tag":"None"},"flows":[],"capabilities":[],"effects":{"reads":[],"writes":[],"mode":"hermetic","onConflict":"serialize","tier":"sealed"},"placement":{"_tag":"None"},"modelInvocable":true,"path":"/repo/flows/task/flow.ts","frontmatter":{},"provenance":{"source":"project","root":"/repo/flows"},"lockfiles":{"root":"..","digest":"4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"}},"modules":{"/repo/flows/task/flow.ts":"8c484d34b465364535f706fd39a2ab867bf9bafdbd435289d3ff8e2f1a7412ec","/repo/flows/task/helper.ts":"36782563004097f329399eddad33c7318fc947d6fe7753f8bc7ac7173aee1c51"},"lockfileDigest":"4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945","compiled":{"/repo/flows/task/flow.ts":{"source":"/* 🌱 */\nimport \"./helper.ts\";\n","links":[{"start":16,"end":29,"target":"/repo/flows/task/helper.ts"}]},"/repo/flows/task/helper.ts":{"source":"export const n = 7;\n","links":[]}}}
;
