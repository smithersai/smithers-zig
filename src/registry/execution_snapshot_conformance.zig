//! Synthetic CAS and on-disk index fixtures checked against the pinned descriptor codec.
const std = @import("std");
const builtin = @import("builtin");
const abi = @import("execution_snapshot.zig");
const artifact = @import("../artifacts.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;
// Execution identity from pinned Descriptor.executionDigest with Effect 4.1.1.
const wire = @embedFile("execution_snapshot_fixture.json");
const execution = "5a259edbcf11993195c694468f0c58bb470b12c32c44ac050abe779d4570af9b";
const blob = "ccef67205879973c371c0d44ad9034a17eb12730ed7dff1600f7ed11eb664daa";
const entry = "4d4823794cbed3c4ee0bbc684c8f66e1dfd5afa6f078d494ce254ec5a4671753";
const helper = "e251d79e2777da2fcedd46579b59d8238ba146849d005fe7ec257760860bb436";
const lockfiles = "af45314a8a7cff86a2eb1073b95f9bc85fad1640809e031318555ce2f4bcf760";
const index_name = execution ++ ".json";

const Fixture = struct {
    temp: std.testing.TmpDir,
    cas: artifact.memory.MemoryStore = .init(allocator),

    fn init() !Fixture {
        if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
        return .{ .temp = std.testing.tmpDir(.{}) };
    }

    fn deinit(fixture: *Fixture) void {
        fixture.cas.deinit();
        fixture.temp.cleanup();
    }

    fn reader(fixture: *Fixture) abi.Reader {
        return .{ .executions = fixture.temp.dir, .store = fixture.cas.store(), .runtime = artifact.runtime(io, .standard), .digest = .standard };
    }

    fn publish(fixture: *Fixture, bytes: []const u8) !artifact.Digest {
        const host = fixture.reader();
        const address = try host.store.put(host.runtime, allocator, bytes);
        try fixture.index(&address.text());
        return address;
    }

    fn index(fixture: *Fixture, address: []const u8) !void {
        var buffer: [66]u8 = undefined;
        const data = try std.fmt.bufPrint(&buffer, "\"{s}\"", .{address});
        try fixture.temp.dir.writeFile(io, .{ .sub_path = index_name, .data = data });
    }

    fn update(fixture: *Fixture, from: []const u8, to: []const u8) !artifact.Digest {
        const updated = try std.mem.replaceOwned(u8, allocator, wire, from, to);
        defer allocator.free(updated);
        return fixture.publish(updated);
    }
};

const Measurement = struct {
    calls: usize = 0,
    current: [64]u8 = lockfiles.*,

    fn measure(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io) anyerror![64]u8 {
        const self: *Measurement = @ptrCast(@alignCast(context orelse return error.InvalidFixture));
        self.calls += 1;
        return self.current;
    }
};

test "snapshot roots verify pinned Effect descriptor identity and deduplicate missing module blobs" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    const stored = try fixture.publish(wire);
    try std.testing.expectEqualStrings(blob, &stored.text());
    const host = fixture.reader();
    const result = try host.roots(allocator, &.{ execution, execution });
    const roots = result.ok;
    defer allocator.free(roots);
    try std.testing.expectEqualSlices(artifact.Digest, &.{ stored, try artifact.Digest.parse(entry), try artifact.Digest.parse(helper) }, roots);
    try std.testing.expect(!(try host.store.has(host.runtime, allocator, entry)));
    try std.testing.expect(!(try host.store.has(host.runtime, allocator, helper)));

    var measurement: Measurement = .{};
    var retained = (try host.lookup(allocator, execution, .{ .context = &measurement, .measure = Measurement.measure })).ok;
    defer retained.deinit();
    try std.testing.expectEqualStrings("task", retained.value.name);
    try std.testing.expectEqualStrings(execution, &(try retained.value.executionDigest(allocator, .standard)).?);
    try std.testing.expectEqualStrings("/old/project/task/flow.ts", retained.value.body_path);
    try std.testing.expect(!retained.value.value.object.contains("invalidExtra"));
    try std.testing.expect(!retained.value.value.object.get("body").?.object.contains("ignored"));
    try std.testing.expect(!retained.value.value.object.get("model").?.object.contains("_id"));
    @memset(&measurement.current, '1');
    const stale = try host.lookup(allocator, execution, .{ .context = &measurement, .measure = Measurement.measure });
    try std.testing.expect(stale.failure.code == .lockfile_changed);
    const after_drift = (try host.roots(allocator, &.{execution})).ok;
    defer allocator.free(after_drift);
    try std.testing.expectEqualSlices(artifact.Digest, roots, after_drift);
    try std.testing.expectEqual(@as(usize, 2), measurement.calls);
}

test "snapshot roots fail closed on descriptor changes, lockfile binding and invalid module addresses" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    const host = fixture.reader();
    _ = try fixture.update("Durable source", "Changed declaration");
    var refused = (try host.roots(allocator, &.{execution})).failure;
    try std.testing.expectEqualStrings("Execution snapshot descriptor identity differs", refused.message);
    _ = try fixture.update("\"lockfileDigest\":\"" ++ lockfiles, "\"lockfileDigest\":\"different");
    refused = (try host.roots(allocator, &.{execution})).failure;
    try std.testing.expectEqualStrings("Execution snapshot lockfiles differ from its descriptor", refused.message);
    _ = try fixture.update("\"onConflict\":\"fail\"", "\"onConflict\":\"unknown\"");
    try std.testing.expectEqual(error.InvalidSnapshotSchema, (try host.roots(allocator, &.{execution})).failure.cause.?);
    _ = try fixture.update("\"/old/project/task/helper.ts\":\"" ++ helper, "\"/old/project/task/helper.ts\":\"../candidate");
    try std.testing.expectEqual(error.InvalidSnapshotSchema, (try host.roots(allocator, &.{execution})).failure.cause.?);
    _ = try fixture.update("\"start\":0", "\"start\":false");
    try std.testing.expectEqual(error.InvalidSnapshotSchema, (try host.roots(allocator, &.{execution})).failure.cause.?);
    _ = try fixture.update("\"start\":0", "\"start\":\"NaN\"");
    const compatible = (try host.roots(allocator, &.{execution})).ok;
    defer allocator.free(compatible);
    try std.testing.expectEqual(@as(usize, 3), compatible.len);
}

test "snapshot index refuses directory, symlink, oversize and path escape, and reports missing tiers" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    const host = fixture.reader();
    const invalid = (try host.roots(allocator, &.{"../../other/project"})).failure;
    try std.testing.expectEqualStrings("Invalid execution digest", invalid.message);
    var refused = (try host.roots(allocator, &.{execution})).failure;
    try std.testing.expect(refused.code == .missing and refused.index_missing.?);
    try fixture.index(blob);
    refused = (try host.roots(allocator, &.{execution})).failure;
    try std.testing.expect(refused.code == .missing and refused.index_missing == null);
    try std.testing.expectEqual(error.ArtifactMissing, refused.cause.?);
    _ = try fixture.cas.publishVerified(host.runtime, try artifact.Digest.parse(blob), "unverified bytes");
    refused = (try host.roots(allocator, &.{execution})).failure;
    try std.testing.expect(refused.code == .corrupt and refused.cause.? == error.ArtifactCorruption);

    const dir = fixture.temp.dir;
    try dir.rename(index_name, dir, "original", io);
    try dir.symLink(io, "original", index_name, .{});
    refused = (try host.roots(allocator, &.{execution})).failure;
    try std.testing.expect(refused.code == .unavailable and refused.index_missing == null);
    try dir.deleteFile(io, index_name);
    try dir.createDir(io, index_name, .default_dir);
    refused = (try host.roots(allocator, &.{execution})).failure;
    try std.testing.expect(refused.code == .unavailable and refused.index_missing == null);
    try dir.deleteDir(io, index_name);
    try dir.rename("original", dir, index_name, io);
    var bounded = host;
    bounded.limits.index_bytes = 65;
    refused = (try bounded.roots(allocator, &.{execution})).failure;
    try std.testing.expect(refused.code == .unavailable and refused.cause.? == error.IndexTooLarge);
}

test "snapshot index reads a regular hard link during pinned publication" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    const stored = try fixture.publish(wire);
    const dir = fixture.temp.dir;
    try dir.rename(index_name, dir, ".private-snapshot-index", io);
    try dir.hardLink(".private-snapshot-index", dir, index_name, io, .{});
    const roots = (try fixture.reader().roots(allocator, &.{execution})).ok;
    defer allocator.free(roots);
    try std.testing.expectEqual(stored, roots[0]);
}

test "snapshot roots apply JSON resource limits before schema admission" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    _ = try fixture.publish(wire);
    var host = fixture.reader();
    host.limits.manifest_bytes = wire.len - 1;
    try std.testing.expectEqual(error.SnapshotJsonLimit, (try host.roots(allocator, &.{execution})).failure.cause.?);
    host.limits.manifest_bytes = wire.len;
    host.limits.json_depth = 3;
    try std.testing.expectEqual(error.SnapshotJsonLimit, (try host.roots(allocator, &.{execution})).failure.cause.?);
    host.limits.json_depth = 128;
    host.limits.json_tokens = 10;
    try std.testing.expectEqual(error.SnapshotJsonLimit, (try host.roots(allocator, &.{execution})).failure.cause.?);
}
