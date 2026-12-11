//! Conformance for checkpoint identity, scoped cleanup, and input relocation.
const std = @import("std");
const cps = @import("checkpoints.zig");
const relocation = @import("relocate.zig");

const Allocator = std.mem.Allocator;
const StdError = @import("error.zig").StdError;
const head = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const changed = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const baseline = "cccccccccccccccccccccccccccccccccccccccc";
const test_lease: cps.Materialized = .{
    .id = "cp-1",
    .host = "/work/repo/.flows-checkpoints/cp-1-lease",
    .guest = "/testbed/.flows-checkpoints/cp-1-lease",
    .root = "/work/repo",
    .guest_root = "/testbed",
};

const Repo = struct {
    root: []const u8 = "/work/repo",
    identity: []const u8 = "first",
    opened_failure: ?StdError = null,
    recorded: ?[]const u8 = changed ++ "\n",
    recorded_id: ?[]const u8 = null,
    stored: ?[]const u8 = null,
    stored_buffer: [64]u8 = undefined,
    resolves: usize = 0,
    captures: usize = 0,
    reservations: usize = 0,
    checkouts: usize = 0,
    removes: usize = 0,
    uses: usize = 0,
    warnings: usize = 0,
    checkout_failure: ?StdError = null,
    reserve_failure: ?StdError = null,
    remove_failure: ?StdError = null,
    capture_base_available: bool = true,
    checkout_ref: ?cps.ObjectName = null,
    first_path: [160]u8 = undefined,
    first_len: ?usize = null,

    fn injected(repo: *Repo) cps.GitWorktree {
        return .{
            .context = repo,
            .open = open,
            .resolve_commit = resolveCommit,
            .capture_tree = captureTree,
            .read_config = readConfig,
            .write_config = writeConfig,
            .reserve = reserve,
            .checkout = checkout,
            .remove = remove,
        };
    }

    fn cast(context: *anyopaque) *Repo {
        return @ptrCast(@alignCast(context));
    }

    fn open(ptr: *anyopaque, allocator: Allocator, _: std.Io, root: []const u8) StdError!cps.Repository {
        const repo = cast(ptr);
        if (repo.opened_failure) |failure| return failure;
        if (!std.mem.eql(u8, repo.root, root)) return error.NotFound;
        return .{
            .toplevel = try allocator.dupe(u8, root),
            .common = try allocator.dupe(u8, "/work/repo/.git"),
            .index = try allocator.dupe(u8, "/work/repo/.git/index"),
            .format = .sha1,
            .identity = try allocator.dupe(u8, repo.identity),
        };
    }

    fn resolveCommit(ptr: *anyopaque, _: Allocator, _: std.Io, _: cps.Repository, ref: []const u8) StdError!?[]const u8 {
        const repo = cast(ptr);
        repo.resolves += 1;
        if (std.mem.eql(u8, ref, "HEAD")) return head;
        if (std.mem.eql(u8, ref, cps.capture_base) and repo.capture_base_available) return baseline;
        return null;
    }

    fn captureTree(
        ptr: *anyopaque,
        _: Allocator,
        _: std.Io,
        _: cps.Repository,
        commit: cps.ObjectName,
        id: []const u8,
    ) StdError!?[]const u8 {
        const repo = cast(ptr);
        if (!std.mem.eql(u8, commit.text(), head)) return error.InvalidInput;
        repo.captures += 1;
        repo.recorded_id = id;
        return repo.recorded;
    }

    fn readConfig(ptr: *anyopaque, _: Allocator, _: std.Io, _: cps.Repository, key: []const u8) StdError!?[]const u8 {
        if (!std.mem.eql(u8, key, "flows-checkpoint.cp-1")) return null;
        return cast(ptr).stored;
    }

    fn writeConfig(
        ptr: *anyopaque,
        _: Allocator,
        _: std.Io,
        _: cps.Repository,
        key: []const u8,
        commit: cps.ObjectName,
    ) StdError!void {
        if (!std.mem.eql(u8, key, "flows-checkpoint.cp-1")) return error.InvalidInput;
        const repo = cast(ptr);
        const text = commit.text();
        @memcpy(repo.stored_buffer[0..text.len], text);
        repo.stored = repo.stored_buffer[0..text.len];
    }

    fn reserve(ptr: *anyopaque, _: std.Io, _: cps.Repository, _: []const u8) StdError!void {
        const repo = cast(ptr);
        if (repo.reserve_failure) |failure| return failure;
        repo.reservations += 1;
    }

    fn checkout(
        ptr: *anyopaque,
        _: Allocator,
        _: std.Io,
        _: cps.Repository,
        path: []const u8,
        commit: cps.ObjectName,
    ) StdError!void {
        const repo = cast(ptr);
        if (!std.mem.startsWith(u8, path, "/work/repo/.flows-checkpoints/")) return error.InvalidInput;
        if (repo.first_len) |len| {
            if (std.mem.eql(u8, repo.first_path[0..len], path)) return error.InvalidInput;
        } else {
            if (path.len > repo.first_path.len) return error.InvalidInput;
            @memcpy(repo.first_path[0..path.len], path);
            repo.first_len = path.len;
        }
        repo.checkouts += 1;
        repo.checkout_ref = commit;
        if (repo.checkout_failure) |failure| return failure;
    }

    fn remove(ptr: *anyopaque, _: std.Io, _: cps.Repository, _: []const u8) StdError!void {
        const repo = cast(ptr);
        repo.removes += 1;
        if (repo.remove_failure) |failure| return failure;
    }

    fn observe(ptr: ?*anyopaque, paths: cps.Materialized, failure: StdError) void {
        const repo = cast(ptr orelse return);
        if (paths.host.len > 0 and failure == error.CommandFailed) repo.warnings += 1;
    }

    fn use(repo: *Repo, _: std.Io, paths: cps.Materialized) anyerror!usize {
        const suffix = paths.host[paths.root.len..];
        try std.testing.expectEqualStrings(suffix, paths.guest[paths.guest_root.len..]);
        repo.uses += 1;
        return repo.uses;
    }

    fn useCanceled(repo: *Repo, io: std.Io, paths: cps.Materialized) anyerror!usize {
        _ = try repo.use(io, paths);
        return error.Canceled;
    }
};

test "capture names only an object in local config and later stores see the pinned tree" {
    const allocator = std.testing.allocator;
    var repo: Repo = .{};
    var first = try cps.GitStore.init(allocator, std.testing.io, repo.injected(), .{ .root = "/work/repo/" });
    defer first.deinit();
    var snapshot = try first.service().capture(allocator, "cp-1");
    defer snapshot.deinit(allocator);
    try std.testing.expectEqualStrings("cp-1", snapshot.id);
    try std.testing.expectEqualStrings("cp-1", repo.recorded_id.?);
    try std.testing.expectEqualStrings(changed, snapshot.ref.text());
    const wire = try std.json.Stringify.valueAlloc(allocator, snapshot, .{});
    defer allocator.free(wire);
    try std.testing.expectEqualStrings("{\"id\":\"cp-1\",\"ref\":\"" ++ changed ++ "\"}", wire);

    var resumed = try cps.GitStore.init(allocator, std.testing.io, repo.injected(), .{
        .root = "/work/repo",
        .guest_root = "/testbed/",
    });
    defer resumed.deinit();
    try std.testing.expectEqual(@as(usize, 1), try resumed.service().materialize(allocator, snapshot.id, &repo, usize, Repo.use));
    try std.testing.expectEqualStrings(changed, repo.checkout_ref.?.text());
    try std.testing.expectEqual(@as(usize, 1), repo.removes);
}

test "a clean capture falls back to HEAD and repository identity is bound at construction" {
    const allocator = std.testing.allocator;
    var repo: Repo = .{ .recorded = " \n" };
    var store = try cps.GitStore.init(allocator, std.testing.io, repo.injected(), .{ .root = "/work/repo" });
    defer store.deinit();
    var snapshot = try store.service().capture(allocator, "cp-1");
    defer snapshot.deinit(allocator);
    try std.testing.expectEqualStrings(head, snapshot.ref.text());
    try std.testing.expectError(error.InvalidInput, store.service().capture(allocator, "../cp-1"));
    repo.identity = "replacement";
    try std.testing.expectError(error.PermissionDenied, store.service().capture(allocator, "cp-1"));
    try std.testing.expectError(error.PermissionDenied, store.service().materialize(allocator, "cp-1", &repo, usize, Repo.use));
    try std.testing.expectEqual(@as(usize, 1), repo.captures);
    try std.testing.expectEqual(@as(usize, 0), repo.reservations);
}

test "a missing setup repository stays unbound and noop reports provider unavailability" {
    const allocator = std.testing.allocator;
    var repo: Repo = .{ .opened_failure = error.NotFound };
    var store = try cps.GitStore.init(allocator, std.testing.io, repo.injected(), .{ .root = "/work/repo" });
    defer store.deinit();
    repo.opened_failure = null;
    try std.testing.expectError(error.NotFound, store.service().capture(allocator, "cp-1"));
    const none = cps.Checkpoints.noop(std.testing.io);
    try std.testing.expectError(error.ProviderUnavailable, none.capture(allocator, "cp-1"));
    try std.testing.expectError(error.ProviderUnavailable, none.materialize(allocator, "base", &repo, usize, Repo.use));
}

test "base prefers the recorded baseline, falls back to HEAD, and honors an explicit ref" {
    const allocator = std.testing.allocator;
    var repo: Repo = .{};
    var store = try cps.GitStore.init(allocator, std.testing.io, repo.injected(), .{ .root = "/work/repo" });
    defer store.deinit();
    _ = try store.service().materialize(allocator, "base", &repo, usize, Repo.use);
    try std.testing.expectEqualStrings(baseline, repo.checkout_ref.?.text());
    try std.testing.expectEqual(@as(usize, 1), repo.resolves);

    repo.capture_base_available = false;
    _ = try store.service().materialize(allocator, "base", &repo, usize, Repo.use);
    try std.testing.expectEqualStrings(head, repo.checkout_ref.?.text());
    try std.testing.expectEqual(@as(usize, 3), repo.resolves);

    var explicit = try cps.GitStore.init(allocator, std.testing.io, repo.injected(), .{
        .root = "/work/repo",
        .base_ref = "refs/heads/explicit",
    });
    defer explicit.deinit();
    try std.testing.expectError(error.NotFound, explicit.service().materialize(allocator, "base", &repo, usize, Repo.use));
    try std.testing.expectEqual(@as(usize, 4), repo.resolves);
}

test "config admission accepts only full lowercase object IDs and refuses before reservation" {
    const allocator = std.testing.allocator;
    var repo: Repo = .{};
    var store = try cps.GitStore.init(allocator, std.testing.io, repo.injected(), .{ .root = "/work/repo" });
    defer store.deinit();
    try std.testing.expectError(error.NotFound, store.service().materialize(allocator, "cp-1", &repo, usize, Repo.use));
    for ([_][]const u8{ "--empty", "refs/heads/main", "abc123", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", head ++ " --empty" }) |raw| {
        repo.stored = raw;
        try std.testing.expectError(error.InvalidInput, store.service().materialize(allocator, "cp-1", &repo, usize, Repo.use));
    }
    try std.testing.expectEqual(@as(usize, 0), repo.reservations);
    repo.stored = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    _ = try store.service().materialize(allocator, "cp-1", &repo, usize, Repo.use);
    try std.testing.expectEqualStrings("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", repo.checkout_ref.?.text());
}

test "cleanup runs after partial checkout and canceled use, and reports failures without replacing outcomes" {
    const allocator = std.testing.allocator;
    var repo: Repo = .{ .checkout_failure = error.CommandFailed };
    var store = try cps.GitStore.init(allocator, std.testing.io, repo.injected(), .{
        .root = "/work/repo",
        .observer = .{ .context = &repo, .warn = Repo.observe },
    });
    defer store.deinit();
    try std.testing.expectError(error.CommandFailed, store.service().materialize(allocator, "base", &repo, usize, Repo.use));
    try std.testing.expectEqual(@as(usize, 1), repo.removes);
    try std.testing.expectEqual(@as(usize, 0), repo.uses);

    repo.checkout_failure = null;
    try std.testing.expectError(error.Canceled, store.service().materialize(allocator, "base", &repo, usize, Repo.useCanceled));
    try std.testing.expectEqual(@as(usize, 2), repo.removes);
    try std.testing.expectEqual(@as(usize, 1), repo.uses);

    repo.remove_failure = error.CommandFailed;
    try std.testing.expectEqual(@as(usize, 2), try store.service().materialize(allocator, "base", &repo, usize, Repo.use));
    try std.testing.expectEqual(@as(usize, 1), repo.warnings);
    try std.testing.expectEqual(@as(usize, 3), repo.removes);

    repo.reserve_failure = error.PermissionDenied;
    try std.testing.expectError(error.PermissionDenied, store.service().materialize(allocator, "base", &repo, usize, Repo.use));
    try std.testing.expectEqual(@as(usize, 3), repo.removes);
}

test "reader relocation rejects escapes before acquisition and preserves normalized reads" {
    const allocator = std.testing.allocator;
    const input = try std.json.parseFromSlice(
        std.json.Value,
        allocator,
        "{\"path\":\"tests//./fixtures/../unit\",\"offset\":4}",
        .{},
    );
    defer input.deinit();
    try std.testing.expect(relocation.precheck("read", input.value) == null);
    var answer = try relocation.relocate(allocator, "read", input.value, test_lease);
    defer answer.deinit(allocator);
    try std.testing.expectEqualStrings(".flows-checkpoints/cp-1-lease/tests/unit", answer.relocated.path);
    try std.testing.expectEqual(@as(i64, 4), answer.relocated.input.object.get("offset").?.integer);
    try std.testing.expectEqualStrings("tests//./fixtures/../unit", input.value.object.get("path").?.string);

    const escapes = [_][]const u8{ "/testbed/a", "tests/../../escape", "C:\\work\\repo", "a\\..\\escape", "bad\x00name" };
    for (escapes, 0..) |escape, index| {
        var object: std.json.ObjectMap = .empty;
        defer object.deinit(allocator);
        try object.put(allocator, "root", .{ .string = escape });
        const refusal = relocation.precheck("glob", .{ .object = object }).?;
        if (index == 0) {
            try std.testing.expectEqualStrings(escape, refusal.absolute_path);
        } else {
            try std.testing.expectEqualStrings(escape, refusal.outside_tree);
        }
    }
    try std.testing.expect(relocation.precheck("test", .null).? == .unsupported_flow);
}

test "bash relocation uses the selected side and detects live paths in command fields" {
    const allocator = std.testing.allocator;
    const input = try std.json.parseFromSlice(
        std.json.Value,
        allocator,
        "{\"container\":\"sandbox\",\"cwd\":\"/testbed/a/../tests\",\"args\":[\"/testbed-elsewhere/test\"]}",
        .{},
    );
    defer input.deinit();
    var answer = try relocation.relocate(allocator, "bash", input.value, test_lease);
    defer answer.deinit(allocator);
    try std.testing.expectEqualStrings(test_lease.guest ++ "/tests", answer.relocated.path);

    const configured = try std.json.parseFromSlice(
        std.json.Value,
        allocator,
        "{\"cwd\":\"./tests\",\"env\":{\"SOURCE\":\"/work/repo/src\"}}",
        .{},
    );
    defer configured.deinit();
    try std.testing.expect(relocation.precheck("bash", configured.value) == null);
    var refused = try relocation.relocate(allocator, "bash", configured.value, test_lease);
    defer refused.deinit(allocator);
    try std.testing.expectEqualStrings("/work/repo/src", refused.refused.outside_tree);

    var host = try relocation.relocate(allocator, "bash", .null, test_lease);
    defer host.deinit(allocator);
    try std.testing.expectEqualStrings(test_lease.host, host.relocated.path);
}
