//! Read-only tree attestation over real, synthetic workspace directories.
const std = @import("std");
const builtin = @import("builtin");
const crypto = @import("../crypto.zig");
const snapshot = @import("step_boundary_tree_snapshot.zig");
const tree = @import("step_boundary_tree.zig");
const boundary = @import("action_boundary.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const testing = std.testing;
const digest = crypto.Digest.standard;
const scope: tree.Scope = .{ .dispatch_digest = @splat('c'), .generation = 3, .attempt = 2 };

pub fn verify(allocator: Allocator, io: Io, private: Dir) !void {
    try private.createDir(io, "native-tree-fixtures", .fromMode(0o700));
    defer private.deleteTree(io, "native-tree-fixtures") catch |err| std.log.err("tree fixture teardown: {s}", .{@errorName(err)});
    const root = try private.openDir(io, "native-tree-fixtures", .{ .follow_symlinks = false });
    defer root.close(io);
    try acceptedOrder(allocator, io, root);
    try undeclaredOperations(allocator, io, root);
    try partialAndMismatch(allocator, io, root);
    try patternCoverage(allocator, io, root);
    try unsafeEntries(allocator, io, root);
}

fn acceptedOrder(allocator: Allocator, io: Io, root: Dir) !void {
    const directory = try fixture(io, root, "accepted");
    defer directory.close(io);
    var witness: Guard = .{ .root = directory };
    const view = witness.view();
    try directory.createDir(io, "sub", .fromMode(0o700));
    try write(directory, io, "input.txt", "stable input");
    try write(directory, io, "stale.txt", "old artifact");
    var before = try view.capture(allocator, io, scope, .before);
    defer before.deinit();
    try directory.deleteFile(io, "stale.txt");
    try write(directory, io, "sub/note.txt", "new postimage");
    var after = try view.capture(allocator, io, scope, .after);
    defer after.deinit();
    const want = try digest.digest("stable input");
    const new = try digest.hash("new postimage");
    const descriptor: boundary.Descriptor = .{
        .mode = .hard,
        .reads = &.{.{ .path = "input.txt", .digest = &want }},
        .writes = &.{.{ .path = "sub/note.txt" }},
        .removes = &.{"stale.txt"},
    };
    const events: []const tree.Event = &.{
        .{ .read = .{ .path = "input.txt", .digest = try digest.hash("stable input") } },
        .{ .write = .{ .path = "sub/note.txt", .digest = new, .size = "new postimage".len } },
        .{ .read = .{ .path = "sub/note.txt", .digest = new } },
        .{ .remove = "stale.txt" },
        .{ .read = .{ .path = "stale.txt", .digest = null } },
        .{ .list = .{ .path = "sub", .entries = &.{"note.txt"} } },
    };
    var checked = try tree.assess(allocator, io, digest, before, after, descriptor, .{ .scope = scope, .events = events }, .{});
    defer checked.deinit();
    try testing.expectEqual(.declared_only, checked.seed);
    try testing.expectEqual(.matched, checked.declared_reads);
    try testing.expectEqual(.accepted, checked.decision);
    try testing.expectEqual(@as(usize, 2), checked.inputs.len);
    try testing.expectEqual(@as(usize, 2), checked.touched.len);
    try testing.expectEqual(@as(usize, 2), checked.changes.len);
    try testing.expectEqualStrings("stale.txt", checked.changes[0].path);
    try testing.expect(checked.changes[0].after == null);
    try testing.expectEqualStrings("sub/note.txt", checked.changes[1].path);
    try testing.expect(checked.changes[1].before == null);
    try testing.expectEqual(@as(usize, 0), checked.missing_outputs.len);
    try testing.expectEqual(@as(usize, 0), checked.surviving_removals.len);
    try testing.expectEqualStrings("key1_592532120b8dadad6da6e047784deb301fd1733f2c6d1071dd067acc80cc38a9", &checked.bundle_identity.text());
    try testing.expectEqualStrings("key1_5aaaf8d66bd52c2891ad1281e21bdaa147a773959c124888d8a53b5665ec1666", &checked.base_revision.text());

    var read_first = try allocator.dupe(tree.Event, events);
    defer allocator.free(read_first);
    read_first[1] = .{ .read = .{ .path = "sub/note.txt", .digest = null } };
    read_first[2] = events[1];
    var wrong_order = try tree.assess(allocator, io, digest, before, after, descriptor, .{ .scope = scope, .events = read_first }, .{});
    defer wrong_order.deinit();
    try testing.expectEqual(.undeclared_read, wrong_order.decision);
    try testing.expectEqualStrings("sub/note.txt", wrong_order.violations[0].path);

    try testing.expectError(error.InvalidScope, tree.assess(allocator, io, digest, after, before, descriptor, .{ .scope = scope, .events = events }, .{}));
    try testing.expectError(error.TranscriptLimit, tree.assess(allocator, io, digest, before, after, descriptor, .{ .scope = scope, .events = events }, .{ .transcript_path_bytes = 8 }));
    try testing.expectEqual(@as(usize, 2), witness.before);
    try testing.expectEqual(@as(usize, 2), witness.after);
}

fn undeclaredOperations(allocator: Allocator, io: Io, root: Dir) !void {
    const directory = try fixture(io, root, "violations");
    defer directory.close(io);
    var witness: Guard = .{ .root = directory };
    const view = witness.view();
    try directory.createDir(io, "sub", .fromMode(0o700));
    try write(directory, io, "read-elsewhere.txt", "ordinary fixture");
    try write(directory, io, "sub/listed.txt", "name-only fixture");
    try write(directory, io, "mutated.txt", "before");
    var before = try view.capture(allocator, io, scope, .before);
    defer before.deinit();
    try write(directory, io, "mutated.txt", "after");
    var after = try view.capture(allocator, io, scope, .after);
    defer after.deinit();
    var descriptor: boundary.Descriptor = .{ .mode = .hard, .writes = &.{.{ .path = "promised.txt" }} };
    const events: []const tree.Event = &.{
        .{ .read = .{ .path = "read-elsewhere.txt", .digest = try digest.hash("ordinary fixture") } },
        .{ .list = .{ .path = "sub", .entries = &.{"listed.txt"} } },
        .{ .presence = .{ .path = "not-found-by-probe.txt", .observation = .absent } },
        .{ .read = .{ .path = "not-found-by-read.txt", .digest = null } },
        .{ .write = .{ .path = "mutated.txt", .digest = try digest.hash("after"), .size = 5 } },
    };
    var hard = try tree.assess(allocator, io, digest, before, after, descriptor, .{ .scope = scope, .events = events }, .{});
    defer hard.deinit();
    try testing.expectEqual(.wider, hard.seed);
    try testing.expectEqual(.undeclared_read, hard.decision);
    try testing.expectEqual(@as(usize, 4), hard.violations.len);
    try testing.expectEqualStrings("read-elsewhere.txt", hard.violations[0].path);
    try testing.expectEqual(.@"undeclared-write", hard.violations[1].kind);
    try testing.expectEqualStrings("mutated.txt", hard.violations[1].path);
    try testing.expectEqualStrings("sub/listed.txt", hard.violations[2].path);
    try testing.expectEqualStrings("not-found-by-read.txt", hard.violations[3].path);
    try testing.expectEqualStrings("promised.txt", hard.missing_outputs[0]);
    try testing.expect(!std.mem.eql(u8, &hard.decision_identity.hash, &hard.bundle_identity.hash));

    descriptor.mode = .expected;
    var soft = try tree.assess(allocator, io, digest, before, after, descriptor, .{ .scope = scope, .events = events }, .{});
    defer soft.deinit();
    try testing.expectEqual(.expected_deviation, soft.decision);
    try testing.expectEqualDeep(hard.violations, soft.violations);
    try testing.expectEqual(soft.bundle_identity, soft.decision_identity);
}

fn partialAndMismatch(allocator: Allocator, io: Io, root: Dir) !void {
    const directory = try fixture(io, root, "mismatch");
    defer directory.close(io);
    var guard: Guard = .{ .root = directory };
    const view = guard.view();
    try write(directory, io, "base.txt", "before");
    var captured = try view.capture(allocator, io, scope, .before);
    defer captured.deinit();
    try write(directory, io, "base.txt", "after");
    var after = try view.capture(allocator, io, scope, .after);
    defer after.deinit();
    const descriptor: boundary.Descriptor = .{
        .mode = .hard,
        .reads = &.{.{ .path = "base.txt", .digest = "absent" }},
        .removes = &.{"base.txt"},
    };
    try testing.expectError(error.IncompleteTranscript, tree.assess(allocator, io, digest, captured, after, descriptor, .{ .scope = scope, .events = &.{} }, .{}));
    const actual = try digest.hash("after");
    const write_record: tree.Event = .{ .write = .{ .path = "base.txt", .digest = actual, .size = 5 } };
    var proven = try tree.assess(allocator, io, digest, captured, after, descriptor, .{ .scope = scope, .events = &.{write_record} }, .{});
    defer proven.deinit();
    try testing.expectEqual(.drifted, proven.declared_reads);
    try testing.expectEqualStrings("base.txt", proven.surviving_removals[0]);
    const invented: tree.Event = .{ .read = .{ .path = "base.txt", .digest = actual } };
    try testing.expectError(error.IncompleteTranscript, tree.assess(allocator, io, digest, captured, after, descriptor, .{ .scope = scope, .events = &.{ invented, write_record } }, .{}));
    const alias: tree.Event = .{ .presence = .{ .path = "BASE.txt", .observation = .absent } };
    try testing.expectError(error.UnsafeTreeEntry, tree.assess(allocator, io, digest, captured, after, descriptor, .{ .scope = scope, .events = &.{ alias, write_record } }, .{}));

    try directory.createDir(io, "unobserved", .fromMode(0o700));
    var changed = try view.capture(allocator, io, scope, .after);
    defer changed.deinit();
    try testing.expectError(error.IncompleteTranscript, tree.assess(allocator, io, digest, captured, changed, descriptor, .{ .scope = scope, .events = &.{write_record} }, .{}));
    guard.allow = false;
    try testing.expectError(error.UnsupportedBoundary, view.capture(allocator, io, scope, .after));
}

fn patternCoverage(allocator: Allocator, io: Io, root: Dir) !void {
    const directory = try fixture(io, root, "patterns");
    defer directory.close(io);
    var witness: Guard = .{ .root = directory };
    try directory.createDir(io, "out", .fromMode(0o700));
    try directory.createDir(io, "tree", .fromMode(0o700));
    var before = try witness.view().capture(allocator, io, scope, .before);
    defer before.deinit();
    for ([_][]const u8{ "out/allow", "out/exclude", "tree/member" }) |path| try write(directory, io, path, "one");
    var after = try witness.view().capture(allocator, io, scope, .after);
    defer after.deinit();
    const content = try digest.hash("one");
    const events: []const tree.Event = &.{
        .{ .write = .{ .path = "out/allow", .digest = content, .size = 3 } },
        .{ .write = .{ .path = "out/exclude", .digest = content, .size = 3 } },
        .{ .write = .{ .path = "tree/member", .digest = content, .size = 3 } },
    };
    const descriptor: boundary.Descriptor = .{
        .mode = .hard,
        .writes = &.{
            .{ .glob = .{ .include = &.{"out/**"}, .exclude = &.{"out/exclude"} } },
            .{ .tree_artifact = "tree" },
        },
    };
    var evaluated = try tree.assess(allocator, io, digest, before, after, descriptor, .{ .scope = scope, .events = events }, .{});
    defer evaluated.deinit();
    try testing.expectEqual(.undeclared_write, evaluated.decision);
    try testing.expectEqual(@as(usize, 1), evaluated.violations.len);
    try testing.expectEqualStrings("out/exclude", evaluated.violations[0].path);
}

fn unsafeEntries(allocator: Allocator, io: Io, root: Dir) !void {
    const directory = try fixture(io, root, "unsafe");
    defer directory.close(io);
    var witness: Guard = .{ .root = directory };
    var view = witness.view();
    try write(root, io, "synthetic-outside.txt", "a different fixture area");
    try directory.symLink(io, "../synthetic-outside.txt", "outside-link", .{});
    try testing.expectError(error.UnsafeTreeEntry, view.capture(allocator, io, scope, .before));
    try directory.deleteFile(io, "outside-link");
    try root.hardLink("synthetic-outside.txt", directory, "linked-file", io, .{});
    try testing.expectError(error.UnsafeTreeEntry, view.capture(allocator, io, scope, .before));
    try directory.deleteFile(io, "linked-file");

    if (comptime builtin.os.tag == .linux or builtin.os.tag == .macos) {
        if (std.posix.errno(mkfifoat(directory.handle, "special", 0o600)) != .SUCCESS) return error.FixtureFifoFailed;
        try testing.expectError(error.UnsafeTreeEntry, view.capture(allocator, io, scope, .before));
        try directory.deleteFile(io, "special");
    }
    try write(directory, io, "special", "ordinary file");
    try write(directory, io, "other", "ordinary file");
    view.limits.entries = 1;
    try testing.expectError(error.SnapshotLimit, view.capture(allocator, io, scope, .before));
}

extern "c" fn mkfifoat(directory: c_int, name: [*:0]const u8, mode: std.posix.mode_t) c_int;

const Guard = struct {
    root: Dir,
    allow: bool = true,
    before: usize = 0,
    after: usize = 0,

    fn view(guard: *Guard) tree.View {
        return .{ .workspace = .{ .root = guard.root }, .lease = .{ .context = guard, .check = check }, .digest = digest };
    }

    fn check(context: ?*anyopaque, io: Io, root: Dir, binding: tree.Scope, phase: snapshot.Phase) (Io.Cancelable || error{UnsupportedBoundary})!void {
        const guard: *Guard = @ptrCast(@alignCast(context orelse return error.UnsupportedBoundary));
        try io.checkCancel();
        if (!guard.allow or guard.root.handle != root.handle or !std.meta.eql(binding, scope)) return error.UnsupportedBoundary;
        switch (phase) {
            .before => guard.before += 1,
            .after => guard.after += 1,
        }
    }
};

fn fixture(io: Io, root: Dir, name: []const u8) !Dir {
    try root.createDir(io, name, .fromMode(0o700));
    return root.openDir(io, name, .{ .follow_symlinks = false });
}

fn write(dir: Dir, io: Io, name: []const u8, content: []const u8) !void {
    const file = try dir.createFile(io, name, .{ .permissions = .fromMode(0o600) });
    defer file.close(io);
    try file.setPermissions(io, .fromMode(0o600));
    const count = try file.writePositional(io, &.{content}, 0);
    if (count != content.len) return error.FixtureWriteFailed;
}
