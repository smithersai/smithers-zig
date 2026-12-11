// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const builtin = @import("builtin");
const apply = @import("checkout_apply.zig");
const checkout = @import("checkout_plan.zig");
const object = @import("object.zig");
const metadata = @import("workspace_capture/posix.zig");
const testing = std.testing;
const allocator = testing.allocator;
const io = testing.io;
const Io = std.Io;
const Dir = Io.Dir;
const native = builtin.os.tag == .linux or builtin.os.tag == .macos;

const Fixture = struct {
    temp: testing.TmpDir,
    work: Dir,
    stage: Dir,

    fn init() !Fixture {
        var temp = testing.tmpDir(.{});
        errdefer temp.cleanup();
        const mode = Dir.Permissions.fromMode(0o700);
        try temp.dir.createDir(io, "work", mode);
        try temp.dir.createDir(io, "stage", mode);
        const work = try temp.dir.openDir(io, "work", .{});
        errdefer work.close(io);
        const stage = try temp.dir.openDir(io, "stage", .{});
        return .{ .temp = temp, .work = work, .stage = stage };
    }

    fn deinit(fixture: *Fixture) void {
        fixture.stage.close(io);
        fixture.work.close(io);
        fixture.temp.cleanup();
    }

    fn do(fixture: Fixture, path: []const u8, operation: checkout.Operation) apply.Error!apply.Result {
        return apply.apply(allocator, io, fixture.work, action(path, operation), .{ .staging = fixture.stage });
    }

    fn expectContents(dir: Dir, name: []const u8, expected: []const u8) !void {
        const bytes = try dir.readFileAlloc(io, name, allocator, .limited(1024));
        defer allocator.free(bytes);
        try testing.expectEqualStrings(expected, bytes);
    }
};

fn action(path: []const u8, operation: checkout.Operation) checkout.Action {
    return .{ .path = path, .posix_path = path, .operation = operation };
}

fn file(bytes: []const u8, executable: bool) checkout.Leaf {
    return .{ .id = object.blobId(bytes), .value = .{ .file = .{ .bytes = bytes, .executable = executable, .copy_id = &.{} } } };
}

fn link(target: []const u8) checkout.Leaf {
    return .{ .id = object.blobId(target), .value = .{ .symlink = target } };
}

test "checkout applies a file to directory transition, executable replacement, and retries each action" {
    if (comptime !native) return error.SkipZigTest;
    var fixture = try Fixture.init();
    defer fixture.deinit();
    const first = file("first\n", false);
    const second = file("second\n", true);
    try testing.expectEqual(.applied, try fixture.do("slot", .{ .create = first }));
    try testing.expectEqual(.already_applied, try fixture.do("slot", .{ .create = first }));
    try testing.expectEqual(.applied, try fixture.do("slot", .{ .replace = .{ .before = first, .after = second } }));
    try testing.expectEqual(.already_applied, try fixture.do("slot", .{ .replace = .{ .before = first, .after = second } }));
    const mode = (try fixture.work.statFile(io, "slot", .{ .follow_symlinks = false })).permissions.toMode();
    try testing.expectEqual(@as(u32, 0o755), @as(u32, @intCast(mode & 0o777)));
    try Fixture.expectContents(fixture.work, "slot", "second\n");
    try testing.expectEqual(.applied, try fixture.do("slot", .{ .delete = second }));
    try testing.expectEqual(.already_applied, try fixture.do("slot", .{ .delete = second }));
    try testing.expectEqual(.applied, try fixture.do("slot", .{ .create_directory = @splat(10) }));
    try testing.expectEqual(.already_applied, try fixture.do("slot", .{ .create_directory = @splat(10) }));
    const raw_path = if (builtin.os.tag == .linux) "slot/raw\xff" else "slot/raw-námé";
    try testing.expectEqual(.applied, try fixture.do(raw_path, .{ .create = first }));
    try Fixture.expectContents(fixture.work, raw_path, "first\n");
    try testing.expectEqual(.applied, try fixture.do(raw_path, .{ .delete = first }));
    try testing.expectEqual(.applied, try fixture.do("slot", .{ .delete_directory = @splat(10) }));
    try testing.expectEqual(.already_applied, try fixture.do(raw_path, .{ .delete = first }));
}

test "checkout preserves conflicting leaves and nonempty directories and refuses symlink traversal" {
    if (comptime !native) return error.SkipZigTest;
    var fixture = try Fixture.init();
    defer fixture.deinit();
    try fixture.work.writeFile(io, .{ .sub_path = "occupied", .data = "outside" });
    const expect_old = file("expected", false);
    const target = file("planned", true);
    try testing.expectError(error.PreimageMismatch, fixture.do("occupied", .{ .create = target }));
    try testing.expectError(error.PreimageMismatch, fixture.do("occupied", .{ .replace = .{ .before = expect_old, .after = target } }));
    try testing.expectError(error.PreimageMismatch, fixture.do("occupied", .{ .delete = expect_old }));
    try Fixture.expectContents(fixture.work, "occupied", "outside");
    try fixture.work.createDir(io, "folder", Dir.Permissions.fromMode(0o700));
    try fixture.work.writeFile(io, .{ .sub_path = "folder/untracked", .data = "untracked" });
    try testing.expectError(error.PreimageMismatch, fixture.do("folder", .{ .delete_directory = @splat(1) }));
    try Fixture.expectContents(fixture.work, "folder/untracked", "untracked");
    try fixture.work.writeFile(io, .{ .sub_path = "folder/.jj", .data = "nested repository" });
    try testing.expectError(error.UnsafePath, fixture.do("folder/untracked", .{ .delete = file("untracked", false) }));
    try testing.expectEqual(.applied, try fixture.do("redirect", .{ .create = link("../stage") }));
    try testing.expectError(error.UnsafePath, fixture.do("redirect/outside", .{ .create = target }));
    try testing.expectEqual(.applied, try fixture.do("redirect", .{ .replace = .{ .before = link("../stage"), .after = target } }));
    try Fixture.expectContents(fixture.work, "redirect", "planned");
    try testing.expectError(error.FileNotFound, fixture.stage.statFile(io, "outside", .{}));
}

test "checkout refuses hard-linked leaves, reserved identities, and injected mount crossings" {
    if (comptime !native) return error.SkipZigTest;
    var fixture = try Fixture.init();
    defer fixture.deinit();
    const data = file("held", false);
    try testing.expectError(error.InvalidRepoPath, fixture.do("a/../held", .{ .create = data }));
    try testing.expectError(error.ReservedPathComponent, fixture.do(".JJ/held", .{ .create = data }));
    try fixture.work.writeFile(io, .{ .sub_path = "held", .data = "held" });
    try fixture.work.hardLink("held", fixture.work, "hard", io, .{});
    try testing.expectError(error.UnsafePath, fixture.do("hard", .{ .delete = data }));
    try fixture.work.hardLink("held", fixture.work, ".git", io, .{});
    try testing.expectError(error.ReservedPathComponent, fixture.do("held", .{ .delete = data }));
    try Fixture.expectContents(fixture.work, ".git", "held");
    const Foreign = struct {
        fn stat(_: ?*anyopaque, io_dep: Io, fd: Io.File.Handle, name: ?[]const u8) metadata.Error!metadata.Stat {
            var result = try (metadata.Reader{}).stat(null, io_dep, fd, name);
            if (name) |part| if (std.mem.eql(u8, part, "foreign")) {
                result.mount +%= 1;
            };
            return result;
        }
    };
    try fixture.work.createDir(io, "foreign", Dir.Permissions.fromMode(0o700));
    try testing.expectError(error.UnsafePath, apply.apply(allocator, io, fixture.work, action("foreign/child", .{ .create = data }), .{
        .staging = fixture.stage,
        .metadata = .{ .stat = Foreign.stat },
    }));
    try testing.expectError(error.FileNotFound, fixture.work.statFile(io, "foreign/child", .{}));
}

test "checkout resumes verified displaced material before accepting the visible target" {
    if (comptime !native) return error.SkipZigTest;
    var fixture = try Fixture.init();
    defer fixture.deinit();
    const before = file("before", false);
    const after = file("after", false);
    try fixture.work.writeFile(io, .{ .sub_path = "file", .data = "before" });
    try fixture.stage.writeFile(io, .{ .sub_path = "material", .data = "after" });
    try (apply.Rename{}).rename(null, io, fixture.stage, "material", fixture.work, "file", .exchange);
    try testing.expectEqual(.already_applied, try fixture.do("file", .{ .replace = .{ .before = before, .after = after } }));
    try testing.expectError(error.FileNotFound, fixture.stage.statFile(io, "material", .{}));
    try Fixture.expectContents(fixture.work, "file", "after");
    try (apply.Rename{}).rename(null, io, fixture.work, "file", fixture.stage, "material", .no_replace);
    try testing.expectEqual(.already_applied, try fixture.do("file", .{ .delete = after }));
    try testing.expectError(error.FileNotFound, fixture.stage.statFile(io, "material", .{}));
    try fixture.stage.writeFile(io, .{ .sub_path = "material", .data = "unrecognized" });
    try testing.expectError(error.RecoveryRequired, fixture.do("file", .{ .delete = after }));
    try testing.expectError(error.RecoveryRequired, fixture.do("missing/file", .{ .delete = after }));
    try Fixture.expectContents(fixture.stage, "material", "unrecognized");
}

test "checkout recreates a partial preparation and retains an unverified displaced replacement" {
    if (comptime !native) return error.SkipZigTest;
    var fixture = try Fixture.init();
    defer fixture.deinit();
    const old = file("old", false);
    const target = file("new replacement", false);
    try fixture.stage.writeFile(io, .{ .sub_path = "candidate", .data = "new re" });
    try testing.expectEqual(.applied, try fixture.do("file", .{ .create = target }));
    try testing.expectError(error.FileNotFound, fixture.stage.statFile(io, "candidate", .{}));
    try fixture.stage.writeFile(io, .{ .sub_path = "material", .data = "unknown preimage" });
    try testing.expectError(error.RecoveryRequired, fixture.do("file", .{ .replace = .{ .before = old, .after = target } }));
    try Fixture.expectContents(fixture.work, "file", "new replacement");
    try Fixture.expectContents(fixture.stage, "material", "unknown preimage");
}

test "checkout rolls an unexpected raced preimage back instead of discarding it" {
    if (comptime !native) return error.SkipZigTest;
    var fixture = try Fixture.init();
    defer fixture.deinit();
    const old = file("old", false);
    const target = file("new", false);
    try fixture.work.writeFile(io, .{ .sub_path = "file", .data = "old" });
    const Race = struct {
        triggered: bool = false,

        fn rename(context: ?*anyopaque, io_dep: Io, from: Dir, name: []const u8, to: Dir, dest: []const u8, kind: apply.RenameKind) apply.RenameError!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            if (kind == .exchange and !self.triggered) {
                to.writeFile(io_dep, .{ .sub_path = dest, .data = "raced writer" }) catch return error.RenameFailed;
                self.triggered = true;
            }
            return (apply.Rename{}).rename(null, io_dep, from, name, to, dest, kind);
        }
    };
    var race: Race = .{};
    try testing.expectError(error.ConcurrentCheckout, apply.apply(allocator, io, fixture.work, action("file", .{ .replace = .{ .before = old, .after = target } }), .{
        .staging = fixture.stage,
        .rename = .{ .context = &race, .rename = Race.rename },
    }));
    try testing.expect(race.triggered);
    try Fixture.expectContents(fixture.work, "file", "raced writer");
    try Fixture.expectContents(fixture.stage, "material", "new");
}

test "checkout keeps the displaced object and resumes after a directory sync failure" {
    if (comptime !native) return error.SkipZigTest;
    var fixture = try Fixture.init();
    defer fixture.deinit();
    const old = file("before", false);
    const target = file("after", false);
    try fixture.work.writeFile(io, .{ .sub_path = "file", .data = "before" });
    const Interrupt = struct {
        exchanged: bool = false,

        fn rename(ctx: ?*anyopaque, io_dep: Io, from: Dir, name: []const u8, to: Dir, dest: []const u8, kind: apply.RenameKind) apply.RenameError!void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            try (apply.Rename{}).rename(null, io_dep, from, name, to, dest, kind);
            self.exchanged = kind == .exchange;
        }

        fn sync(ctx: ?*anyopaque, io_dep: Io, dir: Dir) apply.Error!void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (self.exchanged) return error.InputOutput;
            return (apply.SyncDirectory{}).sync(null, io_dep, dir);
        }
    };
    var interrupted: Interrupt = .{};
    const operation: checkout.Operation = .{ .replace = .{ .before = old, .after = target } };
    try testing.expectError(error.RecoveryRequired, apply.apply(allocator, io, fixture.work, action("file", operation), .{
        .staging = fixture.stage,
        .rename = .{ .context = &interrupted, .rename = Interrupt.rename },
        .directory_sync = .{ .context = &interrupted, .sync = Interrupt.sync },
    }));
    try Fixture.expectContents(fixture.work, "file", "after");
    try Fixture.expectContents(fixture.stage, "material", "before");
    try testing.expectEqual(.already_applied, try fixture.do("file", operation));
    try testing.expectError(error.FileNotFound, fixture.stage.statFile(io, "material", .{}));
}

test "checkout restores a directory that gains untracked content during quarantine" {
    if (comptime !native) return error.SkipZigTest;
    var fixture = try Fixture.init();
    defer fixture.deinit();
    try fixture.work.createDir(io, "folder", Dir.Permissions.fromMode(0o700));
    const Race = struct {
        fn rename(_: ?*anyopaque, io_dep: Io, from: Dir, name: []const u8, to: Dir, dest: []const u8, kind: apply.RenameKind) apply.RenameError!void {
            if (std.mem.eql(u8, name, "folder")) {
                const dir = from.openDir(io_dep, name, .{ .follow_symlinks = false }) catch return error.RenameFailed;
                defer dir.close(io_dep);
                dir.writeFile(io_dep, .{ .sub_path = "untracked", .data = "keep" }) catch return error.RenameFailed;
            }
            return (apply.Rename{}).rename(null, io_dep, from, name, to, dest, kind);
        }
    };
    try testing.expectError(error.ConcurrentCheckout, apply.apply(allocator, io, fixture.work, action("folder", .{ .delete_directory = @splat(8) }), .{
        .staging = fixture.stage,
        .rename = .{ .rename = Race.rename },
    }));
    try Fixture.expectContents(fixture.work, "folder/untracked", "keep");
    try testing.expectError(error.FileNotFound, fixture.stage.statFile(io, "material", .{}));
}
