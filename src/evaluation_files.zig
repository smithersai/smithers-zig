//! File-backed eval artifact paths and exclusive publication.
const std = @import("std");
const artifacts = @import("evaluation_artifact.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const state_path = [_][]const u8{ ".flows", "evals", "runs" };
const staged_name = "artifact";

pub const UsageError = error{InvalidRunId};
pub const Refusal = enum { eval_run_invalid, eval_run_not_found, eval_baseline_not_found };
pub const ArtifactFiles = struct {
    project: Dir,

    pub fn prepare(files: ArtifactFiles, io: Io) !Directory {
        return .{ .dir = try openRunDirectory(files.project, io, true) };
    }
};

/// The caller owns the returned project-relative filename.
pub fn runPath(allocator: Allocator, root: []const u8, id: []const u8) (Allocator.Error || UsageError)![]u8 {
    if (!validId(id)) return error.InvalidRunId;
    const leaf = try filename(allocator, id);
    defer allocator.free(leaf);
    return std.fs.path.join(allocator, &.{ root, state_path[0], state_path[1], state_path[2], leaf });
}

/// The portable naming follows encodeURIComponent and does not admit a slash.
pub fn defaultBaselinePath(allocator: Allocator, root: []const u8, suite: []const u8) (Allocator.Error || error{InvalidSuiteName})![]u8 {
    if (!std.unicode.utf8ValidateSlice(suite)) return error.InvalidSuiteName;
    const digits = "0123456789ABCDEF";
    var name: std.ArrayList(u8) = .empty;
    defer name.deinit(allocator);
    for (suite) |byte| {
        if (std.ascii.isAlphanumeric(byte) or std.mem.indexOfScalar(u8, "-_.!~*'()", byte) != null) {
            try name.append(allocator, byte);
        } else {
            try name.appendSlice(allocator, &.{ '%', digits[byte >> 4], digits[byte & 0x0f] });
        }
    }
    try name.appendSlice(allocator, ".baseline.json");
    return std.fs.path.join(allocator, &.{ root, "evals", name.items });
}

fn validId(id: []const u8) bool {
    if (id.len == 0 or !std.ascii.isAlphanumeric(id[0])) return false;
    for (id[1..]) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and byte != '.' and byte != '_' and byte != '-') return false;
    }
    return true;
}

fn filename(allocator: Allocator, id: []const u8) Allocator.Error![]u8 {
    return std.fmt.allocPrint(allocator, "{s}.json", .{id});
}

/// A Files port prepares its directory, reserves an exclusive handle, and
/// supplies publication and cleanup operations on the owned temporary name.
pub fn publishJson(allocator: Allocator, io: Io, files: anytype, id: []const u8, source: []const u8, overwrite: bool) !void {
    if (!validId(id)) return error.InvalidRunId;
    const leaf = try filename(allocator, id);
    defer allocator.free(leaf);
    try publish(allocator, io, files, leaf, source, overwrite);
}

/// Output paths are chosen by the operator. Stage the file in its destination directory.
pub fn publishPath(allocator: Allocator, io: Io, root: Dir, path: []const u8, source: []const u8, overwrite: bool) !void {
    const leaf = std.fs.path.basename(path);
    if (!validLeaf(leaf) or std.fs.path.isSep(path[path.len - 1])) return error.InvalidOutputPath;
    const parent = std.fs.path.dirname(path) orelse ".";
    const files: ExplicitFiles = .{ .root = root, .parent = parent };
    try publish(allocator, io, files, leaf, source, overwrite);
}

fn validLeaf(leaf: []const u8) bool {
    return leaf.len > 0 and !std.mem.eql(u8, leaf, ".") and !std.mem.eql(u8, leaf, "..") and
        std.mem.indexOfScalar(u8, leaf, 0) == null;
}

const ExplicitFiles = struct {
    root: Dir,
    parent: []const u8,

    fn prepare(files: ExplicitFiles, io: Io) !Directory {
        const dir = try files.root.createDirPathOpen(io, files.parent, .{
            .permissions = .fromMode(0o700),
            .open_options = .{ .follow_symlinks = false, .iterate = true },
        });
        errdefer dir.close(io);
        return .{ .dir = dir };
    }
};

fn publish(allocator: Allocator, io: Io, files: anytype, leaf: []const u8, source: []const u8, overwrite: bool) !void {
    if (source.len > artifacts.max_bytes) return error.InvalidEvaluationArtifact;
    try io.checkCancel();
    const protection = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(protection);

    var directory = try files.prepare(io);
    defer directory.close(io);
    const nonce = try directory.temporaryId(io);
    const temporary = try std.fmt.allocPrint(allocator, "{s}.{s}.tmp", .{ leaf, std.fmt.bytesToHex(nonce, .lower) });
    defer allocator.free(temporary);
    const handle = try directory.openExclusive(io, temporary);
    const result = complete(io, protection, &directory, handle, source, temporary, leaf, overwrite);
    directory.remove(io, temporary) catch |err| {
        if (@as(anyerror, err) != error.FileNotFound) return err;
    };
    return result;
}

fn complete(io: Io, protection: Io.CancelProtection, directory: anytype, handle: anytype, source: []const u8, temporary: []const u8, leaf: []const u8, overwrite: bool) !void {
    const written = handle.write(io, source);
    try handle.close(io);
    try written;
    try checkCancel(io, protection);
    try directory.publish(io, temporary, leaf, overwrite);
}

fn checkCancel(io: Io, protection: Io.CancelProtection) Io.Cancelable!void {
    _ = io.swapCancelProtection(protection);
    defer _ = io.swapCancelProtection(.blocked);
    try io.checkCancel();
}

const Directory = struct {
    dir: Dir,
    staging: ?Dir = null,
    staging_inode: Io.File.INode = undefined,
    file_inode: ?Io.File.INode = null,
    owns_file: bool = false,

    fn close(directory: *Directory, io: Io) void {
        if (directory.staging) |stage| stage.close(io);
        directory.dir.close(io);
    }

    fn temporaryId(_: *Directory, io: Io) ![16]u8 {
        var bytes: [16]u8 = undefined;
        try io.randomSecure(&bytes);
        return bytes;
    }

    fn openExclusive(directory: *Directory, io: Io, name: []const u8) !Handle {
        // The source of the atomic operation stays private even when the
        // destination directory is a shared project folder.
        try directory.dir.createDir(io, name, .fromMode(0o700));
        const stage = try directory.dir.openDir(io, name, .{ .follow_symlinks = false, .iterate = true });
        directory.staging = stage;
        const identity = try stage.stat(io);
        directory.staging_inode = identity.inode;
        if (identity.permissions.toMode() & 0o077 != 0) return error.ArtifactPathChanged;
        errdefer directory.remove(io, name) catch |err| std.log.warn("evaluation staging cleanup failed {t}", .{err});
        const file = try stage.createFile(io, staged_name, .{ .exclusive = true, .permissions = .fromMode(0o600) });
        errdefer file.close(io);
        directory.owns_file = true;
        const stat = try file.stat(io);
        directory.file_inode = stat.inode;
        return .{ .file = file };
    }

    fn publish(directory: *Directory, io: Io, _: []const u8, name: []const u8, overwrite: bool) !void {
        const stage = directory.staging orelse return error.ArtifactPathChanged;
        const dir = directory.dir;
        const stat = try stage.statFile(io, staged_name, .{ .follow_symlinks = false });
        if (stat.kind != .file or stat.inode != directory.file_inode) return error.ArtifactPathChanged;
        if (overwrite) {
            try stage.rename(staged_name, dir, name, io);
        } else {
            try stage.hardLink(staged_name, dir, name, io, .{});
        }
        const handle: Io.File = .{ .handle = dir.handle, .flags = .{ .nonblocking = false } };
        handle.sync(io) catch |err| {
            std.log.warn("evaluation publication directory sync failed {t}", .{err});
            return error.PublicationUncertain;
        };
    }

    fn remove(directory: *Directory, io: Io, name: []const u8) !void {
        const stage = directory.staging orelse return error.ArtifactPathChanged;
        if (directory.owns_file) {
            const file = stage.statFile(io, staged_name, .{ .follow_symlinks = false }) catch |err| switch (err) {
                error.FileNotFound => null,
                else => return err,
            };
            if (file) |identity| {
                if (identity.kind != .file or (directory.file_inode != null and identity.inode != directory.file_inode.?))
                    return error.ArtifactPathChanged;
                try stage.deleteFile(io, staged_name);
            }
        }
        const stat = try directory.dir.statFile(io, name, .{ .follow_symlinks = false });
        if (stat.kind != .directory or stat.inode != directory.staging_inode) return error.ArtifactPathChanged;
        try directory.dir.deleteDir(io, name);
    }
};

const Handle = struct {
    file: Io.File,

    fn write(handle: Handle, io: Io, source: []const u8) !void {
        var buffer: [4096]u8 = undefined;
        var writer = handle.file.writerStreaming(io, &buffer);
        try writer.interface.writeAll(source);
        try writer.interface.flush();
        try handle.file.sync(io);
    }

    fn close(handle: Handle, io: Io) !void {
        handle.file.close(io);
    }
};

fn openRunDirectory(root: Dir, io: Io, create: bool) !Dir {
    var current = root;
    var owns = false;
    errdefer if (owns) current.close(io);
    for (state_path) |part| {
        if (create) current.createDir(io, part, .fromMode(0o700)) catch |err| switch (err) {
            error.PathAlreadyExists => {},
            else => return err,
        };
        const next = try current.openDir(io, part, .{ .follow_symlinks = false, .iterate = true });
        if (owns) current.close(io);
        current = next;
        owns = true;
    }
    return current;
}

pub const ReadRun = union(enum) { ok: artifacts.Saved, refused: Refusal };

/// Read a canonical saved run from a project directory. The result preserves
/// both an absent artifact and an invalid envelope as distinct CLI refusals.
pub fn readRunId(allocator: Allocator, io: Io, root: Dir, id: []const u8) !ReadRun {
    if (!validId(id)) return error.InvalidRunId;
    const leaf = try filename(allocator, id);
    defer allocator.free(leaf);
    const directory = openRunDirectory(root, io, false) catch |err| switch (err) {
        error.FileNotFound => return .{ .refused = .eval_run_not_found },
        else => return err,
    };
    defer directory.close(io);
    return readRunFile(allocator, io, directory, leaf);
}

/// Prefer the canonical run identity, then accept the source filename shorthand.
pub fn readRun(allocator: Allocator, io: Io, root: Dir, selector: []const u8) !ReadRun {
    const json_name = std.mem.endsWith(u8, selector, ".json");
    if (std.fs.path.isAbsolute(selector) or std.mem.indexOfScalar(u8, selector, '/') != null or (json_name and !validId(selector)))
        return readRunFile(allocator, io, root, selector);
    const preferred = try readRunId(allocator, io, root, selector);
    if (preferred == .refused and preferred.refused == .eval_run_not_found and json_name)
        return readRunFile(allocator, io, root, selector);
    return preferred;
}

fn readRunFile(allocator: Allocator, io: Io, directory: Dir, path: []const u8) !ReadRun {
    const source = readSource(allocator, io, directory, path, artifacts.max_bytes) catch |err| switch (err) {
        error.FileNotFound => return .{ .refused = .eval_run_not_found },
        error.InvalidEvaluationArtifact => return .{ .refused = .eval_run_invalid },
        else => return err,
    };
    defer allocator.free(source);
    return .{ .ok = artifacts.read(allocator, source) catch |err| switch (err) {
        error.InvalidEvaluationArtifact => return .{ .refused = .eval_run_invalid },
        error.OutOfMemory => return error.OutOfMemory,
    } };
}

/// Reads a bounded regular file without following a final symlink.
pub fn readSource(allocator: Allocator, io: Io, directory: Dir, path: []const u8, max_bytes: usize) ![]u8 {
    if (path.len == 0 or std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidEvaluationArtifact;
    const initial = try directory.statFile(io, path, .{ .follow_symlinks = false });
    if (initial.kind != .file or initial.size > max_bytes) return error.InvalidEvaluationArtifact;
    const file = try directory.openFile(io, path, .{ .follow_symlinks = false, .allow_directory = false });
    defer file.close(io);
    const stat = try file.stat(io);
    if (stat.kind != .file or stat.inode != initial.inode or stat.size > max_bytes) return error.InvalidEvaluationArtifact;
    var buffer: [4096]u8 = undefined;
    var reader = file.readerStreaming(io, &buffer);
    return reader.interface.allocRemaining(allocator, .limited(max_bytes +| 1)) catch |err| switch (err) {
        error.StreamTooLong => return error.InvalidEvaluationArtifact,
        else => return err,
    };
}

test "evaluation files use contained names and atomically publish on disk" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const path = try runPath(allocator, "/project", "current.json");
    defer allocator.free(path);
    try std.testing.expectEqualStrings("/project/.flows/evals/runs/current.json.json", path);
    const baseline = try defaultBaselinePath(allocator, "/project", "suite/a b日本");
    defer allocator.free(baseline);
    try std.testing.expectEqualStrings("/project/evals/suite%2Fa%20b%E6%97%A5%E6%9C%AC.baseline.json", baseline);
    for ([_][]const u8{ "", ".", "..", "../run", "_hidden", "/root", "a\\side", "a:b", "a\x00b" }) |id|
        try std.testing.expectError(error.InvalidRunId, runPath(allocator, "/project", id));

    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const project: ArtifactFiles = .{ .project = temp.dir };
    const initial = "{\"version\":1,\"runId\":\"current.json\",\"suite\":\"first\",\"cases\":[],\"observations\":[]}";
    const replacement = "{\"version\":1,\"runId\":\"current.json\",\"suite\":\"second\",\"cases\":[],\"observations\":[]}";
    try std.testing.expectEqual(.eval_run_not_found, (try readRunId(allocator, io, temp.dir, "current.json")).refused);
    try publishJson(allocator, io, project, "current.json", initial, false);
    try std.testing.expectError(error.PathAlreadyExists, publishJson(allocator, io, project, "current.json", replacement, false));
    var first = (try readRunId(allocator, io, temp.dir, "current.json")).ok;
    defer first.deinit();
    try std.testing.expectEqualStrings("first", first.artifact.suite);
    try publishJson(allocator, io, project, "current.json", replacement, true);
    var second = (try readRunId(allocator, io, temp.dir, "current.json")).ok;
    defer second.deinit();
    try std.testing.expectEqualStrings("second", second.artifact.suite);
    const dir = try openRunDirectory(temp.dir, io, false);
    defer dir.close(io);
    const result = try dir.statFile(io, "current.json.json", .{ .follow_symlinks = false });
    try std.testing.expectEqual(@as(u32, 0o600), result.permissions.toMode() & 0o777);
    var entries = dir.iterate();
    try std.testing.expectEqualStrings("current.json.json", (try entries.next(io)).?.name);
    try std.testing.expectEqual(@as(?Dir.Entry, null), try entries.next(io));
    try publishJson(allocator, io, project, "bad", "{", false);
    try std.testing.expectEqual(.eval_run_invalid, (try readRunId(allocator, io, temp.dir, "bad")).refused);
}

test "evaluation files close owned handles and clean only exclusive names" {
    const Fixtures = struct {
        stages: [7]Stage = undefined,
        count: usize = 0,
        collide: bool = false,
        write_error: bool = false,
        close_error: bool = false,
        remove_error: bool = false,
        cancel_during_write: bool = false,
        pending_cancel: bool = false,
        protection: Io.CancelProtection = .unblocked,

        const Fixture = @This();
        const Stage = enum { prepare, open, write, close, publish, remove, end };

        fn cancellation(context: ?*anyopaque) Io.Cancelable!void {
            const fixture: *Fixture = @ptrCast(@alignCast(context.?));
            if (fixture.pending_cancel and fixture.protection == .unblocked) return error.Canceled;
        }

        fn swap(context: ?*anyopaque, protection: Io.CancelProtection) Io.CancelProtection {
            const fixture: *Fixture = @ptrCast(@alignCast(context.?));
            const previous = fixture.protection;
            fixture.protection = protection;
            return previous;
        }

        fn note(fixture: *@This(), stage: Stage) void {
            fixture.stages[fixture.count] = stage;
            fixture.count += 1;
        }

        fn prepare(fixture: *@This(), _: Io) !DirFixture {
            fixture.note(.prepare);
            return .{ .fixture = fixture };
        }

        const DirFixture = struct {
            fixture: *Fixture,

            fn temporaryId(_: *@This(), _: Io) ![16]u8 {
                return @splat(2);
            }

            fn close(dir: *@This(), _: Io) void {
                dir.fixture.note(.end);
            }

            fn openExclusive(dir: *@This(), _: Io, leaf: []const u8) !Open {
                dir.fixture.note(.open);
                if (dir.fixture.collide) return error.FileAlreadyExists;
                if (!std.mem.eql(u8, leaf, "case.json.02020202020202020202020202020202.tmp")) return error.WrongTemporaryName;
                return .{ .fixture = dir.fixture };
            }

            fn publish(dir: *@This(), _: Io, _: []const u8, _: []const u8, _: bool) !void {
                dir.fixture.note(.publish);
            }

            fn remove(dir: *@This(), _: Io, _: []const u8) !void {
                dir.fixture.note(.remove);
                if (dir.fixture.remove_error) return error.DiskFault;
            }
        };

        const Open = struct {
            fixture: *Fixture,

            fn write(handle: @This(), _: Io, _: []const u8) !void {
                handle.fixture.note(.write);
                if (handle.fixture.cancel_during_write) handle.fixture.pending_cancel = true;
                if (handle.fixture.write_error) return error.WriteFailed;
            }

            fn close(handle: @This(), _: Io) !void {
                handle.fixture.note(.close);
                if (handle.fixture.close_error) return error.CloseFailed;
            }
        };
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixtures = .{ .collide = true };
    try std.testing.expectError(error.FileAlreadyExists, publishJson(allocator, io, &fixture, "case", "{}", false));
    try std.testing.expectEqualSlices(Fixtures.Stage, &.{ .prepare, .open, .end }, fixture.stages[0..fixture.count]);
    fixture = .{ .write_error = true, .close_error = true };
    try std.testing.expectError(error.CloseFailed, publishJson(allocator, io, &fixture, "case", "{}", false));
    try std.testing.expectEqualSlices(Fixtures.Stage, &.{ .prepare, .open, .write, .close, .remove, .end }, fixture.stages[0..fixture.count]);
    fixture = .{ .write_error = true, .remove_error = true };
    try std.testing.expectError(error.DiskFault, publishJson(allocator, io, &fixture, "case", "{}", false));
    try std.testing.expectEqualSlices(Fixtures.Stage, &.{ .prepare, .open, .write, .close, .remove, .end }, fixture.stages[0..fixture.count]);
    fixture = .{};
    try publishJson(allocator, io, &fixture, "case", "{}", false);
    try std.testing.expectEqualSlices(Fixtures.Stage, &.{ .prepare, .open, .write, .close, .publish, .remove, .end }, fixture.stages[0..fixture.count]);
    fixture = .{ .cancel_during_write = true };
    var overrides = io.vtable.*;
    overrides.checkCancel = Fixtures.cancellation;
    overrides.swapCancelProtection = Fixtures.swap;
    const cancelable: Io = .{ .userdata = &fixture, .vtable = &overrides };
    try std.testing.expectError(error.Canceled, publishJson(allocator, cancelable, &fixture, "case", "{}", false));
    try std.testing.expectEqual(.unblocked, fixture.protection);
    try std.testing.expectEqualSlices(Fixtures.Stage, &.{ .prepare, .open, .write, .close, .remove, .end }, fixture.stages[0..fixture.count]);
}

/// An occupied ID is refused even if the existing run cannot be decoded.
pub fn runExists(allocator: Allocator, io: Io, root: Dir, id: []const u8) !bool {
    if (!validId(id)) return error.InvalidRunId;
    const dir = openRunDirectory(root, io, false) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => return err,
    };
    defer dir.close(io);
    const leaf = try filename(allocator, id);
    defer allocator.free(leaf);
    _ = dir.statFile(io, leaf, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => return err,
    };
    return true;
}
