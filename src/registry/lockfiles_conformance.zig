//! Dependency measurement vectors from pinned Lockfiles.ts and Effect 4.1.1.
const std = @import("std");
const builtin = @import("builtin");
const crypto = @import("../crypto.zig");
const filesystem = @import("../platform_node/filesystem.zig");
const lockfiles = @import("lockfiles.zig");
const kernel = @import("../kernel.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;
const pnpm = "lockfileVersion: 9\n";
const npm = "{\"lockfileVersion\":3}\n";
const bun = "{\"lockfileVersion\":1}\n";
const binary = "\x00\xff\x80\r\n\x00";

fn requireNative() !void {
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
}

test "lockfiles measurement matches pinned Effect order and opaque bytes" {
    try requireNative();
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    const dir = scratch.dir;
    var reader: lockfiles.Reader = .{ .root = dir, .digest = .standard };
    try std.testing.expectEqualStrings("4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945", &try reader.measure(allocator, io));
    // This manager layout is outside the pinned measurement contract.
    try dir.symLink(io, "missing", "npm-shrinkwrap.json", .{});
    try dir.writeFile(io, .{ .sub_path = "deno.lock", .data = "ignored" });
    try dir.writeFile(io, .{ .sub_path = "bun.lockb", .data = binary });
    try std.testing.expectEqualStrings("5f4420d26ee8a45bc7d9066e9ffd298708b7a3d7f2453f7d854b40efd3a56522", &try lockfiles.Reader.measurePinned(&reader, allocator, io));
    try dir.writeFile(io, .{ .sub_path = "pnpm-lock.yaml", .data = pnpm });
    try std.testing.expectEqualStrings("97c07b12f97f62386df93a0c86447b41929062904194f1ada68a0ca7b8874e92", &try reader.measure(allocator, io));
    try dir.writeFile(io, .{ .sub_path = "bun.lock", .data = bun });
    try dir.writeFile(io, .{ .sub_path = "yarn.lock", .data = "" });
    try dir.writeFile(io, .{ .sub_path = "package-lock.json", .data = npm });
    try std.testing.expectEqualStrings("4ed0d3875438dabb870824128153567ec47dfd57d567348a5a0524bb1688f75b", &try reader.measure(allocator, io));
    try dir.writeFile(io, .{ .sub_path = "pnpm-lock.yaml", .data = pnpm ++ "# changed\n" });
    try std.testing.expectEqualStrings("134f574e2d2e8b39eb7c6a64986fcdd97a7fdd093f8fb6af8d306c00110c1e97", &try reader.measure(allocator, io));
    try dir.deleteFile(io, "pnpm-lock.yaml");
    try std.testing.expectEqualStrings("ddbac7b7edf0a0d540e1487b192d63a1095b5a6b251e5b2265c688fbeab04798", &try reader.measure(allocator, io));
}

test "lockfiles measurement remains pinned when the project path is replaced" {
    try requireNative();
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    const dir = scratch.dir;
    try dir.createDir(io, "project", .default_dir);
    const pinned = try dir.openDir(io, "project", .{ .follow_symlinks = false });
    defer pinned.close(io);
    try pinned.writeFile(io, .{ .sub_path = "bun.lockb", .data = binary });
    try dir.createDir(io, "other", .default_dir);
    try dir.writeFile(io, .{ .sub_path = "other/bun.lockb", .data = "different" });
    try dir.rename("project", dir, "retained", io);
    try dir.symLink(io, "other", "project", .{ .is_directory = true });
    const reader: lockfiles.Reader = .{ .root = pinned, .digest = .standard };
    try std.testing.expectEqualStrings("5f4420d26ee8a45bc7d9066e9ffd298708b7a3d7f2453f7d854b40efd3a56522", &try reader.measure(allocator, io));
}

test "lockfiles measurement refuses link aliases, nonregular inputs and overlong files" {
    try requireNative();
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    const dir = scratch.dir;
    var reader: lockfiles.Reader = .{ .root = dir, .digest = .standard, .options = .{ .max_file_bytes = 3 } };
    try dir.symLink(io, "missing", "package-lock.json", .{});
    try std.testing.expectError(error.UnsafeLockfile, reader.measure(allocator, io));
    try dir.deleteFile(io, "package-lock.json");
    try dir.writeFile(io, .{ .sub_path = "unselected", .data = "aaa" });
    try dir.hardLink("unselected", dir, "package-lock.json", io, .{});
    try std.testing.expectError(error.UnsafeLockfile, reader.measure(allocator, io));
    try dir.deleteFile(io, "package-lock.json");
    try dir.createDir(io, "package-lock.json", .default_dir);
    try std.testing.expectError(error.UnsafeLockfile, reader.measure(allocator, io));
    try dir.deleteDir(io, "package-lock.json");
    try dir.writeFile(io, .{ .sub_path = "package-lock.json", .data = "1234" });
    try std.testing.expectError(error.LockfileTooLarge, reader.measure(allocator, io));
    reader.options.max_file_bytes = 4;
    _ = try reader.measure(allocator, io);
}

test "lockfiles measurement refuses a named FIFO without opening it" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    const posix = std.os.linux;
    const result = posix.mknodat(scratch.dir.handle, "yarn.lock", posix.S.IFIFO | 0o600, 0);
    try std.testing.expectEqual(posix.E.SUCCESS, posix.errno(result));
    const reader: lockfiles.Reader = .{ .root = scratch.dir, .digest = .standard };
    try std.testing.expectError(error.UnsafeLockfile, reader.measure(allocator, io));
}

test "lockfiles measurement refuses replacement between stat and nonblocking open" {
    try requireNative();
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    const Fixture = struct {
        replaced: bool = false,

        fn open(context: ?*anyopaque, host_io: std.Io, dir: std.Io.Dir, name: []const u8, access: kernel.FileSystem.Access) filesystem.LeafOpener.OpenError!std.Io.File {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.Unsupported));
            if (!fixture.replaced) {
                dir.rename("replacement", dir, name, host_io) catch return error.Unsupported;
                fixture.replaced = true;
            }
            const native = filesystem.LeafOpener.native;
            return native.open(native.context, host_io, dir, name, access);
        }
    };
    try scratch.dir.writeFile(io, .{ .sub_path = "yarn.lock", .data = "the first inode" });
    try scratch.dir.writeFile(io, .{ .sub_path = "replacement", .data = "the other inode" });
    var fixture: Fixture = .{};
    const reader: lockfiles.Reader = .{ .root = scratch.dir, .digest = .standard, .options = .{ .leaf_opener = .{ .context = &fixture, .open = Fixture.open } } };
    try std.testing.expectError(error.LockfileChanged, reader.measure(allocator, io));
    try std.testing.expect(fixture.replaced);
}

test "lockfiles measurement refuses additions during a combined identity read" {
    try requireNative();
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    const Fixture = struct {
        dir: std.Io.Dir,
        added: bool = false,

        fn hash(context: ?*anyopaque, bytes: []const u8) error{DigestFailed}![32]u8 {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.DigestFailed));
            if (!fixture.added and std.mem.eql(u8, bytes, binary)) {
                fixture.dir.writeFile(io, .{ .sub_path = "pnpm-lock.yaml", .data = pnpm }) catch return error.DigestFailed;
                fixture.added = true;
            }
            return crypto.Digest.standard.hash(bytes);
        }
    };
    var fixture: Fixture = .{ .dir = scratch.dir };
    try scratch.dir.writeFile(io, .{ .sub_path = "bun.lockb", .data = binary });
    var digester = crypto.Digest.standard;
    digester.context = &fixture;
    digester.sha256_fn = Fixture.hash;
    const reader: lockfiles.Reader = .{ .root = scratch.dir, .digest = digester };
    try std.testing.expectError(error.LockfileChanged, reader.measure(allocator, io));
    try std.testing.expect(fixture.added);
    try std.testing.expectEqualStrings("97c07b12f97f62386df93a0c86447b41929062904194f1ada68a0ca7b8874e92", &try reader.measure(allocator, io));
}

test "lockfiles measurement preserves cancellation and digest failures" {
    try requireNative();
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    const Fixture = struct {
        fn cancel(_: ?*anyopaque, _: std.Io, _: std.Io.Dir, _: []const u8, _: kernel.FileSystem.Access) filesystem.LeafOpener.OpenError!std.Io.File {
            return error.Canceled;
        }
        fn fail(_: ?*anyopaque, _: []const u8) error{DigestFailed}![32]u8 {
            return error.DigestFailed;
        }
    };
    try scratch.dir.writeFile(io, .{ .sub_path = "bun.lockb", .data = binary });
    var reader: lockfiles.Reader = .{ .root = scratch.dir, .digest = .standard, .options = .{ .leaf_opener = .{ .context = null, .open = Fixture.cancel } } };
    try std.testing.expectError(error.Canceled, reader.measure(allocator, io));
    reader.options = .{};
    reader.digest.sha256_fn = Fixture.fail;
    try std.testing.expectError(error.DigestFailed, reader.measure(allocator, io));
}
