const std = @import("std");
const memory = @import("memory_fs.zig");
const testing = std.testing;
const allocator = testing.allocator;
const io = testing.io;

test "TestHost filesystem normalizes aliases, sorts recursive entries, and reports deterministic metadata" {
    var fs = try memory.MemoryFs.init(allocator, io, &.{
        .{ .path = "/deep/nest/f.txt", .bytes = "seed" },
        .{ .path = "/deep/nest/g.txt", .bytes = "more" },
        .{ .path = "/deep/nest.before", .bytes = "peer" },
        .{ .path = "/deep/\u{10000}", .bytes = "first" },
        .{ .path = "/deep/\u{e000}", .bytes = "second" },
    }, .{});
    defer fs.deinit();
    for ([_][]const u8{ "/deep/nest/f.txt", "deep/./nest/f.txt", "/deep/missing/../nest/f.txt", "//deep//nest//f.txt" }) |path| {
        const contents = try fs.readFile(allocator, path, 4);
        defer allocator.free(contents);
        try testing.expectEqualStrings("seed", contents);
    }
    const real = try fs.realPath(allocator, "deep/nest/./../");
    defer allocator.free(real);
    try testing.expectEqualStrings("/deep", real);
    var roots = try fs.readDirectory(allocator, "/", false);
    defer roots.deinit();
    try testing.expectEqual(@as(usize, 2), roots.names.len);
    try testing.expectEqualStrings("deep", roots.names[0]);
    try testing.expectEqualStrings("tmp", roots.names[1]);

    var nested = try fs.readDirectory(allocator, "/deep", true);
    defer nested.deinit();
    const expected: []const []const u8 = &.{ "nest", "nest/f.txt", "nest/g.txt", "nest.before", "\u{10000}", "\u{e000}" };
    try testing.expectEqual(expected.len, nested.names.len);
    for (expected, nested.names) |name, actual| try testing.expectEqualStrings(name, actual);
    try testing.expectError(error.BadResource, fs.readDirectory(allocator, "/deep/nest/f.txt", false));
    try testing.expectError(error.NotFound, fs.readFile(allocator, "/deep", 256));
    try testing.expectError(error.ResourceLimit, fs.readFile(allocator, "/deep/nest/f.txt", 3));
    try testing.expect(!try fs.exists("/absent"));
    const directory = try fs.stat("/deep");
    const file = try fs.stat("/deep/nest/f.txt");
    try testing.expectEqual(.directory, directory.kind);
    try testing.expectEqual(.file, file.kind);
    try testing.expectEqual(@as(usize, 4), file.size);
    try testing.expectEqual(@as(u16, 0o100644), file.mode);
    try testing.expectEqual(@as(u16, 0o040755), directory.mode);
    try testing.expectEqual(@as(i64, 0), file.mtime_ms);
    try testing.expect(!file.symbolic_link and !directory.symbolic_link);
}

test "TestHost filesystem mutation flags, missing parents, and retained read snapshots" {
    var fs = try memory.MemoryFs.init(allocator, io, &.{}, .{});
    defer fs.deinit();
    try testing.expectError(error.NotFound, fs.makeDirectory("/one/two", false));
    try testing.expectError(error.NotFound, fs.writeFile("/one/two.txt", "orphan", .truncate));
    try testing.expect(!try fs.exists("/one"));
    try fs.makeDirectory("one/two/", true);
    var input = [_]u8{ 'a', 'b', 'c' };
    const target = "/one/two/file";
    try fs.writeFile(target, &input, try .parse("wx+"));
    input[0] = 'Z';
    try fs.writeFile(target, "def", try .parse("a"));
    try testing.expectError(error.AlreadyExists, fs.writeFile(target, "generation", try .parse("ax")));
    try testing.expectError(error.BadArgument, memory.WriteFlag.parse("rw"));
    try testing.expectError(error.BadArgument, memory.WriteFlag.parse("wx++"));
    try testing.expectError(error.DirectoryNotEmpty, fs.remove("/one", .{}));

    const Reader = struct {
        fs: *memory.MemoryFs,
        count: usize = 0,
        output: [4]u8 = undefined,
        fn receive(context: ?*anyopaque, _: std.Io, bytes: []const u8) !void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            try testing.expectEqual(@as(usize, 2), bytes.len);
            @memcpy(self.output[self.count..][0..2], bytes);
            self.count += 2;
            try self.fs.writeFile(target, "new view", .truncate);
        }
    };
    var reader: Reader = .{ .fs = &fs };
    const sink: memory.ChunkSink = .{ .context = &reader, .write = Reader.receive };
    try fs.stream(target, .{ .offset = 1, .bytes_to_read = 4, .chunk_size = 2 }, sink);
    try testing.expectEqualStrings("bcde", &reader.output);
    const written = try fs.readFile(allocator, target, 8);
    defer allocator.free(written);
    try testing.expectEqualStrings("new view", written);
    written[0] = 'N';
    const unchanged = try fs.readFile(allocator, target, 8);
    defer allocator.free(unchanged);
    try testing.expectEqualStrings("new view", unchanged);
    try fs.stream(target, .{ .offset = 90 }, sink);
    try testing.expectEqual(@as(usize, 4), reader.count);
    try testing.expectError(error.NotFound, fs.stream("/one", .{}, sink));
    try testing.expectError(error.BadArgument, fs.stream(target, .{ .chunk_size = 0 }, sink));
    try fs.remove("/one", .{ .recursive = true });
    try testing.expect(!try fs.exists(target));
    try fs.remove(target, .{ .force = true });
    try testing.expectError(error.DirectoryNotEmpty, fs.remove("/", .{}));
    try fs.remove("/", .{ .recursive = true });
    try testing.expect(!try fs.exists("/"));
    try testing.expect(!try fs.exists("/tmp"));
}

test "TestHost filesystem bounds publish no partial mkdir or append" {
    var fs = try memory.MemoryFs.init(allocator, io, &.{
        .{ .path = "/tmp/a", .bytes = "abcd" },
    }, .{ .max_entries = 4, .max_file_bytes = 10, .max_total_file_bytes = 6 });
    defer fs.deinit();
    try testing.expectError(error.ResourceLimit, fs.makeDirectory("/one/two", true));
    try testing.expect(!try fs.exists("/one"));
    try fs.makeDirectory("/one", true);
    try testing.expectError(error.ResourceLimit, fs.writeFile("/tmp/a", "efg", .append));
    const bytes = try fs.readFile(allocator, "/tmp/a", 4);
    defer allocator.free(bytes);
    try testing.expectEqualStrings("abcd", bytes);
    fs.close();
    try testing.expectError(error.FileSystemClosed, fs.exists("/tmp/a"));
}

test "TestHost memory filesystem cleans staged allocations on injected failures" {
    try testing.checkAllAllocationFailures(allocator, struct {
        fn exercise(owner: std.mem.Allocator) !void {
            var fs = try memory.MemoryFs.init(owner, io, &.{
                .{ .path = "/deep/nest/f.txt", .bytes = "seed" },
            }, .{});
            defer fs.deinit();
            try fs.makeDirectory("/x/y/z", true);
            try fs.writeFile("/x/y/z/new.txt", "fresh", .create_exclusive);
            try fs.writeFile("/deep/nest/f.txt", "more", .append);
            var listing = try fs.readDirectory(owner, "/", true);
            defer listing.deinit();
            try testing.expectEqualStrings("deep", listing.names[0]);
        }
    }.exercise, .{});
}
