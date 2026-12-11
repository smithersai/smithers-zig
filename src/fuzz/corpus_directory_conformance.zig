const std = @import("std");
const directory = @import("corpus_directory.zig");
const corpus = @import("corpus.zig");
const campaign = @import("campaign.zig");
const runner = @import("case_runner.zig");
const tape = @import("tape.zig");
const testing = std.testing;
const allocator = testing.allocator;
const io = testing.io;

const target = "Parse: draft 🚦 / staged";
const stem = "Parse-draft-staged-79af91789681d36b";
const legacy =
    "effect-fuzz 1\nkind failure\nrevision one\nsize 12\nbias 3\nnull-prototype true\n" ++
    "key 42\ntape CQAAAAAAAAAhAAAA\nschedule-key 91\nschedule AQAAAAIAAAA\nsignature ReturnedFalse\npath \n";
const input =
    "effect-fuzz 2\nkind input\nrevision \"one\"\nsize 12\nbias 3\nnull-prototype true\n" ++
    "key 42\ntape CQAAAAAAAAAhAAAA\nschedule-key 91\nschedule AQAAAAIAAAA\npath \n";

test "Vitest corpus directory names and repository layout match pinned Node fixtures" {
    const named = try directory.segment(.standard, target);
    try testing.expectEqualStrings(stem, named.slice());
    const blank = try directory.segment(.standard, "");
    try testing.expectEqualStrings("-e3b0c44298fc1c14", blank.slice());
    const unusual = try directory.segment(.standard, "..");
    try testing.expect(std.mem.startsWith(u8, unusual.slice(), "..-"));
    const long_name: [75]u8 = @splat('X');
    const truncated = try directory.segment(.standard, &long_name);
    try testing.expectEqual(@as(usize, 81), truncated.slice().len);
    try testing.expectEqualStrings(long_name[0..64], truncated.slice()[0..64]);

    var paths = try directory.layout(allocator, "packages/tests/portable.case.test.ts");
    defer paths.deinit();
    try testing.expectEqualStrings("packages/tests/__fuzz__/portable.case.test.ts", paths.failures);
    try testing.expectEqualStrings("node_modules/.cache/effect-fuzz/packages/tests/portable.case.test.ts", paths.inputs);
    try testing.expectError(error.InvalidCorpusPath, directory.layout(allocator, "../other.test.ts"));
    try testing.expectError(error.InvalidCorpusPath, directory.layout(allocator, "/tmp/other.test.ts"));
    try testing.expectError(error.InvalidCorpusPath, directory.layout(allocator, "nested//other.test.ts"));
}

test "Vitest corpus loads Node-shaped v1 and v2 files and omits partial temporary files" {
    var scratch = testing.tmpDir(.{});
    defer scratch.cleanup();
    try scratch.dir.createDirPath(io, "inputs/" ++ stem);
    try scratch.dir.createDirPath(io, "failures/" ++ stem);
    const failures = try scratch.dir.openDir(io, "failures", .{});
    defer failures.close(io);
    const inputs = try scratch.dir.openDir(io, "inputs", .{});
    defer inputs.close(io);
    const store: directory.Store = .{ .failures = failures, .inputs = inputs, .digest = .standard };
    try failures.writeFile(io, .{ .sub_path = stem ++ "/legacy-case", .data = legacy });
    for ([_][]const u8{ "interrupted.tmp", "\u{e000}", "\u{10000}", "0000000000000000" }) |key| {
        const name = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ stem, key });
        defer allocator.free(name);
        try inputs.writeFile(io, .{ .sub_path = name, .data = if (std.mem.endsWith(u8, key, ".tmp")) "partial" else input });
    }
    const port = store.service();
    var snap = try port.load(allocator, io, target);
    defer snap.deinit();
    const keys = [_][]const u8{ "legacy-case", "0000000000000000", "\u{10000}", "\u{e000}" };
    try testing.expectEqual(keys.len, snap.entries.len);
    try testing.expectEqual(@as(?u64, null), snap.revision);
    try testing.expectEqual(.Failure, snap.entries[0].kind);
    for (keys, snap.entries, 0..) |key, row, index| {
        try testing.expectEqualStrings(key, row.key);
        try testing.expectEqualStrings(if (index == 0) legacy else input, row.text);
    }
    var decoded = try corpus.decode(allocator, snap.entries[0].text, .{});
    defer decoded.deinit();
    try testing.expectEqualSlices(u32, &.{ 9, 0, 33 }, decoded.entry.case.generation.words);
    var unused = try port.load(allocator, io, "another target");
    defer unused.deinit();
    try testing.expectEqual(@as(usize, 0), unused.entries.len);
    const other = try directory.segment(.standard, "another target");
    try testing.expectError(error.FileNotFound, failures.statFile(io, other.slice(), .{}));
    try testing.expectError(error.FileNotFound, inputs.statFile(io, other.slice(), .{}));
}

test "Vitest corpus campaign resumes a manually named fixture with no publication" {
    var scratch = testing.tmpDir(.{});
    defer scratch.cleanup();
    try scratch.dir.createDirPath(io, "inputs");
    try scratch.dir.createDirPath(io, "failures/" ++ stem);
    const failures = try scratch.dir.openDir(io, "failures", .{});
    defer failures.close(io);
    const inputs = try scratch.dir.openDir(io, "inputs", .{});
    defer inputs.close(io);
    try failures.writeFile(io, .{ .sub_path = stem ++ "/legacy-case", .data = legacy });
    const store: directory.Store = .{ .failures = failures, .inputs = inputs, .digest = .standard };
    const Case = struct {
        fn generate(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, state: *runner.Generation) !?u32 {
            return try state.random.next();
        }

        fn evaluate(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, word: u32, _: *tape.Cursor) !runner.Outcome {
            return if (word == 9) .returned_false else .passed;
        }
    };
    const declaration: campaign.Target(u32) = .{
        .id = target,
        .revision = "one",
        .case = .{ .generate = Case.generate, .property = Case.evaluate },
    };
    const before = try failures.statFile(io, stem ++ "/legacy-case", .{});
    var report = try campaign.runTargetWithStore(u32, allocator, io, declaration, store.service(), .{
        .seed = .{ .number = 2 },
        .executions = 0,
    });
    defer report.deinit();
    try testing.expectEqual(.Falsified, report.status);
    try testing.expectEqual(@as(usize, 1), report.stats.regressions);
    try testing.expectEqual(@as(u64, 0), report.stats.executions);
    try testing.expectEqualStrings("ReturnedFalse", report.findings[0].signature);
    try testing.expectEqual(@as(?[16]u8, null), report.findings[0].store_key);
    try testing.expect(report.findings[0].replay != null);
    const after = try failures.statFile(io, stem ++ "/legacy-case", .{});
    try testing.expectEqual(before.inode, after.inode);
    try testing.expectEqual(before.mtime, after.mtime);
    try testing.expectError(error.FileNotFound, inputs.statFile(io, stem, .{}));
}

test "Vitest corpus publication retries a foreign staging name and replaces one leaf" {
    var scratch = testing.tmpDir(.{});
    defer scratch.cleanup();
    try scratch.dir.createDirPath(io, "failures");
    try scratch.dir.createDirPath(io, "inputs/" ++ stem);
    const failures = try scratch.dir.openDir(io, "failures", .{});
    defer failures.close(io);
    const inputs = try scratch.dir.openDir(io, "inputs", .{});
    defer inputs.close(io);
    const foreign = stem ++ "/.smthrs-00000000000000000000000000000000.tmp";
    try inputs.writeFile(io, .{ .sub_path = foreign, .data = "foreign incomplete file" });
    const Nonce = struct {
        next: u8 = 0,
        fn fill(context: ?*anyopaque, _: std.Io, buffer: *[16]u8) directory.Error!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            @memset(buffer, self.next);
            self.next += 1;
        }
    };
    var nonce: Nonce = .{};
    const store: directory.Store = .{
        .failures = failures,
        .inputs = inputs,
        .digest = .standard,
        .limits = .{ .max_entries = 1 },
        .operations = .{ .context = &nonce, .nonce = Nonce.fill },
    };
    try store.save(allocator, io, target, .{ .kind = .Input, .key = "one", .text = input });
    try testing.expectEqual(@as(u8, 2), nonce.next);
    const remaining = try inputs.readFileAlloc(io, foreign, allocator, .limited(32));
    defer allocator.free(remaining);
    try testing.expectEqualStrings("foreign incomplete file", remaining);
    try store.save(allocator, io, target, .{ .kind = .Input, .key = "one", .text = "replacement" });
    try testing.expectError(error.CorpusLimit, store.save(allocator, io, target, .{ .kind = .Failure, .key = "two", .text = legacy }));
    try testing.expectError(error.InvalidCorpusPath, store.save(allocator, io, target, .{ .kind = .Input, .key = "../wrong", .text = input }));
    try testing.expectError(error.InvalidCorpusPath, store.save(allocator, io, target, .{ .kind = .Input, .key = "hidden.tmp", .text = input }));
    var visible = try store.load(allocator, io, target);
    defer visible.deinit();
    try testing.expectEqual(@as(usize, 1), visible.entries.len);
    try testing.expectEqualStrings("replacement", visible.entries[0].text);
}

test "Vitest corpus notices uncertain durability after a completed rename" {
    var scratch = testing.tmpDir(.{});
    defer scratch.cleanup();
    try scratch.dir.createDirPath(io, "failures");
    try scratch.dir.createDirPath(io, "inputs");
    const failures = try scratch.dir.openDir(io, "failures", .{});
    defer failures.close(io);
    const inputs = try scratch.dir.openDir(io, "inputs", .{});
    defer inputs.close(io);
    const Sync = struct {
        fn fail(_: ?*anyopaque, _: std.Io, _: std.Io.Dir) directory.Error!void {
            return error.CorpusIo;
        }
    };
    const store: directory.Store = .{
        .failures = failures,
        .inputs = inputs,
        .digest = .standard,
        .operations = .{ .sync = Sync.fail },
    };
    try testing.expectError(error.CorpusCommitUncertain, store.save(allocator, io, target, .{ .kind = .Failure, .key = "visible", .text = legacy }));
    var snapshot = try store.load(allocator, io, target);
    defer snapshot.deinit();
    try testing.expectEqual(@as(usize, 1), snapshot.entries.len);
    try testing.expectEqualStrings(legacy, snapshot.entries[0].text);
}

test "Vitest corpus refuses linked directories and leaves beneath pinned roots" {
    var scratch = testing.tmpDir(.{});
    defer scratch.cleanup();
    try scratch.dir.createDirPath(io, "failures");
    try scratch.dir.createDirPath(io, "inputs");
    try scratch.dir.createDirPath(io, "other");
    const failures = try scratch.dir.openDir(io, "failures", .{});
    defer failures.close(io);
    const inputs = try scratch.dir.openDir(io, "inputs", .{});
    defer inputs.close(io);
    const store: directory.Store = .{ .failures = failures, .inputs = inputs, .digest = .standard };
    try inputs.symLink(io, "../other", stem, .{ .is_directory = true });
    try testing.expectError(error.UnsafeCorpusPath, store.load(allocator, io, target));
    try testing.expectError(error.UnsafeCorpusPath, store.save(allocator, io, target, .{ .kind = .Input, .key = "one", .text = input }));
    try inputs.deleteFile(io, stem);
    try inputs.createDir(io, stem, .default_dir);
    try scratch.dir.writeFile(io, .{ .sub_path = "other/file", .data = "sentinel" });
    try inputs.symLink(io, "../../other/file", stem ++ "/one", .{});
    try testing.expectError(error.UnsafeCorpusPath, store.load(allocator, io, target));
    try testing.expectError(error.UnsafeCorpusPath, store.save(allocator, io, target, .{ .kind = .Input, .key = "one", .text = input }));
    const before = try scratch.dir.readFileAlloc(io, "other/file", allocator, .limited(32));
    defer allocator.free(before);
    try testing.expectEqualStrings("sentinel", before);
    try inputs.deleteFile(io, stem ++ "/one");
    try scratch.dir.hardLink("other/file", inputs, stem ++ "/one", io, .{});
    try testing.expectError(error.UnsafeCorpusPath, store.load(allocator, io, target));
}

test "Vitest corpus scan and text budgets account for all names and retain no partial reads" {
    var scratch = testing.tmpDir(.{});
    defer scratch.cleanup();
    try scratch.dir.createDirPath(io, "failures");
    try scratch.dir.createDirPath(io, "inputs/" ++ stem);
    const failures = try scratch.dir.openDir(io, "failures", .{});
    defer failures.close(io);
    const inputs = try scratch.dir.openDir(io, "inputs", .{});
    defer inputs.close(io);
    try inputs.writeFile(io, .{ .sub_path = stem ++ "/a.tmp", .data = "ignore" });
    try inputs.writeFile(io, .{ .sub_path = stem ++ "/b", .data = "entry" });
    var store: directory.Store = .{ .failures = failures, .inputs = inputs, .digest = .standard, .max_scanned_entries = 1 };
    try testing.expectError(error.CorpusLimit, store.load(allocator, io, target));
    store.max_scanned_entries = 2;
    store.limits.max_store_bytes = 4;
    try testing.expectError(error.CorpusLimit, store.load(allocator, io, target));
    store.limits.max_store_bytes = 5;
    var snapshot = try store.load(allocator, io, target);
    defer snapshot.deinit();
    try testing.expectEqualStrings("entry", snapshot.entries[0].text);
}

test "Vitest corpus allocates and releases ordered snapshot buffers cleanly on failure" {
    var scratch = testing.tmpDir(.{});
    defer scratch.cleanup();
    try scratch.dir.createDirPath(io, "failures/" ++ stem);
    try scratch.dir.createDirPath(io, "inputs/" ++ stem);
    const failures = try scratch.dir.openDir(io, "failures", .{});
    defer failures.close(io);
    const inputs = try scratch.dir.openDir(io, "inputs", .{});
    defer inputs.close(io);
    try failures.writeFile(io, .{ .sub_path = stem ++ "/legacy-case", .data = legacy });
    try inputs.writeFile(io, .{ .sub_path = stem ++ "/modern-case", .data = input });
    const store: directory.Store = .{ .failures = failures, .inputs = inputs, .digest = .standard };
    try testing.checkAllAllocationFailures(allocator, struct {
        fn run(owner: std.mem.Allocator, current: directory.Store) !void {
            var listing = try current.load(owner, io, target);
            defer listing.deinit();
            try testing.expectEqual(@as(usize, 2), listing.entries.len);
        }
    }.run, .{store});
}
