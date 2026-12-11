//! Local fixtures for the pinned Smithers CI closure contract.
const std = @import("std");
const zon = @import("zon.zig");
const manifest = @import("manifest.zig");
const graph = @import("graph.zig");
const closure = @import("closure.zig");
const crypto = @import("../crypto.zig");

test "native ZON exposes serializer structs, tuples, enums, bytes and numbers" {
    const source =
        \\.{ .@"quoted name" = "\xc3\xa9\u{1f600}",
        \\   .tag = .run, .negative = -0x10, .ratio = 1_000.5e1,
        \\   .empty = .{}, .tuple = .{ true, false, null, .a },
        \\   .__proto__ = 1, // an ordinary field
        \\}
    ;
    var parsed = try zon.parse(std.testing.allocator, source, .{});
    try std.testing.expect(parsed == .ok);
    defer parsed.ok.deinit();
    const value = parsed.ok.root();
    try std.testing.expectEqualStrings("é😀", value.field("quoted name").?.text().?);
    try std.testing.expectEqualStrings("run", value.field("tag").?.text().?);
    try std.testing.expectEqual(@as(f64, -16), value.field("negative").?.number().?);
    try std.testing.expectEqual(@as(f64, 10005), value.field("ratio").?.number().?);
    try std.testing.expectEqual(@as(f64, 1), value.field("__proto__").?.number().?);
    try std.testing.expectEqual(@as(u32, 0), value.field("empty").?.tuple().?.range.len);
    const items = value.field("tuple").?.tuple().?;
    try std.testing.expect(items.at(0).?.node() == .true);
    try std.testing.expect(items.at(1).?.node() == .false);
    try std.testing.expect(items.at(2).?.node() == .null);
    try std.testing.expectEqualStrings("a", items.at(3).?.text().?);
}

test "ZON rejects truncated, non-ZON and over-budget documents with useful offsets" {
    const allocator = std.testing.allocator;
    for ([_][]const u8{ "", ".{ .a = 1", "1 2", "\"\\xzz\"", ".{ .a = @import(\"unsafe\") }", "null\x00", "- - - 1" }) |input| {
        var parsed = try zon.parse(allocator, input, .{});
        defer if (parsed == .ok) parsed.ok.deinit();
        try std.testing.expect(parsed == .invalid);
        try std.testing.expectEqual(.invalid_zon, parsed.invalid.reason);
        try std.testing.expect(parsed.invalid.offset <= input.len);
    }
    const depth = try zon.parse(allocator, ".{ .{ .{ 1 } } }", .{ .depth = 2 });
    try std.testing.expectEqual(.depth_limit, depth.invalid.reason);
    try std.testing.expectEqual(@as(usize, 7), depth.invalid.offset);
    const tokens = try zon.parse(allocator, ".{ 1, 2 }", .{ .tokens = 3 });
    try std.testing.expectEqual(.token_limit, tokens.invalid.reason);
    try std.testing.expectEqual(.byte_limit, (try zon.parse(allocator, "null", .{ .bytes = 2 })).invalid.reason);
    try std.testing.expectEqual(.invalid_utf8, (try zon.parse(allocator, "\xff", .{})).invalid.reason);
}

test "manifest records retain the pinned output name and all path prefixes" {
    const empty = try manifest.outputDigest("54522fa9d034548e4243e351b9b35e85", &.{});
    try std.testing.expectEqualStrings("b77d664db5222960d1531f875bc9554d", &empty);
    const digest = [16]u8{ 0x4b, 0x00, 0x17, 0x5c, 0x9d, 0x58, 0xbd, 0x7f, 0xff, 0x97, 0x1e, 0x26, 0x7b, 0x91, 0xde, 0x33 };
    const records = record(0, "/x/data/words.zig.in", digest) ++ "\x00";
    var bytes = records.*;
    var decoded = try manifest.decode(std.testing.allocator, &bytes, .{});
    defer decoded.deinit();
    bytes[41] = 'z';
    try std.testing.expectEqualStrings("/x/data/words.zig.in", decoded.inputs[0].path);
    const output = try manifest.outputDigest("e150ffdc4d92df7c9599590f53cd8ef8", decoded.inputs);
    try std.testing.expectEqualStrings("516af202d06d7dfd678b6556fdb1fab0", &output);
    try std.testing.expectEqual(output, manifest.outputOf(".zig-cache/o/516af202d06d7dfd678b6556fdb1fab0/a").?);
    try std.testing.expect(manifest.outputOf("contains-o/516af202d06d7dfd678b6556fdb1fab0/a") == null);
    const all = record(1, "/abs/dir", digest) ++ record(1 << 2, "std/std.zig", digest) ++
        record(2 << 2, "o/cache", digest) ++ record(3 << 2, "p/pkg/root.zig", digest) ++
        record(4 << 2, "src/main.zig", digest) ++ record(9 << 2, "odd", digest) ++ "\x00";
    var inputs = try manifest.decode(std.testing.allocator, all, .{});
    defer inputs.deinit();
    for ([_]manifest.Prefix{ .cwd, .@"zig-lib", .@"local-cache", .@"global-cache", .@"build-root", .unknown }, inputs.inputs) |expected, input| {
        try std.testing.expectEqual(expected, input.prefix);
        try std.testing.expectEqual(digest, input.digest);
    }
    try std.testing.expect(inputs.inputs[0].directory);
}

test "manifest rejects unfinished and ambiguous byte records" {
    const allocator = std.testing.allocator;
    const zero: [16]u8 = @splat(0);
    const truncated: [20]u8 = @splat(0);
    for ([_][]const u8{ "", "x", &truncated, &record(16, "x", zero), record(16, "", zero) ++ "\x00", record(16, "\xff", zero) ++ "\x00" }) |bytes| {
        try std.testing.expectError(error.InvalidManifest, manifest.decode(allocator, bytes, .{}));
    }
    try std.testing.expectError(error.ManifestLimit, manifest.decode(allocator, record(16, "long", zero) ++ "\x00", .{ .path_bytes = 2 }));
    try std.testing.expectError(error.InvalidManifestName, manifest.outputDigest("54522FA9D034548E4243E351B9B35E85", &.{}));
}

const configuration_source =
    \\.{ .top_level_steps = .{ .all = 0, .alpha = 1, .beta = 2 }, .steps = .{
    \\ .{ .name = "all", .deps = .{ 1, 2 }, .extended = .{ .flags = .{ .tag = .top_level } } },
    \\ .{ .name = "alpha", .deps = .{ 3 }, .extended = .{ .flags = .{ .tag = .top_level } } },
    \\ .{ .name = "beta", .deps = .{ 5 }, .extended = .{ .flags = .{ .tag = .top_level } } },
    \\ .{ .name = "run alpha", .deps = .{ 4 }, .extended = .{ .flags = .{ .tag = .run, .stdio = .zig_test } } },
    \\ .{ .name = "compile alpha", .deps = .{}, .extended = .{ .flags = .{ .tag = .compile },
    \\      .inputs = .{ .{ .flags = .{ .tag = .source_path }, .owner = .root, .sub_path = "assets" } } } },
    \\ .{ .name = "run beta", .deps = .{ 4 }, .extended = .{ .flags = .{ .tag = .run, .stdio = .infer_from_args },
    \\      .captured_stdout = null, .captured_stderr = null, .args = .{ .{ .flags = .{ .tag = .string } } } } },
    \\} }
;

test "configuration reach and safe named grouping preserve step index and group order" {
    const allocator = std.testing.allocator;
    var made = try graph.parse(allocator, configuration_source, .{});
    defer made.deinit();
    try std.testing.expectEqual(@as(usize, 6), made.steps.len);
    try std.testing.expectEqual(@as(usize, 0), made.find("all").?.index);
    try std.testing.expectEqual(@as(usize, 3), made.find("run alpha").?.index);
    try std.testing.expect(made.steps[3].@"test");
    try std.testing.expect(!made.steps[5].@"test");
    try std.testing.expectEqualStrings("assets", made.steps[4].paths[0]);
    try std.testing.expectEqualStrings("a command Zig reruns every time", made.steps[5].open[0]);
    const reach = try made.reach(allocator, 1);
    defer allocator.free(reach);
    try std.testing.expectEqualSlices(usize, &.{ 1, 3, 4 }, reach);
    const group = try made.grouped(allocator, 0);
    defer allocator.free(group);
    try std.testing.expectEqual(@as(usize, 2), group.len);
    try std.testing.expectEqualStrings("alpha", group[0]);
    try std.testing.expectEqualStrings("beta", group[1]);
}

test "configuration traversal records malformed dependencies and rejects shared execution in groups" {
    const source =
        \\.{ .top_level_steps = .{ .all = 0, .a = 1, .b = 2 }, .steps = .{
        \\.{ .name = "all", .deps = .{ 1, 2 }, .extended = .{ .flags = .{ .tag = .top_level } } },
        \\.{ .name = "same", .deps = .{ 3 }, .extended = .{ .flags = .{ .tag = .top_level } } },
        \\.{ .name = "same", .deps = .{ 3 }, .extended = .{ .flags = .{ .tag = .top_level } } },
        \\.{ .name = "shared run", .deps = .{}, .extended = .{ .flags = .{ .tag = .run, .stdio = .check } } },
        \\.{ .name = "odd", .deps = .{ 4, 7, .odd }, .extended = .{ .flags = .{ .tag = .teleport },
        \\    .path = .{ .flags = .{ .tag = .relative }, .sub_path = "/outside" } } },
        \\} }
    ;
    const allocator = std.testing.allocator;
    var made = try graph.parse(allocator, source, .{});
    defer made.deinit();
    try std.testing.expect(made.find("same") == null);
    const group = try made.grouped(allocator, 0);
    defer allocator.free(group);
    try std.testing.expectEqual(@as(usize, 0), group.len);
    const cycle = try made.reach(allocator, 4);
    defer allocator.free(cycle);
    try std.testing.expectEqualSlices(usize, &.{4}, cycle);
    try std.testing.expectEqualDeep(&[_][]const u8{
        "a step of a kind this strategy does not know: teleport",
        "the step has unreadable dependencies",
        "a path outside the build: /outside",
        "a dependency has no step",
    }, made.steps[4].open);
}

test "unfamiliar run configuration opens a closure while retained outputs do not" {
    const source =
        \\.{ .steps = .{
        \\ .{ .name = "unknown", .deps = .{}, .extended = .{ .flags = .{ .tag = .run, .stdio = .future_protocol } } },
        \\ .{ .name = "captured", .deps = .{}, .extended = .{ .flags = .{ .tag = .run, .stdio = .infer_from_args }, .args = .{}, .captured_stdout = 4, .captured_stderr = null } },
        \\ .{ .name = "generated", .deps = .{}, .extended = .{ .flags = .{ .tag = .run, .stdio = .infer_from_args },
        \\     .args = .{ .{ .flags = .{ .tag = .output_file } } }, .captured_stdout = null, .captured_stderr = null } },
        \\} }
    ;
    var made = try graph.parse(std.testing.allocator, source, .{});
    defer made.deinit();
    try std.testing.expectEqualStrings("a command Zig reports with unreadable execution options", made.steps[0].open[0]);
    try std.testing.expectEqual(@as(usize, 0), made.steps[1].open.len);
    try std.testing.expectEqual(@as(usize, 0), made.steps[2].open.len);
}

const Snapshot = struct {
    unsafe: bool = false,
    reads: usize = 0,

    fn services(snapshot: *Snapshot) closure.Services {
        return .{ .io = std.testing.io, .digest = .standard, .fs = .{
            .context = snapshot,
            .inspect = inspect,
            .read = read,
        } };
    }

    fn inspect(context: ?*anyopaque, allocator: std.mem.Allocator, _: std.Io, root: []const u8, path: []const u8) closure.FileError!?closure.Resolved {
        const snapshot: *Snapshot = @ptrCast(@alignCast(context.?));
        if (!equal(root, "/repo")) return error.AccessDenied;
        if (equal(path, "sub/assets")) return .{ .path = try allocator.dupe(u8, path), .kind = .directory };
        if (equal(path, "sub/build.zig") or equal(path, "sub/src/real.zig")) return .{ .path = try allocator.dupe(u8, path), .kind = .file };
        if (equal(path, "sub/src/alias.zig")) {
            return .{ .path = try allocator.dupe(u8, if (snapshot.unsafe) "../outside" else "sub/src/real.zig"), .kind = .file };
        }
        return null;
    }

    fn read(context: ?*anyopaque, allocator: std.mem.Allocator, _: std.Io, root: []const u8, path: []const u8, limit: usize) closure.FileError![]u8 {
        const snapshot: *Snapshot = @ptrCast(@alignCast(context.?));
        if (!equal(root, "/repo")) return error.AccessDenied;
        snapshot.reads += 1;
        const bytes = if (equal(path, "sub/build.zig")) "build" else if (equal(path, "sub/src/real.zig")) "real" else return error.AccessDenied;
        if (bytes.len > limit) return error.FileTooLarge;
        return allocator.dupe(u8, bytes);
    }
};

test "closure hashes verified compiler inputs and direct link targets using the injected snapshot" {
    const allocator = std.testing.allocator;
    var made = try graph.parse(allocator, configuration_source, .{});
    defer made.deinit();
    const zero: [16]u8 = @splat(0);
    const config_bytes = record(4 << 2, "build.zig", zero) ++ "\x00";
    const compile_bytes = record(4 << 2, "src/alias.zig", zero) ++ record(4 << 2, "src/real.zig", zero) ++
        record(1 << 2, "std/std.zig", zero) ++ record(3 << 2, "p/pkg/root.zig", zero) ++
        record(2 << 2, "o/generated/root.zig", zero) ++ "\x00";
    const config_name = "54522fa9d034548e4243e351b9b35e85";
    const compile_name = "e150ffdc4d92df7c9599590f53cd8ef8";
    const config_output = try outputPath(allocator, "c", config_name, config_bytes);
    defer allocator.free(config_output);
    const compile_output = try outputPath(allocator, "o", compile_name, compile_bytes);
    defer allocator.free(compile_output);
    const evidence: closure.Evidence = .{
        .configuration = config_output,
        .steps = &.{.{ .step = 4, .status = .success, .outputs = &.{compile_output} }},
        .manifests = &.{ .{ .name = compile_name, .bytes = compile_bytes }, .{ .name = config_name, .bytes = config_bytes } },
    };
    const project: closure.Project = .{ .root = "/repo", .directory = "/repo/sub", .version = "0.17.1" };
    var snapshot: Snapshot = .{};
    var built = try closure.build(allocator, snapshot.services(), project, made, evidence, "alpha", .{});
    defer built.deinit();
    const value = built.value;
    try std.testing.expect(value.isComplete());
    try std.testing.expectEqual(@as(usize, 2), snapshot.reads);
    try std.testing.expectEqual(@as(usize, 3), value.files.len);
    try std.testing.expectEqualStrings("sub/build.zig", value.files[0].path);
    try std.testing.expectEqualStrings("sub/src/alias.zig", value.files[1].path);
    try std.testing.expectEqualStrings("sub/src/real.zig", value.files[2].path);
    try std.testing.expectEqualStrings(value.files[1].digest, value.files[2].digest);
    try std.testing.expectEqualStrings(&(try crypto.Digest.standard.digest("real")), value.files[1].digest);
    try std.testing.expectEqualStrings("sub/assets", value.directories[0]);
    try std.testing.expectEqualDeep(&[_][]const u8{ "pkg", "zig@0.17.1" }, value.packages);
    try std.testing.expect(value.isAffectedBy(&.{"sub/assets/new-file"}));
    try std.testing.expect(!value.isAffectedBy(&.{ "sub/assets2/new-file", "other" }));

    snapshot = .{ .unsafe = true };
    var unsafe = try closure.build(allocator, snapshot.services(), project, made, evidence, "alpha", .{});
    defer unsafe.deinit();
    try std.testing.expect(!unsafe.value.isComplete());
    try std.testing.expectEqual(@as(usize, 2), snapshot.reads);
    try std.testing.expectEqualStrings("sub/src/alias.zig", unsafe.value.unresolved[0].from);
    try std.testing.expect(unsafe.value.isAffectedBy(&.{}));
}

test "closure remains affected when configure, compile and external path evidence is incomplete" {
    const allocator = std.testing.allocator;
    var made = try graph.parse(allocator, configuration_source, .{});
    defer made.deinit();
    var snapshot: Snapshot = .{};
    const project: closure.Project = .{ .root = "/repo", .directory = "/repo/sub", .version = "0.17.1" };
    var stopped = try closure.build(allocator, snapshot.services(), project, made, .{
        .steps = &.{.{ .step = 4, .status = .failure, .problems = &.{
            .{ .message = "bad import", .file = "src/a.zig" },
            .{ .message = "bad import", .file = "src/a.zig" },
        } }},
    }, "beta", .{});
    defer stopped.deinit();
    try std.testing.expect(!stopped.value.isComplete());
    try std.testing.expectEqual(@as(usize, 1), stopped.value.unresolved.len);
    try std.testing.expectEqualStrings("src/a.zig", stopped.value.unresolved[0].from);
    try std.testing.expectEqualStrings("bad import", stopped.value.unresolved[0].specifier);
    try std.testing.expectEqual(@as(usize, 2), stopped.value.dynamic.len);
    try std.testing.expectError(error.BuildStopped, closure.build(allocator, snapshot.services(), project, made, .{ .completed = false }, "beta", .{}));
    try std.testing.expectError(error.UnknownStep, closure.build(allocator, snapshot.services(), project, made, .{}, "unknown", .{}));
    try std.testing.expectError(error.ConfigureFailed, closure.build(allocator, snapshot.services(), .{ .root = "/repo", .directory = "/repo-other", .version = "0.17.1" }, made, .{}, "beta", .{}));
    try std.testing.expectError(error.UnsupportedVersion, closure.build(allocator, snapshot.services(), .{ .root = "/repo", .directory = "/repo", .version = "0.16.0" }, made, .{}, "beta", .{}));
    try std.testing.expectError(error.MetadataLimit, closure.build(allocator, snapshot.services(), project, made, .{}, "beta", .{ .input_count = 0 }));
}

test "closure JSON preserves the optional directory and stable contract fields" {
    const allocator = std.testing.allocator;
    var value: closure.Closure = .{ .entries = &.{"test"}, .files = &.{}, .packages = &.{}, .unresolved = &.{}, .dynamic = &.{} };
    const empty = try std.json.Stringify.valueAlloc(allocator, value, .{});
    defer allocator.free(empty);
    try std.testing.expectEqualStrings("{\"strategy\":\"zig\",\"entries\":[\"test\"],\"files\":[],\"packages\":[],\"unresolved\":[],\"dynamic\":[]}", empty);
    value.directories = &.{"assets"};
    const with_directory = try std.json.Stringify.valueAlloc(allocator, value, .{});
    defer allocator.free(with_directory);
    try std.testing.expect(std.mem.endsWith(u8, with_directory, ",\"directories\":[\"assets\"]}"));
}

fn record(comptime flags: u8, comptime path: []const u8, comptime digest: [16]u8) [42 + path.len]u8 {
    const header: [24]u8 = @splat(0);
    return header ++ digest ++ [1]u8{flags} ++ path[0..path.len].* ++ [1]u8{0};
}

fn outputPath(allocator: std.mem.Allocator, cache: []const u8, name: []const u8, bytes: []const u8) ![]u8 {
    var parsed = try manifest.decode(allocator, bytes, .{});
    defer parsed.deinit();
    const output = try manifest.outputDigest(name, parsed.inputs);
    return std.fmt.allocPrint(allocator, "{s}/{s}/binary", .{ cache, output });
}

fn equal(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
