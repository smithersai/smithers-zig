// SPDX-License-Identifier: AGPL-3.0-or-later
//! Wire rejections from smithers-ffi atomic_fs.rs and atomic_windows_fs.rs.

const std = @import("std");

pub const Platform = enum { unix, windows };

pub const Code = enum {
    EACCES,
    EBADF,
    EBUSY,
    EEXIST,
    EFBIG,
    EINVAL,
    EIO,
    EISDIR,
    ELOOP,
    ENOENT,
    ENOTDIR,
    ENOTEMPTY,
    ENOTSUP,
    ENXIO,
    EPERM,
};

/// The backend supplies the public-facing error description.
pub const Failure = struct {
    code: Code,
    message: []const u8,
};

pub const Rejection = struct {
    badArgument: bool,
    code: []const u8,
    message: []const u8,
    ok: bool = false,
    syscall: []const u8,
};

const Syscall = enum {
    open,
    fsync,
    mkdir,
    publish,
    access,
    stat,
    readlink,
    realpath,
    lstat,
    scandir,
    unlink,
    rename,
    fchmod,
    fchown,
};

pub fn syscall(operation: []const u8) []const u8 {
    const calls = std.StaticStringMap(Syscall).initComptime(.{
        .{ "readFile", .open },
        .{ "readFileString", .open },
        .{ "writeFile", .open },
        .{ "writeFileString", .open },
        .{ "digest", .open },
        .{ "syncDirectory", .fsync },
        .{ "makePrivateDirectory", .mkdir },
        .{ "writePrivateFile", .publish },
        .{ "exists", .access },
        .{ "stat", .stat },
        .{ "readLink", .readlink },
        .{ "realPath", .realpath },
        .{ "resolve", .lstat },
        .{ "makeDirectory", .mkdir },
        .{ "readDirectory", .scandir },
        .{ "glob", .scandir },
        .{ "remove", .unlink },
        .{ "rename", .rename },
        .{ "chmod", .fchmod },
        .{ "chown", .fchown },
    });
    return if (calls.get(operation)) |call| @tagName(call) else "";
}

pub fn classify(platform: Platform, request: std.json.Value, failure: Failure) Rejection {
    const operation = string(field(request, "operation")) orelse "";
    const options = field(request, "options");
    const flag = string(field(options, "flag")) orelse "w";
    const glob = std.mem.eql(u8, operation, "glob");
    const write = std.mem.eql(u8, operation, "writeFile") or std.mem.eql(u8, operation, "writeFileString");
    const flags = std.StaticStringMap(void).initComptime(.{
        .{"r"}, .{"r+"}, .{"w"}, .{"w+"}, .{"wx"}, .{"wx+"}, .{"a"}, .{"a+"}, .{"ax"}, .{"ax+"},
    });
    const code = switch (failure.code) {
        .EBADF, .ENOTEMPTY, .ENOTSUP => if (platform == .unix) Code.EIO else failure.code,
        else => failure.code,
    };
    return .{
        .code = @tagName(code),
        .syscall = syscall(operation),
        .badArgument = code == .EINVAL and (glob or (write and !flags.has(flag))),
        .message = if (platform == .unix and glob and code == .EINVAL and globExpansionExceeded(request, options))
            "glob pattern expands past 64 alternatives"
        else
            failure.message,
    };
}

pub fn field(value: std.json.Value, key: []const u8) std.json.Value {
    return switch (value) {
        .object => |object| object.get(key) orelse .null,
        else => .null,
    };
}

fn string(value: std.json.Value) ?[]const u8 {
    return switch (value) {
        .string => |s| s,
        else => null,
    };
}

fn globExpansionExceeded(request: std.json.Value, options: std.json.Value) bool {
    if (tooManyAlternatives(field(request, "pattern"))) return true;
    const excluded = field(options, "exclude");
    if (excluded != .array) return false;
    for (excluded.array.items) |pattern| {
        if (tooManyAlternatives(pattern)) return true;
    }
    return false;
}

fn tooManyAlternatives(value: std.json.Value) bool {
    const pattern = string(value) orelse return false;
    var count: usize = 0;
    var rest = pattern;
    while (std.mem.find(u8, rest, "{,a}")) |index| {
        count += 1;
        if (count > 64) return true;
        rest = rest[index + "{,a}".len ..];
    }
    return false;
}

test "upstream typed rejection classifies write flags and syscall aliases" {
    const write = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, "{\"operation\":\"writeFileString\",\"options\":{\"flag\":\"bad\"}}", .{});
    defer write.deinit();
    const flag = classify(.unix, write.value, .{ .code = .EINVAL, .message = "invalid argument" });
    try std.testing.expect(flag.badArgument);
    try std.testing.expectEqualStrings("open", flag.syscall);
    try std.testing.expectEqualStrings("EINVAL", flag.code);
    try std.testing.expect(!classify(.unix, write.value, .{ .code = .EACCES, .message = "" }).badArgument);
    try std.testing.expectEqualStrings("EIO", classify(.unix, .null, .{ .code = .ENOTSUP, .message = "" }).code);
    try std.testing.expectEqualStrings("ENOTSUP", classify(.windows, .null, .{ .code = .ENOTSUP, .message = "" }).code);
    try std.testing.expectEqualStrings("lstat", syscall("resolve"));
    try std.testing.expectEqualStrings("", syscall("batch"));
}

test "Unix glob diagnostic keeps the pinned expansion threshold and exclusion cases" {
    const groups: [65][4]u8 = @splat("{,a}".*);
    const pattern = std.mem.asBytes(&groups);
    const allocator = std.testing.allocator;
    const exact_json = try std.fmt.allocPrint(allocator, "{{\"operation\":\"glob\",\"pattern\":\"{s}\"}}", .{pattern[0 .. 64 * 4]});
    defer allocator.free(exact_json);
    const exact = try std.json.parseFromSlice(std.json.Value, allocator, exact_json, .{});
    defer exact.deinit();
    const beyond_json = try std.fmt.allocPrint(allocator, "{{\"operation\":\"glob\",\"options\":{{\"exclude\":[null,\"{s}\"]}}}}", .{pattern});
    defer allocator.free(beyond_json);
    const beyond = try std.json.parseFromSlice(std.json.Value, allocator, beyond_json, .{});
    defer beyond.deinit();
    const failure: Failure = .{ .code = .EINVAL, .message = "backend description" };
    try std.testing.expectEqualStrings("backend description", classify(.unix, exact.value, failure).message);
    const unix = classify(.unix, beyond.value, failure);
    try std.testing.expect(unix.badArgument);
    try std.testing.expectEqualStrings("scandir", unix.syscall);
    try std.testing.expectEqualStrings("glob pattern expands past 64 alternatives", unix.message);
    try std.testing.expectEqualStrings("backend description", classify(.windows, beyond.value, failure).message);
}
