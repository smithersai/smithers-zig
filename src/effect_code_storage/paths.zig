//! Distinct Code Storage API segment, Git path, and form query encodings.
const std = @import("std");
const model = @import("model.zig");

pub fn validRepo(repo: []const u8) bool {
    if (!std.unicode.utf8ValidateSlice(repo)) return false;
    var segments = std.mem.splitScalar(u8, repo, '/');
    while (segments.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..")) return false;
    }
    return true;
}

pub fn validOrigin(value: []const u8) bool {
    for (value) |byte| if (byte <= 32 or byte == 127 or byte == '\\') return false;
    const uri = std.Uri.parse(value) catch return false;
    const scheme = std.ascii.eqlIgnoreCase(uri.scheme, "https") or std.ascii.eqlIgnoreCase(uri.scheme, "http");
    return scheme and uri.host != null and !uri.host.?.isEmpty() and uri.user == null and uri.password == null and uri.query == null and uri.fragment == null;
}

pub fn validDefaultOrg(org: []const u8) bool {
    if (org.len == 0 or org.len > 63 or org[0] == '-' or org[org.len - 1] == '-') return false;
    for (org) |byte| if (!std.ascii.isAlphanumeric(byte) and byte != '-') return false;
    return true;
}

pub fn git(allocator: std.mem.Allocator, base: []const u8, repo: []const u8, namespace: model.RefNamespace) std.mem.Allocator.Error![]u8 {
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    return buildGit(&output, repo, std.mem.trimEnd(u8, base, "/"), namespace) catch error.OutOfMemory;
}
fn buildGit(output: *std.Io.Writer.Allocating, repo: []const u8, base: []const u8, namespace: model.RefNamespace) (std.Io.Writer.Error || std.mem.Allocator.Error)![]u8 {
    try output.writer.writeAll(base);
    var segments = std.mem.splitScalar(u8, repo, '/');
    while (segments.next()) |part| {
        try output.writer.writeByte('/');
        try encode(&output.writer, part, .component);
    }
    if (namespace == .ephemeral) try output.writer.writeAll("+ephemeral");
    try output.writer.writeAll(".git");
    return output.toOwnedSlice();
}

pub fn api(allocator: std.mem.Allocator, base: []const u8, repo: ?[]const u8, suffix: []const u8, args: anytype) std.mem.Allocator.Error![]u8 {
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    return buildApi(&output, std.mem.trimEnd(u8, base, "/"), repo, suffix, args) catch error.OutOfMemory;
}

fn buildApi(output: *std.Io.Writer.Allocating, base: []const u8, repo: ?[]const u8, suffix: []const u8, args: anytype) (std.Io.Writer.Error || std.mem.Allocator.Error)![]u8 {
    const writer = &output.writer;
    try writer.writeAll(base);
    try writer.writeAll("/api/repos");
    if (repo) |name| {
        try writer.writeByte('/');
        try encode(writer, name, .component);
    }
    try writer.writeAll(suffix);
    var separator: u8 = '?';
    inline for (@typeInfo(@TypeOf(args)).@"struct".field_names) |key| {
        if (@field(args, key)) |value| {
            try writer.writeByte(separator);
            separator = '&';
            try writer.writeAll(key);
            try writer.writeByte('=');
            switch (@TypeOf(value)) {
                []const u8 => try encode(writer, value, .form),
                bool => try writer.writeAll(if (value) "true" else "false"),
                u64 => try writer.print("{d}", .{value}),
                else => @compileError("unsupported Code Storage query field"),
            }
        }
    }
    return output.toOwnedSlice();
}

const Encoding = enum { component, form };
fn encode(writer: *std.Io.Writer, text: []const u8, encoding: Encoding) std.Io.Writer.Error!void {
    const hexadecimal = "0123456789ABCDEF";
    for (text) |byte| {
        if (std.ascii.isAlphanumeric(byte) or std.mem.indexOfScalar(u8, "-._*", byte) != null or
            (encoding == .component and std.mem.indexOfScalar(u8, "!~'()", byte) != null))
        {
            try writer.writeByte(byte);
        } else if (encoding == .form and byte == ' ') {
            try writer.writeByte('+');
        } else {
            try writer.writeAll(&.{ '%', hexadecimal[byte >> 4], hexadecimal[byte & 15] });
        }
    }
}
