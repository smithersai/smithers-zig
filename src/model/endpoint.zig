//! Public model endpoint preparation. Only authenticated delivery may attach secrets.
const std = @import("std");
const resource = @import("../capability/resource.zig");
const Allocator = std.mem.Allocator;

pub const Error = Allocator.Error || error{InvalidRequest};
pub const Query = struct { name: []const u8, value: []const u8 };
pub const Options = struct {
    url: []const u8,
    path: []const u8 = "",
    query: []const Query = &.{},
};

pub const Endpoint = struct {
    arena: std.heap.ArenaAllocator,
    url: []const u8,
    query: []const Query,

    pub fn deinit(endpoint: *Endpoint) void {
        endpoint.arena.deinit();
        endpoint.* = undefined;
    }

    pub fn render(endpoint: *const Endpoint, allocator: Allocator) Allocator.Error![]u8 {
        var out = std.Io.Writer.Allocating.init(allocator);
        defer out.deinit();
        const writer = &out.writer;
        writer.writeAll(endpoint.url) catch return error.OutOfMemory;
        for (endpoint.query, 0..) |pair, i| {
            writer.writeByte(if (i == 0) '?' else '&') catch return error.OutOfMemory;
            writeForm(writer, pair.name) catch return error.OutOfMemory;
            writer.writeByte('=') catch return error.OutOfMemory;
            writeForm(writer, pair.value) catch return error.OutOfMemory;
        }
        return out.toOwnedSlice();
    }
};

pub fn make(allocator: Allocator, options: Options, secure: bool) Error!Endpoint {
    if (!std.unicode.utf8ValidateSlice(options.url) or !validUrlBytes(options.url)) return error.InvalidRequest;
    const source = std.Uri.parse(options.url) catch return error.InvalidRequest;
    const https = std.ascii.eqlIgnoreCase(source.scheme, "https");
    if (!https and !std.ascii.eqlIgnoreCase(source.scheme, "http")) return error.InvalidRequest;
    if (source.user != null or source.password != null or source.fragment != null) return error.InvalidRequest;

    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const owned = arena.allocator();
    const hostname = source.host orelse return error.InvalidRequest;
    const host = try owned.dupe(u8, encoded(hostname));
    if (!validHost(host)) return error.InvalidRequest;
    for (host) |*byte| byte.* = std.ascii.toLower(byte.*);
    if (secure and !https and !isLoopback(host)) return error.InvalidRequest;
    const path = try joinPath(owned, encoded(source.path), options.path);
    const port = source.port;
    var buffer = std.Io.Writer.Allocating.init(owned);
    const writer = &buffer.writer;
    writer.print("{s}://{s}", .{ if (https) "https" else "http", host }) catch return error.OutOfMemory;
    if (port) |value| {
        if (value != @as(u16, if (https) 443 else 80)) writer.print(":{d}", .{value}) catch return error.OutOfMemory;
    }
    std.Uri.Component.percentEncode(writer, path, pathByte) catch return error.OutOfMemory;
    const url = try buffer.toOwnedSlice();

    var query: std.ArrayList(Query) = .empty;
    if (source.query) |component| {
        var iterator = std.mem.splitScalar(u8, encoded(component), '&');
        while (iterator.next()) |pair| {
            if (pair.len == 0) continue;
            const equals = std.mem.findScalar(u8, pair, '=') orelse pair.len;
            const name = try decodeForm(owned, pair[0..equals]);
            const value = if (equals == pair.len) "" else try decodeForm(owned, pair[equals + 1 ..]);
            try validatePair(name, value);
            try query.append(owned, .{ .name = name, .value = value });
        }
    }
    for (options.query) |pair| {
        try validatePair(pair.name, pair.value);
        try query.append(owned, .{ .name = try owned.dupe(u8, pair.name), .value = try owned.dupe(u8, pair.value) });
    }
    std.mem.sortUnstable(Query, query.items, {}, lessThan);
    return .{ .arena = arena, .url = url, .query = query.items };
}

fn encoded(component: std.Uri.Component) []const u8 {
    return switch (component) {
        inline else => |text| text,
    };
}

fn validHost(host: []const u8) bool {
    if (host.len == 0 or host.len > 253) return false;
    if (host[0] == '[') {
        if (host[host.len - 1] != ']') return false;
        _ = std.Io.net.Ip6Address.parse(host[1 .. host.len - 1], 0) catch return false;
        return true;
    }
    var labels = std.mem.splitScalar(u8, std.mem.trimEnd(u8, host, "."), '.');
    while (labels.next()) |label| {
        if (label.len == 0 or label.len > 63 or label[0] == '-' or label[label.len - 1] == '-') return false;
        for (label) |c| if (!std.ascii.isAlphanumeric(c) and c != '-') return false;
    }
    return true;
}

fn isLoopback(host: []const u8) bool {
    if (std.mem.eql(u8, host, "localhost")) return true;
    if (host[0] == '[') {
        const ip6 = std.Io.net.Ip6Address.parse(host[1 .. host.len - 1], 0) catch return false;
        return std.mem.eql(u8, &ip6.bytes, &std.Io.net.Ip6Address.loopback(0).bytes);
    }
    const ip4 = std.Io.net.Ip4Address.parse(host, 0) catch return false;
    return ip4.bytes[0] == 127;
}

fn validUrlBytes(text: []const u8) bool {
    for (text) |byte| {
        if (byte <= 0x20 or byte == 0x7f or byte == '\\') return false;
    }
    return true;
}

fn joinPath(allocator: Allocator, base: []const u8, path: []const u8) Error![]const u8 {
    if (!std.unicode.utf8ValidateSlice(path) or std.mem.findAny(u8, path, "\\?#\x00\r\n\t") != null)
        return error.InvalidRequest;
    if (hasRelativeSegment(base) or hasRelativeSegment(path)) return error.InvalidRequest;
    if (path.len == 0) return if (base.len == 0) "/" else base;
    return std.mem.concat(allocator, u8, &.{ std.mem.trimEnd(u8, base, "/"), "/", std.mem.trimStart(u8, path, "/") });
}

fn hasRelativeSegment(path: []const u8) bool {
    var parts = std.mem.splitScalar(u8, path, '/');
    while (parts.next()) |part| {
        if (part.len == 0 or part.len > 6) continue;
        var at: usize = 0;
        var dots: usize = 0;
        while (at < part.len) {
            if (part[at] == '.') {
                at += 1;
            } else if (std.ascii.startsWithIgnoreCase(part[at..], "%2e")) {
                at += 3;
            } else break;
            dots += 1;
        }
        if (at == part.len and dots <= 2) return true;
    }
    return false;
}

fn validatePair(name: []const u8, value: []const u8) Error!void {
    if (!std.unicode.utf8ValidateSlice(name) or !std.unicode.utf8ValidateSlice(value)) return error.InvalidRequest;
    if (isCredentialName(name) or std.ascii.eqlIgnoreCase(name, "key") or std.ascii.eqlIgnoreCase(name, "sig"))
        return error.InvalidRequest;
}

pub fn isCredentialName(name: []const u8) bool {
    if (std.ascii.eqlIgnoreCase(name, "x-codex-turn-state")) return true;
    for ([_][]const u8{
        "authorization", "apikey", "access_token",       "refresh_token", "id_token", "auth_token", "api_token",
        "session_token", "bearer", "secret",             "credential",    "password", "passphrase", "passwd",
        "signature",     "cookie", "chatgpt_account_id",
    }) |part| {
        for (name, 0..) |byte, i| {
            if (std.ascii.toLower(byte) != part[0]) continue;
            var at = i;
            for (part) |character| {
                if (character == '_') {
                    if (at < name.len and (name[at] == '_' or name[at] == '-')) at += 1;
                    continue;
                }
                if (at == name.len or std.ascii.toLower(name[at]) != character) break;
                at += 1;
            } else return true;
        }
    }
    if (std.ascii.findIgnoreCase(name, "api-key") != null or std.ascii.findIgnoreCase(name, "api_key") != null) return true;
    for ([_][]const u8{ "token", "key", "key-id", "key_id", "pat" }) |suffix| {
        if (std.ascii.endsWithIgnoreCase(name, suffix)) {
            if (name.len == suffix.len) return true;
            const prior = name[name.len - suffix.len - 1];
            if (prior == '_' or prior == '-') return true;
        }
    }
    return false;
}

fn decodeForm(allocator: Allocator, value: []const u8) Allocator.Error![]const u8 {
    const bytes = try allocator.dupe(u8, value);
    for (bytes) |*byte| if (byte.* == '+') {
        byte.* = ' ';
    };
    return std.Uri.percentDecodeInPlace(bytes);
}

fn lessThan(_: void, lhs: Query, rhs: Query) bool {
    const names = resource.utf16Order(lhs.name, rhs.name);
    if (names != .eq) return names == .lt;
    return resource.utf16Order(lhs.value, rhs.value) == .lt;
}

fn pathByte(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or std.mem.findScalar(u8, "-._~!$&'()*+,;=:@/%", byte) != null;
}

fn writeForm(writer: *std.Io.Writer, value: []const u8) std.Io.Writer.Error!void {
    for (value) |byte| {
        if (std.ascii.isAlphanumeric(byte) or byte == '*' or byte == '-' or byte == '.' or byte == '_') {
            try writer.writeByte(byte);
        } else if (byte == ' ') {
            try writer.writeByte('+');
        } else {
            try writer.print("%{X:0>2}", .{byte});
        }
    }
}

test "endpoint signing rejects credential query keys and insecure remote HTTP" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.InvalidRequest, make(allocator, .{ .url = "https://host.invalid/?access%5Ftoken=example" }, true));
    try std.testing.expectError(error.InvalidRequest, make(allocator, .{ .url = "https://person@host.invalid/" }, true));
    try std.testing.expectError(error.InvalidRequest, make(allocator, .{ .url = "http://example.invalid/" }, true));
    try std.testing.expectError(error.InvalidRequest, make(allocator, .{ .url = "https://host.invalid/", .path = "%2E./next" }, true));
    var loopback = try make(allocator, .{ .url = "http://127.0.0.7:8080/" }, true);
    defer loopback.deinit();
    try std.testing.expectEqualStrings("http://127.0.0.7:8080/", loopback.url);
}

test "endpoint joins paths and sorts decoded query pairs by name and value" {
    const allocator = std.testing.allocator;
    var endpoint = try make(allocator, .{
        .url = "HTTPS://MODEL.INVALID:443/api/?b=initial&a=z+space&b=second",
        .path = "/next path/é",
        .query = &.{ .{ .name = "a", .value = "first" }, .{ .name = "flag", .value = "~" } },
    }, true);
    defer endpoint.deinit();
    try std.testing.expectEqualStrings("https://model.invalid/api/next%20path/%C3%A9", endpoint.url);
    const url = try endpoint.render(allocator);
    defer allocator.free(url);
    try std.testing.expectEqualStrings("https://model.invalid/api/next%20path/%C3%A9?a=first&a=z+space&b=initial&b=second&flag=%7E", url);
}
