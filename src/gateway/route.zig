//! One resolved route for admission and dispatch.
const std = @import("std");

pub const Scope = enum { none, bearer, bearer_or_scoped };

pub const Route = enum {
    @"/health",
    @"/rpc",
    @"/rpc/ws",
    @"/projections",
    @"/projections/ws",
    @"/sync",
    @"/sync/ws",
    @"/branch",
    @"/runtime/v1/command",
    @"/runtime/v1/monitor",
    @"/runtime/v1/observe",
    @"/auth/ticket",
    flow_proxy,

    pub fn match(path: []const u8) ?Route {
        if (path.len == 0 or path[0] != '/') return null;
        return std.meta.stringToEnum(Route, path);
    }

    pub fn rpc(route: Route) bool {
        return switch (route) {
            .@"/rpc", .@"/projections", .@"/sync", .@"/branch" => true,
            else => false,
        };
    }

    pub fn bounded(route: Route) bool {
        return route.rpc() or route.runtime() or route == .flow_proxy;
    }

    pub fn runtime(route: Route) bool {
        return switch (route) {
            .@"/runtime/v1/command", .@"/runtime/v1/monitor", .@"/runtime/v1/observe" => true,
            else => false,
        };
    }

    pub fn socket(route: Route) bool {
        return switch (route) {
            .@"/rpc/ws", .@"/projections/ws", .@"/sync/ws" => true,
            else => false,
        };
    }

    pub fn scope(route: Route) Scope {
        return switch (route) {
            .@"/health", .@"/rpc" => .none,
            .@"/rpc/ws", .@"/projections", .@"/projections/ws", .@"/auth/ticket" => .bearer_or_scoped,
            else => .bearer,
        };
    }

    pub fn accepts(route: Route, method: std.http.Method) bool {
        if (route == .@"/health" or route.socket()) return method == .GET or method == .HEAD;
        return method == .POST;
    }
};

/// Caller owns the returned allocation. A malformed escape has no alias.
pub fn normalize(allocator: std.mem.Allocator, target: []const u8) std.mem.Allocator.Error![]u8 {
    var path = absolutePath(target);
    if (path.len > 1) {
        if (std.mem.indexOfAny(u8, path[1..], ";?#")) |end| path = path[0 .. end + 1];
    }

    var normalized: std.ArrayList(u8) = .empty;
    defer normalized.deinit(allocator);
    try normalized.ensureTotalCapacity(allocator, path.len);
    if (!decode(&normalized, path) or !std.unicode.utf8ValidateSlice(normalized.items)) {
        return std.ascii.allocLowerString(allocator, target);
    }
    if (normalized.items.len > 1 and normalized.items[normalized.items.len - 1] == '/') _ = normalized.pop();
    return normalized.toOwnedSlice(allocator);
}

fn absolutePath(target: []const u8) []const u8 {
    const prefix: usize = if (std.mem.startsWith(u8, target, "http://"))
        "http://".len
    else if (std.mem.startsWith(u8, target, "https://"))
        "https://".len
    else
        return target;
    const slash = std.mem.findScalar(u8, target[prefix..], '/') orelse return target;
    return target[prefix + slash ..];
}

fn decode(normalized: *std.ArrayList(u8), path: []const u8) bool {
    var index: usize = 0;
    while (index < path.len) : (index += 1) {
        const byte = path[index];
        if (byte == '%') {
            if (path.len - index < 3) return false;
            const high = std.fmt.charToDigit(path[index + 1], 16) catch return false;
            const low = std.fmt.charToDigit(path[index + 2], 16) catch return false;
            const decoded = (high << 4) | low;
            if (std.mem.findScalar(u8, ";/?:@&=+$,#%", decoded) != null) {
                for (path[index .. index + 3]) |escaped| normalized.appendAssumeCapacity(std.ascii.toLower(escaped));
            } else {
                normalized.appendAssumeCapacity(std.ascii.toLower(decoded));
            }
            index += 2;
            continue;
        }
        if (byte == '/' and normalized.items.len != 0 and normalized.items[normalized.items.len - 1] == '/') continue;
        normalized.appendAssumeCapacity(std.ascii.toLower(byte));
    }
    return true;
}

test "request target, admission and dispatch resolve to the same mount" {
    const allocator = std.testing.allocator;
    const cases = [_]struct { []const u8, []const u8, ?Route }{
        .{ "/rpc", "/rpc", .@"/rpc" },
        .{ "/%72pc", "/rpc", .@"/rpc" },
        .{ "/RPC/", "/rpc", .@"/rpc" },
        .{ "/projections;transport-parameter", "/projections", .@"/projections" },
        .{ "https://gateway.invalid//RPC/WS?ticket=fixture", "/rpc/ws", .@"/rpc/ws" },
        .{ "/rpc%2F", "/rpc%2f", null },
        .{ "/%2572pc", "/%2572pc", null },
        .{ "/%ZZ", "/%zz", null },
        .{ "/folder/../rpc", "/folder/../rpc", null },
    };
    for (cases) |row| {
        const target, const resolved, const expected = row;
        const path = try normalize(allocator, target);
        defer allocator.free(path);
        try std.testing.expectEqualStrings(resolved, path);
        try std.testing.expectEqual(expected, Route.match(path));
    }
}
