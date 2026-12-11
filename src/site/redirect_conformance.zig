const std = @import("std");
const map = @import("redirect_map.zig");
const redirects = @import("redirects.zig");

test "all pinned retired sites and pages resolve to the exact GitHub destination" {
    const allocator = std.testing.allocator;
    var total: usize = 0;
    for (map.sites) |site| {
        const host = try std.mem.concat(allocator, u8, &.{ site.label, redirects.zone_suffix });
        defer allocator.free(host);
        const dir = try redirects.decide(allocator, .{ .hostname = host, .pathname = "/%GG/index.html" }, redirects.zone_suffix);
        try std.testing.expectEqualStrings(site.folder, dir.redirect);
        for (site.pages) |page| {
            const index = try std.mem.concat(allocator, u8, &.{ page.path, "index.html" });
            defer allocator.free(index);
            const decision = try redirects.decide(allocator, .{ .hostname = host, .pathname = index }, redirects.zone_suffix);
            try std.testing.expectEqualStrings(page.location, decision.redirect);
            total += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, 48), map.sites.len);
    try std.testing.expectEqual(@as(usize, 1164), total);
    const api = try redirects.decide(allocator, .{ .hostname = "agent.smithers.sh", .pathname = "/reference/%61pi/tool" }, redirects.zone_suffix);
    try std.testing.expectEqualStrings("https://github.com/smithersai/smithers/blob/main/packages/smithers/agent/docs/api.md", api.redirect);
    const foreign = try redirects.decide(allocator, .{ .hostname = "agent.other.smithers.sh", .pathname = "/" }, redirects.zone_suffix);
    try std.testing.expect(foreign == .pass);
    const custom = try redirects.decide(allocator, .{ .hostname = "agent.preview.invalid", .pathname = "/" }, ".preview.invalid");
    try std.testing.expectEqualStrings("https://github.com/smithersai/smithers/tree/main/packages/smithers/agent/docs", custom.redirect);
}

test "wildcard DNS proof is exact, expires, and forwards a failure only once" {
    const Fixture = struct {
        at: i64 = 0,
        lookups: usize = 0,
        forwarded: usize = 0,
        released: usize = 0,
        answer: enum { wildcard, other_host, expired, interrupted } = .wildcard,
        origin_failed: bool = false,

        fn now(context: ?*anyopaque, _: std.Io) i64 {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return 0));
            return fixture.at;
        }

        fn lookup(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, request: redirects.DnsRequest) redirects.TransportError!redirects.DnsReply {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.UpstreamUnreachable));
            if (!std.mem.eql(u8, request.hostname, "missing.smithers.sh") or !std.mem.eql(u8, request.endpoint, redirects.dns_url) or
                request.max_bytes != redirects.dns_max_bytes or request.timeout_ms != redirects.dns_timeout_ms) return error.UpstreamUnreachable;
            fixture.lookups += 1;
            return switch (fixture.answer) {
                .wildcard => .{ .status = 200, .body = "{\"Status\":0,\"Answer\":[{\"name\":\"missing.smithers.sh.\",\"type\":16,\"data\":\"\\\"smithers-unclaimed=docs-redirect\\\"\"}]}" },
                .other_host => .{ .status = 200, .body = "{\"Status\":0,\"Answer\":[{\"name\":\"unrelated.smithers.sh.\",\"type\":16,\"data\":\"\\\"smithers-unclaimed=docs-redirect\\\"\"}]}" },
                .expired => error.UpstreamTimeout,
                .interrupted => error.Canceled,
            };
        }

        fn forward(context: ?*anyopaque, _: std.Io, request: redirects.Request, _: redirects.RedirectMode) redirects.TransportError!redirects.Forwarded {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.UpstreamUnreachable));
            if (request.original != @as(*const anyopaque, fixture)) return error.UpstreamUnreachable;
            fixture.forwarded += 1;
            if (fixture.origin_failed) return error.UpstreamUnreachable;
            return .{ .status = 308, .response = fixture, .release = release };
        }

        fn release(context: ?*anyopaque, _: std.Io) void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return));
            fixture.released += 1;
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = .{};
    var cache: redirects.ProofCache = .{ .allocator = allocator };
    defer cache.deinit();
    const worker: redirects.Handler = .{
        .clock = .{ .context = &fixture, .now_millis = Fixture.now },
        .transport = .{ .context = &fixture, .lookup = Fixture.lookup, .forward = Fixture.forward },
        .cache = &cache,
    };
    const request: redirects.Request = .{ .hostname = "missing.smithers.sh", .pathname = "/", .original = &fixture };
    var disabled = try worker.handle(allocator, io, request, .{});
    try std.testing.expectEqual(@as(u16, 308), disabled.forwarded.status);
    disabled.deinit(io);
    try std.testing.expectEqual(@as(usize, 0), fixture.lookups);
    const enabled: redirects.Environment = .{ .unknown_slugs = "txt-marker" };
    const first = try worker.handle(allocator, io, request, enabled);
    try std.testing.expectEqualStrings(map.readme, first.redirect.location);
    try std.testing.expectEqual(@as(u16, 301), first.redirect.status);
    try std.testing.expectEqualStrings("public, max-age=3600", first.redirect.cache_control);
    fixture.answer = .other_host;
    fixture.at = redirects.cache_ttl_ms - 1;
    try std.testing.expect((try worker.handle(allocator, io, request, enabled)) == .redirect);
    try std.testing.expectEqual(@as(usize, 1), fixture.lookups);
    fixture.at = redirects.cache_ttl_ms;
    var reply = try worker.handle(allocator, io, request, enabled);
    try std.testing.expectEqual(@as(u16, 308), reply.forwarded.status);
    reply.deinit(io);
    try std.testing.expectEqual(@as(usize, 2), fixture.lookups);
    try std.testing.expectEqual(@as(usize, 2), fixture.released);
    fixture.at *= 2;
    fixture.answer = .expired;
    fixture.origin_failed = true;
    try std.testing.expect((try worker.handle(allocator, io, request, enabled)) == .bad_gateway);
    try std.testing.expectEqual(@as(usize, 3), fixture.forwarded);
    try std.testing.expectEqual(@as(usize, 0), cache.size(io));
    fixture.answer = .interrupted;
    try std.testing.expect((try worker.handle(allocator, io, request, enabled)) == .client_disconnected);
    try std.testing.expectEqual(@as(usize, 3), fixture.forwarded);
}
