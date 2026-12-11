//! Pinned retired documentation routes and bounded DNS ownership proof.
const std = @import("std");
const json = @import("../rpc/json.zig");
const map = @import("redirect_map.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const zone_suffix = ".smithers.sh";
pub const unclaimed_marker = "smithers-unclaimed=docs-redirect";
pub const dns_url = "https://cloudflare-dns.com/dns-query";
pub const dns_max_bytes = 65_536;
pub const dns_timeout_ms = 2_000;
pub const cache_ttl_ms = 300_000;
pub const max_cache_entries = 1024;
pub const max_path_bytes = 16 * 1024;
const api_path = "/reference/api/";

pub const Environment = struct {
    suffix: []const u8 = zone_suffix,
    unknown_slugs: ?[]const u8 = null,
};

pub const Request = struct {
    /// The transport's parsed HTTP URL components. The hostname excludes
    /// the port and is lowercase. Path dot segments are already resolved.
    hostname: []const u8,
    pathname: []const u8,
    /// Opaque original request borrowed through the forwarding callback.
    original: ?*const anyopaque = null,
};

pub const Decision = union(enum) { redirect: []const u8, unknown_slug: []const u8, pass };

pub fn decide(allocator: Allocator, request: Request, suffix: []const u8) Allocator.Error!Decision {
    const host = request.hostname;
    if (host.len > 253 or suffix.len == 0 or suffix[0] != '.' or !std.mem.endsWith(u8, host, suffix)) return .pass;
    const label = host[0 .. host.len - suffix.len];
    if (!validLabel(label)) return .pass;
    const site = find(map.Site, map.sites[0..], "label", label) orelse return .{ .unknown_slug = host };
    const path = (try pageKey(allocator, request.pathname)) orelse return .{ .redirect = site.folder };
    defer allocator.free(path);
    if (find(map.Page, site.pages, "path", path)) |page| return .{ .redirect = page.location };
    if (std.mem.startsWith(u8, path, api_path)) {
        if (find(map.Page, site.pages, "path", api_path)) |page| return .{ .redirect = page.location };
    }
    return .{ .redirect = site.folder };
}

/// The caller owns the decoded key. Malformed escaping cannot select a page.
pub fn pageKey(allocator: Allocator, pathname: []const u8) Allocator.Error!?[]u8 {
    if (pathname.len == 0 or pathname.len > max_path_bytes or pathname[0] != '/') return null;
    var path: std.ArrayList(u8) = .empty;
    defer path.deinit(allocator);
    try path.ensureTotalCapacity(allocator, pathname.len);
    var index: usize = 0;
    while (index < pathname.len) {
        const byte = pathname[index];
        index += 1;
        if (byte != '%') {
            path.appendAssumeCapacity(byte);
            continue;
        }
        if (pathname.len - index < 2) return null;
        const high = std.fmt.charToDigit(pathname[index], 16) catch return null;
        const low = std.fmt.charToDigit(pathname[index + 1], 16) catch return null;
        path.appendAssumeCapacity(high * 16 + low);
        index += 2;
    }
    if (!std.unicode.utf8ValidateSlice(path.items)) return null;
    if (std.mem.endsWith(u8, path.items, "/index.html")) path.items.len -= "index.html".len;
    if (!std.mem.endsWith(u8, path.items, "/")) try path.append(allocator, '/');
    return try path.toOwnedSlice(allocator);
}

fn find(comptime T: type, entries: []const T, comptime field: []const u8, name: []const u8) ?T {
    const Compare = struct {
        fn order(candidate: []const u8, entry: T) std.math.Order {
            return std.mem.order(u8, candidate, @field(entry, field));
        }
    };
    const index = std.sort.binarySearch(T, entries, name, Compare.order) orelse return null;
    return entries[index];
}

fn validLabel(label: []const u8) bool {
    if (label.len == 0 or label.len > 63 or label[0] == '-' or label[label.len - 1] == '-') return false;
    for (label) |byte| switch (byte) {
        'a'...'z', '0'...'9', '-' => {},
        else => return false,
    };
    return true;
}

pub fn answerIsUnclaimed(hostname: []const u8, body: json.Json) bool {
    if (body != .object or (integer(body.object.get("Status")) orelse -1) != 0) return false;
    const answers = body.object.get("Answer") orelse return false;
    if (answers != .array) return false;
    for (answers.array.items) |entry| {
        if (entry != .object or (integer(entry.object.get("type")) orelse -1) != 16) continue;
        const name = entry.object.get("name") orelse continue;
        const data = entry.object.get("data") orelse continue;
        if (name != .string or data != .string) continue;
        const absolute = std.mem.endsWith(u8, name.string, ".");
        if (std.mem.eql(u8, hostname, name.string[0 .. name.string.len - @intFromBool(absolute)]) and
            std.mem.eql(u8, data.string, "\"" ++ unclaimed_marker ++ "\"")) return true;
    }
    return false;
}

fn integer(member: ?json.Json) ?i64 {
    return json.integer(member orelse return null) catch |err| switch (err) {
        error.InvalidPayload => null,
    };
}

pub const Clock = struct {
    context: ?*anyopaque,
    now_millis: *const fn (?*anyopaque, Io) i64,
};

pub const TransportError = Allocator.Error || Io.Cancelable || error{ UpstreamTimeout, UpstreamUnreachable, BodyTooLarge, BodyUnreadable, BodyNotJson };
pub const RedirectMode = enum { manual };
pub const DnsRequest = struct {
    hostname: []const u8,
    endpoint: []const u8 = dns_url,
    max_bytes: usize = dns_max_bytes,
    timeout_ms: u32 = dns_timeout_ms,
    redirect: RedirectMode = .manual,
};
pub const DnsReply = struct { status: u16, body: []const u8 };

pub const Forwarded = struct {
    status: u16,
    response: ?*anyopaque,
    release: *const fn (?*anyopaque, Io) void,
};

pub const Transport = struct {
    context: ?*anyopaque,
    /// Uses the fixed TXT endpoint, honors the bounds, and closes the body
    /// before returning. Returned bytes belong to the supplied request arena.
    lookup: *const fn (?*anyopaque, Allocator, Io, DnsRequest) TransportError!DnsReply,
    /// Forwards the original request unchanged and returns its response scope.
    forward: *const fn (?*anyopaque, Io, Request, RedirectMode) TransportError!Forwarded,
};

pub const Stage = enum { dns, origin };
pub const Observer = struct {
    context: ?*anyopaque,
    failed: *const fn (?*anyopaque, Stage, TransportError) void,
};

pub const Result = union(enum) {
    redirect: struct { location: []const u8, status: u16 = 301, cache_control: []const u8 = "public, max-age=3600" },
    forwarded: Forwarded,
    bad_gateway,
    client_disconnected,

    pub fn status(result: Result) u16 {
        return switch (result) {
            .redirect => |reply| reply.status,
            .forwarded => |reply| reply.status,
            .bad_gateway => 502,
            .client_disconnected => 499,
        };
    }

    pub fn deinit(result: *Result, io: Io) void {
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        if (result.* == .forwarded) result.forwarded.release(result.forwarded.response, io);
        result.* = undefined;
    }
};

pub const Handler = struct {
    transport: Transport,
    clock: Clock,
    cache: *ProofCache,
    observer: ?Observer = null,

    pub fn handle(handler: Handler, allocator: Allocator, io: Io, request: Request, env: Environment) Allocator.Error!Result {
        return handler.route(allocator, io, request, env) catch |err| switch (err) {
            error.Canceled => .client_disconnected,
            error.OutOfMemory => return error.OutOfMemory,
        };
    }

    fn route(handler: Handler, allocator: Allocator, io: Io, request: Request, env: Environment) (Allocator.Error || Io.Cancelable)!Result {
        try io.checkCancel();
        switch (try decide(allocator, request, env.suffix)) {
            .redirect => |location| return .{ .redirect = .{ .location = location } },
            .unknown_slug => |host| {
                const setting = env.unknown_slugs orelse "";
                if (std.mem.eql(u8, setting, "txt-marker") and try handler.unclaimed(allocator, io, host))
                    return .{ .redirect = .{ .location = map.readme } };
            },
            .pass => {},
        }
        const forwarded = handler.transport.forward(handler.transport.context, io, request, .manual) catch |err| switch (err) {
            error.Canceled, error.OutOfMemory => |host| return host,
            else => {
                if (handler.observer) |observer| observer.failed(observer.context, .origin, err);
                return .bad_gateway;
            },
        };
        return .{ .forwarded = forwarded };
    }

    fn unclaimed(handler: Handler, allocator: Allocator, io: Io, host: []const u8) (Allocator.Error || Io.Cancelable)!bool {
        const now = handler.clock.now_millis(handler.clock.context, io);
        if (try handler.cache.get(io, host, now)) |answer| return answer;
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const accepted = handler.lookup(scratch.allocator(), io, host) catch |err| switch (err) {
            error.Canceled, error.OutOfMemory => |host_error| return host_error,
            else => {
                if (handler.observer) |observer| observer.failed(observer.context, .dns, err);
                return false;
            },
        };
        try handler.cache.put(io, host, now, accepted);
        return accepted;
    }

    fn lookup(handler: Handler, allocator: Allocator, io: Io, host: []const u8) TransportError!bool {
        const reply = try handler.transport.lookup(handler.transport.context, allocator, io, .{ .hostname = host });
        if (reply.status < 200 or reply.status >= 300) return false;
        if (reply.body.len > dns_max_bytes) return error.BodyTooLarge;
        var decoded = json.parse(allocator, reply.body, .{ .max_frame = dns_max_bytes, .max_depth = 64, .max_tokens = dns_max_bytes }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.BodyNotJson,
        };
        defer decoded.deinit();
        return answerIsUnclaimed(host, decoded.value);
    }
};

test "wildcard proof entries are bounded and evicted in access order" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var cache: ProofCache = .{ .allocator = allocator };
    defer cache.deinit();
    for (0..max_cache_entries) |index| {
        var buffer: [64]u8 = undefined;
        try cache.put(io, try std.fmt.bufPrint(&buffer, "n{d}.smithers.sh", .{index}), 0, false);
    }
    try std.testing.expectEqual(@as(?bool, false), try cache.get(io, "n0.smithers.sh", 1));
    try cache.put(io, "fresh.smithers.sh", 100, true);
    try std.testing.expectEqual(@as(?bool, null), try cache.get(io, "n1.smithers.sh", 100));
    try std.testing.expectEqual(max_cache_entries, cache.size(io));
    try cache.put(io, "later.smithers.sh", cache_ttl_ms, true);
    try std.testing.expectEqual(@as(usize, 2), cache.size(io));
    try std.testing.expectEqual(@as(?bool, true), try cache.get(io, "fresh.smithers.sh", cache_ttl_ms));
}

pub const ProofCache = struct {
    allocator: Allocator,
    mutex: Io.Mutex = .init,
    entries: std.StringArrayHashMapUnmanaged(Entry) = .empty,

    const Entry = struct { answer: bool, expires: i64 };

    pub fn size(cache: *ProofCache, io: Io) usize {
        cache.mutex.lockUncancelable(io);
        defer cache.mutex.unlock(io);
        return cache.entries.count();
    }

    /// All handlers borrowing this cache must have closed.
    pub fn deinit(cache: *ProofCache) void {
        for (cache.entries.keys()) |host| cache.allocator.free(host);
        cache.entries.deinit(cache.allocator);
        cache.* = undefined;
    }

    fn get(cache: *ProofCache, io: Io, host: []const u8, now: i64) Io.Cancelable!?bool {
        try cache.mutex.lock(io);
        defer cache.mutex.unlock(io);
        const index = cache.entries.getIndex(host) orelse return null;
        const entry = cache.entries.values()[index];
        const owned = cache.entries.keys()[index];
        cache.entries.orderedRemoveAt(index);
        if (entry.expires <= now) {
            cache.allocator.free(owned);
            return null;
        }
        cache.entries.putAssumeCapacity(owned, entry);
        return entry.answer;
    }

    fn put(cache: *ProofCache, io: Io, host: []const u8, now: i64, answer: bool) (Allocator.Error || Io.Cancelable)!void {
        try cache.mutex.lock(io);
        defer cache.mutex.unlock(io);
        const entry: Entry = .{ .answer = answer, .expires = now +| cache_ttl_ms };
        if (cache.entries.getIndex(host)) |index| {
            const owned = cache.entries.keys()[index];
            cache.entries.orderedRemoveAt(index);
            cache.entries.putAssumeCapacity(owned, entry);
            return;
        }
        const owned = try cache.allocator.dupe(u8, host);
        errdefer cache.allocator.free(owned);
        try cache.entries.ensureTotalCapacity(cache.allocator, @min(cache.entries.count() + 1, max_cache_entries));
        if (cache.entries.count() == max_cache_entries) {
            var index = cache.entries.count();
            while (index > 0) {
                index -= 1;
                if (cache.entries.values()[index].expires <= now) cache.evict(index);
            }
            if (cache.entries.count() == max_cache_entries) cache.evict(0);
        }
        cache.entries.putAssumeCapacity(owned, entry);
    }

    fn evict(cache: *ProofCache, index: usize) void {
        const owned = cache.entries.keys()[index];
        cache.entries.orderedRemoveAt(index);
        cache.allocator.free(owned);
    }
};
