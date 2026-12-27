//! The shared tier's configuration, wire decoding and refusals against the pin.
const std = @import("std");
const cache = @import("../step_cache.zig");
const failure_conformance = @import("failure_conformance.zig");

const Observed = failure_conformance.Observed;
const repeat = failure_conformance.repeat;
const RemoteCacheStore = cache.RemoteCacheStore;
const Setting = @FieldType(cache.Failure, "configuration");

/// Answers every request alike and keeps the last one it saw.
const Tier = struct {
    status: u16 = 200,
    body: []const u8 = "",
    refusal: ?RemoteCacheStore.Refusal = null,
    calls: usize = 0,
    headers: []const std.http.Header = &.{},

    fn client(tier: *Tier) RemoteCacheStore.HttpClient {
        return .{ .context = tier, .send_fn = send };
    }

    fn send(context: ?*const anyopaque, _: std.mem.Allocator, _: std.Io, request: RemoteCacheStore.Request) cache.CacheStoreError!RemoteCacheStore.Response {
        const tier: *Tier = @ptrCast(@alignCast(@constCast(context orelse return error.Unknown)));
        tier.calls += 1;
        tier.headers = request.headers;
        if (tier.refusal) |refusal| {
            request.refusal.?.* = refusal;
            return error.PersistenceFailed;
        }
        return .{ .status = tier.status, .body = tier.body };
    }
};

// Produced by RemoteCacheStore.make and a lookup's request URL at
// 22e35152356d4d1a9f46e8e93a26be620af7a1a6, under Node 22.
const roots = [_][2][]const u8{
    .{ "https://cache.example.com", "https://cache.example.com" },
    .{ "HTTPS://CACHE.Example.COM/Root///", "https://cache.example.com/Root" },
    .{ "https://cache.example.com:443/a//b/", "https://cache.example.com/a//b" },
    .{ "https://cache.example.com:0444", "https://cache.example.com:444" },
    .{ "https:\\\\cache.example.com\\a", "https://cache.example.com/a" },
    .{ "https:cache.example.com/a", "https://cache.example.com/a" },
    .{ "https:////cache.example.com/a", "https://cache.example.com/a" },
    .{ "https://cache.example.com/a/../b", "https://cache.example.com/b" },
    .{ "https://cache.example.com/a/./b/.", "https://cache.example.com/a/b" },
    .{ "https://cache.example.com/a/b/..", "https://cache.example.com/a" },
    .{ "https://cache.example.com/../../a", "https://cache.example.com/a" },
    .{ "https://cache.example.com/a/%2e%2E/b", "https://cache.example.com/b" },
    .{ "https://cache.example.com/a/.%2e/%2e/b", "https://cache.example.com/b" },
    .{ "https://cache.example.com/.../..a", "https://cache.example.com/.../..a" },
    .{ "https://cache.example.com/a//../b", "https://cache.example.com/a/b" },
    .{ "https://cache.example.com/a b\"<>`{}", "https://cache.example.com/a%20b%22%3C%3E%60%7B%7D" },
    .{ "https://cache.example.com/a|b^c[d]'%zz%2f", "https://cache.example.com/a|b^c[d]'%zz%2f" },
    .{ "https://cache.example.com/\xc3\xa9/\xf0\x9f\x98\x80", "https://cache.example.com/%C3%A9/%F0%9F%98%80" },
    .{ "https://b\xc3\xbccher.example/x", "https://xn--bcher-kva.example/x" },
    .{ "https://\xef\xbc\xa3\xef\xbc\xa1\xef\xbc\xa3\xef\xbc\xa8\xef\xbc\xa5\xe3\x80\x82example/x", "https://cache.example/x" },
    .{ "https://%63ache.example/x", "https://cache.example/x" },
    .{ "https://c_a~c!he.example", "https://c_a~c!he.example" },
    .{ "https://@cache.example.com/", "https://cache.example.com" },
    .{ "https://:@cache.example.com/", "https://cache.example.com" },
    .{ "https://cache.example.com/?#", "https://cache.example.com" },
    .{ "https://127.1/x", "https://127.0.0.1/x" },
    .{ "https://0x7F.1/x", "https://127.0.0.1/x" },
    .{ "https://017700000001/x", "https://127.0.0.1/x" },
    .{ "https://2130706433", "https://127.0.0.1" },
    .{ "https://1.2.3", "https://1.2.0.3" },
    .{ "https://0x", "https://0.0.0.0" },
    .{ "https://1.2.3.4.", "https://1.2.3.4" },
    .{ "https://a.1x", "https://a.1x" },
    .{ "https://[2001:DB8:0:0:1:0:0:1]/x", "https://[2001:db8::1:0:0:1]/x" },
    .{ "https://[1:0:0:2::3]", "https://[1:0:0:2::3]" },
    .{ "https://[::1.2.3.4]", "https://[::102:304]" },
    .{ "https://[1:2:3:4:5:6:7::]", "https://[1:2:3:4:5:6:7:0]" },
    .{ "https://[::]", "https://[::]" },
    .{ "http://localhost:80/x", "http://localhost/x" },
    .{ "http://a.LOCALHOST:8080", "http://a.localhost:8080" },
    .{ "http://127.1:9", "http://127.0.0.1:9" },
    .{ "http://[0:0:0:0:0:0:0:1]", "http://[::1]" },
};

const refused_roots = [_]struct { []const u8, Setting }{
    .{ "", .endpoint },
    .{ " https://cache.example.com", .options },
    .{ "https://cache.example.com/\xc2\xa0", .options },
    .{ "\xef\xbb\xbfhttps://cache.example.com", .options },
    .{ "https://cache.example.com/\x09a", .options },
    .{ "cache.example.com", .endpoint },
    .{ "/a", .endpoint },
    .{ "https://", .endpoint },
    .{ "https://:443", .endpoint },
    .{ "https://a<b", .endpoint },
    .{ "https://a%00b", .endpoint },
    .{ "https://a%zz", .endpoint },
    .{ "https://xn--", .endpoint },
    .{ "https://a\xc2\xad.example:x", .endpoint },
    .{ "https://cache.example.com:65536", .endpoint },
    .{ "https://256.1.1.1", .endpoint },
    .{ "https://1.2.3.4.5", .endpoint },
    .{ "https://a.09", .endpoint },
    .{ "https://4294967296", .endpoint },
    .{ "https://1..2", .endpoint },
    .{ "https://[1:2]", .endpoint },
    .{ "https://[::1", .endpoint },
    .{ "https://[::1]a", .endpoint },
    .{ "https://[1::2::3]", .endpoint },
    .{ "https://[::01.2.3.4]", .endpoint },
    .{ "https://[12345::]", .endpoint },
    .{ "https://[1:2:3:4:5:6:7:8:9]", .endpoint },
    .{ "https://[:1]", .endpoint },
    .{ "https://[1:]", .endpoint },
    .{ "http://cache.example.com", .protocol },
    .{ "http://localhost.", .protocol },
    .{ "http://localhost.example", .protocol },
    .{ "http://128.0.0.1", .protocol },
    .{ "http://[::2]", .protocol },
    .{ "ftp://cache.example.com", .protocol },
    .{ "file:///x", .protocol },
    .{ "http://user@cache.example.com", .protocol },
    .{ "https://user@cache.example.com", .authority },
    .{ "https://:pw@cache.example.com", .authority },
    .{ "https://a@b@cache.example.com", .authority },
    .{ "https://cache.example.com?a", .authority },
    .{ "https://cache.example.com/#a", .authority },
    .{ "https://cache.example.com??", .authority },
};

test "remote endpoints normalize and refuse as the pinned URL parser does" {
    const allocator = std.testing.allocator;
    var tier: Tier = .{};
    for (roots) |case| {
        var store = RemoteCacheStore.init(allocator, .{ .endpoint = case[0] }, tier.client(), .{}) catch |err| {
            std.debug.print("refused endpoint: {s}\n", .{case[0]});
            return err;
        };
        defer store.deinit();
        try std.testing.expectEqualStrings(case[1], store.options.endpoint);
    }
    for (refused_roots) |case| {
        var seen: Observed = .{};
        const made = RemoteCacheStore.init(allocator, .{ .endpoint = case[0], .failures = seen.reporter() }, tier.client(), .{});
        std.testing.expectError(error.InvalidCache, made) catch |err| {
            std.debug.print("admitted endpoint: {s}\n", .{case[0]});
            return err;
        };
        try seen.expectFailure(.{ .configuration = case[1] });
    }
    try std.testing.expectEqual(@as(usize, 0), tier.calls);
}

test "the endpoint bound counts UTF-16 units" {
    const allocator = std.testing.allocator;
    const prefix = "https://cache.example.com/";
    var tier: Tier = .{};
    const longest = try allocator.alloc(u8, prefix.len + 2 * (16 * 1024 - prefix.len) + 1);
    defer allocator.free(longest);
    @memcpy(longest[0..prefix.len], prefix);
    var at: usize = prefix.len;
    while (at + 1 < longest.len) : (at += 2) longest[at..][0..2].* = "\xc3\xa9".*;
    longest[at] = 'a';
    var store = try RemoteCacheStore.init(allocator, .{ .endpoint = longest[0..at] }, tier.client(), .{});
    store.deinit();
    var seen: Observed = .{};
    try std.testing.expectError(error.InvalidCache, RemoteCacheStore.init(allocator, .{ .endpoint = longest, .failures = seen.reporter() }, tier.client(), .{}));
    try seen.expect(.invalid_cache, "remote cache options is invalid");
}

test "remote options refuse each bad setting by name" {
    const allocator = std.testing.allocator;
    var tier: Tier = .{};
    const cases = [_]struct { RemoteCacheStore.Options, []const u8 }{
        .{ .{ .endpoint = "https://c.invalid", .request_timeout_ms = 0 }, "remote cache requestTimeout is invalid" },
        .{ .{ .endpoint = "https://c.invalid", .max_response_bytes = 0 }, "remote cache maxResponseBytes is invalid" },
        .{ .{ .endpoint = "https://c.invalid", .max_response_bytes = RemoteCacheStore.maximum_entry_bytes + 1 }, "remote cache maxResponseBytes is invalid" },
        .{ .{ .endpoint = "https://c.invalid", .headers = &.{.{ .name = "", .value = "x" }} }, "remote cache options is invalid" },
        .{ .{ .endpoint = "https://c.invalid", .headers = &.{.{ .name = "a b", .value = "x" }} }, "remote cache options is invalid" },
        .{ .{ .endpoint = "https://c.invalid", .headers = &.{.{ .name = "a", .value = "x\r\ny: z" }} }, "remote cache options is invalid" },
        .{ .{ .endpoint = "https://c.invalid", .headers = &.{.{ .name = "a", .value = "\xff" }} }, "remote cache options is invalid" },
        // The first refusal wins: options, then endpoint, then the numbers.
        .{ .{ .endpoint = "nowhere", .request_timeout_ms = 0 }, "remote cache endpoint is invalid" },
    };
    for (cases) |case| {
        var seen: Observed = .{};
        var options = case[0];
        options.failures = seen.reporter();
        try std.testing.expectError(error.InvalidCache, RemoteCacheStore.init(allocator, options, tier.client(), .{}));
        try seen.expect(.invalid_cache, case[1]);
    }
}

test "remote headers fold case, keep the last duplicate and outlive their input" {
    const allocator = std.testing.allocator;
    var tier: Tier = .{ .status = 404 };
    const long = repeat("\xc3\xa9", 16 * 1024);
    var token = "Bearer one".*;
    var store = try RemoteCacheStore.init(allocator, .{ .endpoint = "https://c.invalid", .headers = &.{
        .{ .name = "X-Key", .value = "first" },
        .{ .name = "Authorization", .value = &token },
        .{ .name = "x-kEY", .value = "last" },
        .{ .name = "x-long", .value = long },
    } }, tier.client(), .{});
    defer store.deinit();
    @memset(&token, '!');
    try std.testing.expectEqual(null, try store.service().get(allocator, std.testing.io, "k", .{}));
    try std.testing.expectEqual(@as(usize, 3), tier.headers.len);
    try std.testing.expectEqualStrings("x-key", tier.headers[0].name);
    try std.testing.expectEqualStrings("last", tier.headers[0].value);
    try std.testing.expectEqualStrings("authorization", tier.headers[1].name);
    try std.testing.expectEqualStrings("Bearer one", tier.headers[1].value);
    try std.testing.expectError(error.InvalidCache, RemoteCacheStore.init(allocator, .{
        .endpoint = "https://c.invalid",
        .headers = &.{.{ .name = "x-long", .value = long ++ "a" }},
    }, tier.client(), .{}));
}

fn wire(comptime over: struct {
    key: []const u8 = "\"key\"",
    result: []const u8 = "1",
    meta: []const u8 = "null",
    created: []const u8 = "5",
    run: []const u8 = "\"run\"",
    seq: []const u8 = "3",
    tail: []const u8 = "",
}) []const u8 {
    return "{\"keyDigest\":" ++ over.key ++ ",\"result\":" ++ over.result ++ ",\"meta\":" ++ over.meta ++ ",\"createdAtMs\":" ++ over.created ++
        ",\"recordedRunId\":" ++ over.run ++ ",\"recordedEventSeq\":" ++ over.seq ++ over.tail ++ "}";
}

const malformed_body = "the remote cache tier refused a lookup body";
const undecodable_body = "the remote cache tier refused a lookup body (ERR_ENCODING_INVALID_ENCODED_DATA)";
const unbounded_entry = "the remote cache tier returned an entry that is not a bounded CacheEntry";

// Produced by RemoteCacheStore.get over a fixed response at the same SHA. An
// admitted body lists its canonical result and its creation time.
const admitted_bodies = [_]struct { []const u8, []const u8, u64 }{
    .{ wire(.{}), "1", 5 },
    .{ "\xef\xbb\xbf" ++ wire(.{}), "1", 5 },
    .{ wire(.{ .tail = ",\"createdAtMs\":9" }), "1", 9 },
    .{ wire(.{ .result = "{\"a\":\"\\ud800\",\"a\":2}" }), "{\"a\":2}", 5 },
    .{ wire(.{ .created = "5.0" }), "1", 5 },
    .{ wire(.{ .created = "1e3" }), "1", 1000 },
    .{ wire(.{ .created = "-0" }), "1", 0 },
    .{ wire(.{ .created = "1e-400" }), "1", 0 },
    .{ wire(.{ .created = "9007199254740991" }), "1", 9007199254740991 },
    .{ wire(.{ .result = "\"\\ud83d\\ude00\"" }), "\"\xf0\x9f\x98\x80\"", 5 },
    .{ wire(.{ .result = "12345678901234567890" }), "12345678901234567000", 5 },
    .{ wire(.{ .result = repeat("[", 128) ++ "null" ++ repeat("]", 128) }), repeat("[", 128) ++ "null" ++ repeat("]", 128), 5 },
};

const refused_bodies = [_]struct { []const u8, cache.CacheStoreErrorCode, []const u8 }{
    .{ "", .persistence_failed, malformed_body },
    .{ "\xef\xbb\xbf\xef\xbb\xbf" ++ wire(.{}), .persistence_failed, malformed_body },
    .{ wire(.{}) ++ "x", .persistence_failed, malformed_body },
    .{ wire(.{ .result = "\"\xff\"" }), .persistence_failed, undecodable_body },
    .{ wire(.{ .result = "\"\xed\xa0\x80\"" }), .persistence_failed, undecodable_body },
    .{ "null", .decode_failed, unbounded_entry },
    .{ "[]", .decode_failed, unbounded_entry },
    .{ wire(.{ .tail = ",\"extra\":1" }), .decode_failed, unbounded_entry },
    .{ wire(.{ .seq = "\"3\"" }), .decode_failed, unbounded_entry },
    .{ wire(.{ .created = "\"5\"" }), .decode_failed, unbounded_entry },
    .{ wire(.{ .created = "-1" }), .decode_failed, unbounded_entry },
    .{ wire(.{ .created = "1.5" }), .decode_failed, unbounded_entry },
    .{ wire(.{ .created = "9007199254740992" }), .decode_failed, unbounded_entry },
    .{ wire(.{ .created = "1e400" }), .decode_failed, unbounded_entry },
    .{ wire(.{ .key = "[107,101,121]" }), .decode_failed, unbounded_entry },
    .{ wire(.{ .run = "[114]" }), .decode_failed, unbounded_entry },
    .{ wire(.{ .run = "\"\"" }), .decode_failed, unbounded_entry },
    .{ wire(.{ .run = "\"\\ud800\"" }), .decode_failed, unbounded_entry },
    .{ wire(.{ .result = "\"\\ud800\"" }), .decode_failed, unbounded_entry },
    .{ wire(.{ .meta = "{\"\\udfff\":1}" }), .decode_failed, unbounded_entry },
    .{ wire(.{ .result = "[-1e999]" }), .decode_failed, unbounded_entry },
    .{ wire(.{ .result = repeat("[", 129) ++ "null" ++ repeat("]", 129) }), .decode_failed, unbounded_entry },
    .{ wire(.{ .key = "\"a/b\"" }), .decode_failed, unbounded_entry },
    .{ wire(.{ .key = "\"other\"" }), .decode_failed, "the remote cache tier answered key with an entry for other" },
};

test "lookup bodies decode with exact JSON types and the last duplicate member" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tier: Tier = .{};
    var seen: Observed = .{};
    var store = try RemoteCacheStore.init(allocator, .{ .endpoint = "https://c.invalid", .failures = seen.reporter() }, tier.client(), .{});
    defer store.deinit();
    for (admitted_bodies) |case| {
        tier.body = case[0];
        var found = (try store.service().get(allocator, io, "key", .{})) orelse return error.TestUnexpectedResult;
        defer found.deinit();
        const result = try cache.encodeCanonical(allocator, found.value.result);
        defer allocator.free(result);
        try std.testing.expectEqualStrings(case[1], result);
        try std.testing.expectEqual(case[2], found.value.created_at_ms);
    }
    try std.testing.expectEqual(@as(usize, 0), seen.count);
    for (refused_bodies) |case| {
        tier.body = case[0];
        const err = if (store.service().get(allocator, io, "key", .{})) |_| return error.TestUnexpectedResult else |err| err;
        try std.testing.expectEqual(case[1], cache.errorCode(err).?);
        try seen.expect(case[1], case[2]);
    }
}

test "each remote refusal reports the pinned message for its operation" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tier: Tier = .{};
    var seen: Observed = .{};
    var remote = try RemoteCacheStore.init(allocator, .{
        .endpoint = "https://c.invalid",
        .max_response_bytes = 100,
        .failures = seen.reporter(),
    }, tier.client(), .{});
    defer remote.deinit();
    const store = remote.service();
    const entry: cache.CacheEntry = .{ .key_digest = "k", .result = .null, .meta = .null, .created_at_ms = 0, .recorded_by = .{ .run_id = "r", .event_seq = 0 } };
    const unsafe: cache.RecordedBy = .{ .run_id = "r", .event_seq = 1 << 53 };

    try std.testing.expectError(error.InvalidCache, store.get(allocator, io, "", .{ .recorded_by = unsafe }));
    try seen.expect(.invalid_cache, "keyDigest violates the cache-key contract");
    try std.testing.expectError(error.InvalidCache, store.get(allocator, io, "k", .{ .recorded_by = unsafe, .max_age_ms = std.math.maxInt(u64) }));
    try seen.expect(.invalid_cache, "recordedBy violates the provenance contract");
    try std.testing.expectError(error.InvalidCache, store.get(allocator, io, "k", .{ .max_age_ms = std.math.maxInt(u64) }));
    try seen.expect(.invalid_cache, "maxAgeMs must be a non-negative safe integer");
    try std.testing.expectError(error.InvalidCache, store.evict(allocator, io, "k", .{ .if_recorded_by = unsafe }));
    try seen.expect(.invalid_cache, "eviction fence violates the provenance contract");
    try std.testing.expectError(error.InvalidCache, store.sweepExpired(allocator, io, std.math.maxInt(u64), .{}));
    try seen.expect(.invalid_cache, "olderThanMs must be a non-negative safe integer");
    try std.testing.expectEqual(@as(usize, 0), tier.calls);

    tier.status = 302;
    try std.testing.expectError(error.PersistenceFailed, store.get(allocator, io, "k", .{}));
    try seen.expect(.persistence_failed, "the remote cache tier answered a lookup with HTTP 302");
    tier.status = 500;
    try std.testing.expectError(error.PersistenceFailed, store.put(allocator, io, entry));
    try seen.expect(.persistence_failed, "the remote cache tier answered a publication with HTTP 500");
    try std.testing.expectError(error.PersistenceFailed, store.evict(allocator, io, "k", .{}));
    try seen.expect(.persistence_failed, "the remote cache tier answered an eviction with HTTP 500");
    tier.status = 200;
    tier.body = repeat("1", 101);
    try std.testing.expectError(error.PersistenceFailed, store.get(allocator, io, "k", .{}));
    try seen.expect(.persistence_failed, "the remote cache tier returned 101 bytes, past the 100-byte bound");

    tier.refusal = .{ .request = .{ .tag = .TransportError, .code = "ECONNREFUSED" } };
    try std.testing.expectError(error.PersistenceFailed, store.get(allocator, io, "k", .{}));
    try seen.expect(.persistence_failed, "the remote cache tier refused a lookup (TransportError ECONNREFUSED)");
    try std.testing.expectError(error.PersistenceFailed, store.put(allocator, io, entry));
    try seen.expect(.persistence_failed, "the remote cache tier refused a publication (TransportError ECONNREFUSED)");
    // A transport's own text never reaches a public message.
    tier.refusal = .{ .request = .{ .tag = .TransportError, .code = "token=hunter2" } };
    try std.testing.expectError(error.PersistenceFailed, store.evict(allocator, io, "k", .{}));
    try seen.expect(.persistence_failed, "the remote cache tier refused an eviction (TransportError)");
    tier.refusal = .{ .request = null };
    try std.testing.expectError(error.PersistenceFailed, store.evict(allocator, io, "k", .{}));
    try seen.expect(.persistence_failed, "the remote cache tier refused an eviction");
    tier.refusal = .deadline;
    try std.testing.expectError(error.PersistenceFailed, store.get(allocator, io, "k", .{}));
    try seen.expect(.persistence_failed, "the remote cache tier did not finish within its configured deadline");
}

test "a shared lookup releases everything when an allocation fails" {
    const Check = struct {
        fn run(allocator: std.mem.Allocator, body: []const u8) !void {
            var tier: Tier = .{ .body = body };
            var remote = try RemoteCacheStore.init(allocator, .{
                .endpoint = "https://b\xc3\xbccher.example/a/../b c",
                .headers = &.{ .{ .name = "A", .value = "1" }, .{ .name = "a", .value = "2" } },
            }, tier.client(), .{});
            defer remote.deinit();
            var found = (try remote.service().get(allocator, std.testing.io, "key", .{})).?;
            found.deinit();
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Check.run, .{wire(.{ .result = "{\"b\":[1,2.5],\"a\":\"x\"}" })});
}
