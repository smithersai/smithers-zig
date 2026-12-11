const std = @import("std");
const cache = @import("../step_cache.zig");
const engine_store = @import("../engine_store.zig");

test "step cache records immutable provenance beside a first-writer-wins head" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const file: engine_store.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    const store: cache.SnapshotStore = .{ .storage = file.service(), .namespace = "steps" };
    const first = try std.json.parseFromSlice(std.json.Value, allocator, "{\"z\":2,\"a\":1}", .{});
    defer first.deinit();
    const second = try std.json.parseFromSlice(std.json.Value, allocator, "{\"a\":1,\"z\":2}", .{});
    defer second.deinit();
    const by_a: cache.RecordedBy = .{ .run_id = "a", .event_seq = 0 };
    const by_b: cache.RecordedBy = .{ .run_id = "b", .event_seq = 0 };
    const by_c: cache.RecordedBy = .{ .run_id = "c", .event_seq = 0 };
    var entry: cache.CacheEntry = .{
        .key_digest = "key1_abc",
        .result = first.value,
        .meta = .{ .string = "first" },
        .created_at_ms = 0,
        .recorded_by = by_a,
    };
    try std.testing.expectEqual(cache.PutResult.inserted, try store.service().put(allocator, io, entry));
    entry.meta = .{ .string = "retry changes provenance bytes" };
    try std.testing.expectEqual(cache.PutResult.conflict, try store.service().put(allocator, io, entry));
    entry.recorded_by = by_b;
    entry.result = second.value;
    entry.created_at_ms = 20;
    try std.testing.expectEqual(cache.PutResult.existing_same, try store.service().put(allocator, io, entry));
    entry.recorded_by = by_c;
    entry.result = .{ .integer = 4 };
    try std.testing.expectEqual(cache.PutResult.conflict, try store.service().put(allocator, io, entry));

    const reopened: cache.SnapshotStore = .{ .storage = file.service(), .namespace = "steps" };
    var original = (try reopened.service().get(allocator, io, entry.key_digest, .{})).?;
    defer original.deinit();
    try std.testing.expect(original.value.recorded_by.eql(by_a));
    try std.testing.expect(!(try reopened.service().evict(allocator, io, entry.key_digest, .{ .if_recorded_by = by_b })));
    try std.testing.expect(try reopened.service().evict(allocator, io, entry.key_digest, .{ .if_recorded_by = by_a }));
    try std.testing.expect((try reopened.service().get(allocator, io, entry.key_digest, .{})) == null);
    var recorded = (try reopened.service().get(allocator, io, entry.key_digest, .{ .recorded_by = by_c })).?;
    defer recorded.deinit();
    try std.testing.expectEqual(@as(i64, 4), recorded.value.result.integer);
    const candidate: cache.RecordedRef = .{ .key_digest = entry.key_digest, .recorded_by = by_b };
    try std.testing.expectError(error.InvalidCache, reopened.rebuildHeads(allocator, io, &.{ candidate, candidate }));
    try std.testing.expectEqual(@as(usize, 1), try reopened.rebuildHeads(allocator, io, &.{candidate}));
    var rebuilt = (try reopened.service().get(allocator, io, entry.key_digest, .{})).?;
    defer rebuilt.deinit();
    try std.testing.expect(rebuilt.value.recorded_by.eql(by_b));
}

test "expiry is a read policy and failed reference checks roll back the entire sweep" {
    const Test = struct {
        fn now(_: ?*const anyopaque, _: std.Io) i64 {
            return 100;
        }

        fn reject(_: ?*anyopaque, _: std.Io, _: cache.RecordedRef) cache.CacheStoreError!bool {
            return error.PersistenceFailed;
        }

        fn approve(_: ?*anyopaque, _: std.Io, _: cache.RecordedRef) cache.CacheStoreError!bool {
            return true;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const file: engine_store.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    const storage: cache.SnapshotStore = .{ .storage = file.service(), .namespace = "steps", .clock = .{ .now_fn = Test.now } };
    const store = storage.service();
    const old: cache.RecordedBy = .{ .run_id = "old", .event_seq = 1 };
    var entry: cache.CacheEntry = .{
        .key_digest = "abc",
        .result = .null,
        .meta = .null,
        .created_at_ms = 49,
        .recorded_by = old,
    };
    _ = try store.put(allocator, io, entry);
    try std.testing.expect((try store.get(allocator, io, "abc", .{ .max_age_ms = 50 })) == null);
    try std.testing.expectError(error.PersistenceFailed, store.sweepExpired(allocator, io, 50, .{
        .can_reclaim_recorded = .{ .context = null, .allowed_fn = Test.reject },
    }));
    var preserved = (try store.get(allocator, io, "abc", .{})).?;
    defer preserved.deinit();
    try std.testing.expectEqual(@as(usize, 1), try store.sweepExpired(allocator, io, 50, .{}));
    try std.testing.expect((try store.get(allocator, io, "abc", .{})) == null);
    entry.recorded_by = .{ .run_id = "new", .event_seq = 0 };
    entry.created_at_ms = 50;
    _ = try store.put(allocator, io, entry);
    try std.testing.expect((try store.get(allocator, io, "abc", .{ .recorded_by = old, .max_age_ms = 50 })) == null);
    try std.testing.expectEqual(@as(usize, 0), try store.sweepExpired(allocator, io, 50, .{
        .can_reclaim_recorded = .{ .context = null, .allowed_fn = Test.approve },
    }));
    var fallback = (try store.get(allocator, io, "abc", .{ .recorded_by = old, .max_age_ms = 50 })).?;
    defer fallback.deinit();
    try std.testing.expect(fallback.value.recorded_by.eql(entry.recorded_by));
}

test "shared lookup imports only a head and deferred publication leaves the shared tier untouched" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const file: engine_store.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    const local: cache.SnapshotStore = .{ .storage = file.service(), .namespace = "local" };
    const remote: cache.SnapshotStore = .{ .storage = file.service(), .namespace = "remote" };
    const combined: cache.CombinedCacheStore = .{ .local = local.service(), .remote = remote.service(), .publication = .deferred };
    var entry: cache.CacheEntry = .{
        .key_digest = "shared",
        .result = .{ .integer = 9 },
        .meta = .null,
        .created_at_ms = 0,
        .recorded_by = .{ .run_id = "foreign", .event_seq = 16 },
    };
    _ = try remote.service().put(allocator, io, entry);
    var shared = (try combined.service().get(allocator, io, "shared", .{ .recorded_by = entry.recorded_by })).?;
    defer shared.deinit();
    try std.testing.expectEqual(@as(i64, 9), shared.value.result.integer);
    try std.testing.expect(try combined.service().evict(allocator, io, "shared", .{}));
    try std.testing.expect((try local.service().get(allocator, io, "shared", .{ .recorded_by = entry.recorded_by })) == null);
    var untouched = (try remote.service().get(allocator, io, "shared", .{})).?;
    defer untouched.deinit();
    entry.key_digest = "deferred";
    _ = try combined.service().put(allocator, io, entry);
    try std.testing.expect((try remote.service().get(allocator, io, "deferred", .{})) == null);
}

test "admission rejects malformed keys, non-finite numbers and circular JSON" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.InvalidCache, cache.validateKey("../ac"));
    try std.testing.expectError(error.InvalidCache, cache.validateRecordedBy(.{ .run_id = "run\x00id", .event_seq = 0 }));
    try std.testing.expectError(error.InvalidCache, cache.encodeCanonical(allocator, .{ .float = std.math.nan(f64) }));
    var cycle: std.json.Array = .init(allocator);
    defer cycle.deinit();
    try cycle.append(.null);
    cycle.items[0] = .{ .array = cycle };
    try std.testing.expectError(error.InvalidCache, cache.encodeCanonical(allocator, .{ .array = cycle }));
}

test "remote cache preserves URL paths, provenance selectors and canonical wire bytes" {
    const Http = struct {
        calls: *usize,
        status: *u16,
        body: *[]const u8,

        fn send(context: ?*const anyopaque, _: std.mem.Allocator, _: std.Io, request: cache.RemoteCacheStore.Request) cache.CacheStoreError!cache.RemoteCacheStore.Response {
            const server: *const @This() = @ptrCast(@alignCast(context orelse return error.Unknown));
            server.calls.* += 1;
            if (request.deadline != .deadline) return error.Unknown;
            const expected = switch (request.method) {
                .GET, .DELETE => "https://cache.invalid/a//b/ac/key_abc?recordedRunId=a+%26%2F%3F&recordedEventSeq=3",
                .PUT => "https://cache.invalid/a//b/ac/key_abc",
                else => return error.Unknown,
            };
            if (!std.mem.eql(u8, expected, request.url)) return error.Unknown;
            if (request.method == .PUT) {
                const body = request.body orelse return error.Unknown;
                const canonical = "{\"createdAtMs\":0,\"keyDigest\":\"key_abc\",\"meta\":null,\"recordedEventSeq\":3,\"recordedRunId\":\"a &/?\",\"result\":{\"a\":2,\"b\":1}}";
                if (!std.mem.eql(u8, canonical, body)) return error.Unknown;
            }
            return .{ .status = server.status.*, .body = server.body.* };
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var calls: usize = 0;
    var status: u16 = 201;
    var body: []const u8 = "";
    const mock: Http = .{ .calls = &calls, .status = &status, .body = &body };
    const client: cache.RemoteCacheStore.HttpClient = .{ .context = &mock, .send_fn = Http.send };
    try std.testing.expectError(error.InvalidCache, cache.RemoteCacheStore.init(allocator, .{ .endpoint = "http://cache.invalid" }, client, .{}));
    try std.testing.expectError(error.InvalidCache, cache.RemoteCacheStore.init(allocator, .{ .endpoint = "https://user@cache.invalid" }, client, .{}));
    var remote = try cache.RemoteCacheStore.init(allocator, .{ .endpoint = "https://cache.invalid/a//b///" }, client, .{});
    defer remote.deinit();
    const svc = remote.service();
    const by: cache.RecordedBy = .{ .run_id = "a &/?", .event_seq = 3 };
    const input = try std.json.parseFromSlice(std.json.Value, allocator, "{\"b\":1,\"a\":2}", .{});
    defer input.deinit();
    const entry: cache.CacheEntry = .{
        .key_digest = "key_abc",
        .result = input.value,
        .meta = .null,
        .created_at_ms = 0,
        .recorded_by = by,
    };
    try std.testing.expectEqual(cache.PutResult.inserted, try svc.put(allocator, io, entry));
    status = 409;
    try std.testing.expectEqual(cache.PutResult.conflict, try svc.put(allocator, io, entry));
    status = 200;
    body = "{\"keyDigest\":\"key_abc\",\"recordedRunId\":\"a &/?\",\"recordedEventSeq\":3,\"createdAtMs\":0,\"result\":2,\"meta\":null}";
    var found = (try svc.get(allocator, io, "key_abc", .{ .recorded_by = by })).?;
    defer found.deinit();
    try std.testing.expectEqual(@as(i64, 2), found.value.result.integer);
    body = "{\"keyDigest\":\"wrong\",\"recordedRunId\":\"a &/?\",\"recordedEventSeq\":3,\"createdAtMs\":0,\"result\":2,\"meta\":null}";
    try std.testing.expectError(error.DecodeFailed, svc.get(allocator, io, "key_abc", .{ .recorded_by = by }));
    body = "{";
    try std.testing.expectError(error.PersistenceFailed, svc.get(allocator, io, "key_abc", .{ .recorded_by = by }));
    status = 302;
    try std.testing.expectError(error.PersistenceFailed, svc.get(allocator, io, "key_abc", .{ .recorded_by = by }));
    status = 404;
    try std.testing.expect(!(try svc.evict(allocator, io, "key_abc", .{ .if_recorded_by = by })));
    try std.testing.expectError(error.InvalidCache, svc.evict(allocator, io, "../", .{}));
    try std.testing.expectEqual(@as(usize, 7), calls);
}

test "native transport reads a bounded cache response over loopback" {
    const Server = struct {
        fn run(listener: *std.Io.net.Server, io: std.Io) !void {
            const stream = try listener.accept(io);
            defer stream.close(io);
            var reader_buffer: [2048]u8 = undefined;
            var writer_buffer: [2048]u8 = undefined;
            var reader = stream.reader(io, &reader_buffer);
            var writer = stream.writer(io, &writer_buffer);
            var server: std.http.Server = .init(&reader.interface, &writer.interface);
            var request = try server.receiveHead();
            try std.testing.expectEqualStrings("/ac/test", request.head.target);
            try request.respond(
                "{\"keyDigest\":\"test\",\"recordedRunId\":\"loopback\",\"recordedEventSeq\":0,\"createdAtMs\":0,\"result\":1,\"meta\":null}",
                .{ .keep_alive = false },
            );
        }
    };
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const address = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var listener = try address.listen(io, .{});
    defer listener.deinit(io);
    const endpoint = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}", .{listener.socket.address.getPort()});
    defer allocator.free(endpoint);
    var worker = try io.concurrent(Server.run, .{ &listener, io });
    defer {
        _ = worker.cancel(io) catch |err| switch (err) {
            error.Canceled => {},
            else => std.log.err("loopback cache worker failed: {t}", .{err}),
        };
    }
    var http: std.http.Client = .{ .allocator = allocator, .io = io };
    defer http.deinit();
    var remote = try cache.RemoteCacheStore.init(allocator, .{ .endpoint = endpoint, .request_timeout_ms = 2_000 }, cache.http.fromClient(&http), .{});
    defer remote.deinit();
    var found = (try remote.service().get(allocator, io, "test", .{})).?;
    defer found.deinit();
    try std.testing.expectEqual(@as(i64, 1), found.value.result.integer);
    try worker.await(io);
}
