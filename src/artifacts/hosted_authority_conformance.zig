//! Loopback fixtures from the pinned result-only Worker credential contract.
const std = @import("std");
const authority = @import("hosted_authority.zig");
const artifacts = @import("../artifacts.zig");
const build_policy = @import("../build_infra/policy.zig");
const http = @import("http_server.zig");
const remote = @import("remote.zig");
const r2 = @import("r2.zig");

const Io = std.Io;
const Error = artifacts.ArtifactStoreError;
const gpa = std.testing.allocator;
const rt = artifacts.runtime(std.testing.io, .standard);
const namespace = "fixtures/hosted";
const fixture_read = "synthetic-read-Fixture-7890";
const fixture_write = "synthetic-write-Fixture-1234";
// Pinned presentedCredential oracle from the Worker, executed in Node 26.
const read_hash = "b32923ec17800bf553336604cacbdb7bf8b2f0f1f68a4aef480c7b6f0c855608";
const write_hash = "95b92765d123631a74d21641f3b1bb67ebe402ad08ba1290914346c3e8ca728f";
const default: authority.Config = .{ .namespace = namespace, .read_token_hash = read_hash, .write_token_hash = write_hash };
const read_header: remote.Header = .{ .name = "aUtHoRiZaTiOn", .value = " \tbEaReR   " ++ fixture_read ++ "\t " };
const write_header: remote.Header = .{ .name = "authorization", .value = "Bearer " ++ fixture_write };
const json: remote.Header = .{ .name = "Content-Type", .value = "application/json" };
const bearer_challenge = "Bearer realm=\"smithers-build-cache\"";

test "hosted authority makes all unverified credentials indistinguishable and ignores request proof" {
    var auth = try authority.Authority.init(gpa, .standard, default);
    defer auth.deinit();
    var blobs = artifacts.memory.MemoryStore.init(gpa);
    defer blobs.deinit();
    var srv = try http.Server.init(namespace, .{ .memory = &blobs }, auth.service(), auth.budget(), .{});
    var too_long: [build_policy.max_token_bytes + 8]u8 = undefined;
    @memcpy(too_long[0..7], "Bearer ");
    @memset(too_long[7..], 'x');
    var hostile: [16 * 1024 + 1]u8 = undefined;
    @memset(&hostile, 'z');
    const fake_proof = enum { writer }.writer;
    for ([_][]const remote.Header{
        &.{},
        &.{.{ .name = "authorization", .value = "" }},
        &.{.{ .name = "authorization", .value = fixture_read }},
        &.{.{ .name = "authorization", .value = "Basic " ++ fixture_read }},
        &.{.{ .name = "authorization", .value = "Bearer\t" ++ fixture_read }},
        &.{.{ .name = "authorization", .value = "Bearer " ++ fixture_write ++ "x" }},
        &.{.{ .name = "authorization", .value = "Bearer " ++ fixture_read ++ "\x00" }},
        &.{.{ .name = "authorization", .value = &too_long }},
        &.{ read_header, read_header },
        &.{ write_header, .{ .name = "AUTHORIZATION", .value = "" } },
    }) |headers| {
        var body: Body = .{ .bytes = "must remain unread" };
        var response = try srv.handle(rt, gpa, .{
            .namespace = namespace,
            .method = .PUT,
            .pathname = "/ac/example",
            .headers = headers,
            .proof = &fake_proof,
            .body = body.service(),
        });
        defer response.deinit(gpa);
        try std.testing.expectEqual(@as(u16, 401), response.status);
        try std.testing.expectEqualStrings(bearer_challenge, response.header("www-authenticate").?);
        try std.testing.expectEqualStrings("result-only-v1", response.header(http.contract_name).?);
        try std.testing.expectEqualStrings("", response.body);
        try std.testing.expectEqual(@as(usize, 0), body.reads);
        try std.testing.expectEqual(@as(usize, 1), body.closes);
    }

    var oversized: Body = .{ .bytes = "still unread" };
    try expectStatus(&srv, .{
        .namespace = namespace,
        .method = .PUT,
        .pathname = "/ac/example",
        .proof = &fake_proof,
        .headers = &.{.{ .name = "authorization", .value = &hostile }},
        .body = oversized.service(),
    }, 400);
    try std.testing.expectEqual(@as(usize, 0), oversized.reads);
    try std.testing.expectEqual(@as(usize, 1), oversized.closes);

    const original = auth.service();
    const direct = original.authorize_headers.?;
    try std.testing.expectEqual(http.Admission.unauthenticated, try direct(original.context, rt.io, .none, namespace, .GET, &.{}));
    try std.testing.expectError(error.TransportFailed, direct(original.context, rt.io, rt.bounded(0).timeout, namespace, .GET, &.{write_header}));
}

test "hosted authority pins its mount and narrows the read role before body processing" {
    var prefix = "pr-41/".*;
    var mount = "fixtures/hosted".*;
    var conf = default;
    conf.namespace = &mount;
    conf.read_namespace_prefix = &prefix;
    var auth = try authority.Authority.init(gpa, .standard, conf);
    defer auth.deinit();
    prefix[0] = 'x';
    mount[0] = 'x';
    var blobs = artifacts.memory.MemoryStore.init(gpa);
    defer blobs.deinit();
    var rows = artifacts.action_cache.Memory.init(gpa, .{});
    defer rows.deinit();
    var srv = try http.Server.init(namespace, .{ .memory = &blobs }, auth.service(), null, .{});
    srv.actions = rows.service();

    const target = "/ac/pr-41%2Fexample";
    var source: Body = .{ .bytes = "{\"result\":true}" };
    var request: http.Request = .{
        .namespace = namespace,
        .method = .PUT,
        .pathname = target,
        .headers = &.{ read_header, json },
        .body = source.service(),
    };
    try expectStatus(&srv, request, 403);
    try std.testing.expectEqual(@as(usize, 0), source.reads);
    try std.testing.expectEqual(@as(usize, 1), source.closes);
    request.headers = &.{ write_header, json };
    try expectStatus(&srv, request, 201);

    request = .{ .namespace = namespace, .method = .GET, .pathname = target, .headers = &.{read_header} };
    try expectStatus(&srv, request, 200);
    request.pathname = "/ac/pr-410%2Fexample";
    try expectStatus(&srv, request, 403);
    request.pathname = "/ac/pr-42%2Fexample";
    try expectStatus(&srv, request, 403);
    request.headers = &.{write_header};
    try expectStatus(&srv, request, 404);
    request.pathname = target;
    request.method = .POST;
    try expectStatus(&srv, request, 405);

    request = .{ .namespace = namespace, .method = .DELETE, .pathname = target, .headers = &.{read_header} };
    try expectStatus(&srv, request, 403);
    request = .{ .namespace = namespace, .method = .POST, .pathname = "/cas/findMissing", .headers = &.{read_header} };
    try expectStatus(&srv, request, 403);
    request.method = .HEAD;
    request.pathname = "/cas/" ++ write_hash;
    try expectStatus(&srv, request, 403);
    request = .{ .namespace = "fixtures/other", .method = .GET, .pathname = target, .headers = &.{write_header} };
    try expectStatus(&srv, request, 404);

    var wrong_mount = try http.Server.init("fixtures/other", .{ .memory = &blobs }, auth.service(), null, .{});
    try expectStatus(&wrong_mount, request, 403);
}

test "hosted authority meters only attested digests under the trusted stage and preserves findMissing access" {
    const Rate = struct {
        calls: usize = 0,
        last: [128]u8 = undefined,
        len: usize = 0,
        allow: bool = true,
        fail: bool = false,

        fn service(fixture: *@This()) authority.RateLimit {
            return .{ .context = fixture, .limit = limit };
        }

        fn limit(context: ?*anyopaque, _: Io, timeout: Io.Timeout, key: []const u8) Error!bool {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            if (timeout != .deadline or key.len > fixture.last.len) return error.InvalidConfiguration;
            fixture.calls += 1;
            fixture.len = key.len;
            @memcpy(fixture.last[0..key.len], key);
            if (fixture.fail) return error.TransportFailed;
            return fixture.allow;
        }
    };
    var request_rate: Rate = .{};
    var probe_rate: Rate = .{};
    var stage = "stage/fixture".*;
    var config = default;
    config.budget = .{ .scope = &stage, .requests = request_rate.service(), .find_missing = probe_rate.service() };
    var auth = try authority.Authority.init(gpa, .standard, config);
    defer auth.deinit();
    stage[0] = 'x';
    var blobs = artifacts.memory.MemoryStore.init(gpa);
    defer blobs.deinit();
    var srv = try http.Server.init(namespace, .{ .memory = &blobs }, auth.service(), auth.budget(), .{});
    var source: Body = .{ .bytes = "{\"digests\":[]}" };
    var input: http.Request = .{
        .namespace = namespace,
        .method = .POST,
        .pathname = "/cas/findMissing",
        .headers = &.{ read_header, json },
        .body = source.service(),
    };
    try expectStatus(&srv, input, 200);
    try std.testing.expectEqualStrings("stage/fixture/" ++ read_hash, request_rate.last[0..request_rate.len]);
    try std.testing.expectEqualStrings("stage/fixture/" ++ read_hash, probe_rate.last[0..probe_rate.len]);
    try std.testing.expectEqual(@as(usize, 1), request_rate.calls);
    try std.testing.expectEqual(@as(usize, 1), probe_rate.calls);

    source = .{ .bytes = "{\"digests\":[]}" };
    probe_rate.allow = false;
    input.headers = &.{ write_header, json };
    try expectStatus(&srv, input, 429);
    try std.testing.expectEqualStrings("stage/fixture/" ++ write_hash, request_rate.last[0..request_rate.len]);
    try std.testing.expectEqualStrings("stage/fixture/" ++ write_hash, probe_rate.last[0..probe_rate.len]);
    try std.testing.expectEqual(@as(usize, 0), source.reads);
    try std.testing.expectEqual(@as(usize, 1), source.closes);

    input = .{ .namespace = namespace, .method = .PUT, .pathname = "/cas/" ++ write_hash, .headers = &.{read_header} };
    try expectStatus(&srv, input, 403);
    input.headers = &.{};
    try expectStatus(&srv, input, 401);
    try std.testing.expectEqual(@as(usize, 2), request_rate.calls);
    try std.testing.expectEqual(@as(usize, 2), probe_rate.calls);
    request_rate.allow = false;
    input.headers = &.{write_header};
    try expectStatus(&srv, input, 429);
    request_rate.fail = true;
    try expectStatus(&srv, input, 503);

    const budget = auth.budget().?;
    const forged = enum { writer }.writer;
    try std.testing.expectError(error.InvalidConfiguration, budget.charge(budget.context, rt.io, .none, namespace, &forged, .request));
    try std.testing.expectEqual(@as(usize, 4), request_rate.calls);

    request_rate.allow = true;
    request_rate.fail = false;
    const payload = "fixture artifact";
    const address = try rt.hash.hash(payload);
    const pathname = try std.fmt.allocPrint(gpa, "/cas/{s}", .{&address.text()});
    defer gpa.free(pathname);
    source = .{ .bytes = payload };
    try expectStatus(&srv, .{
        .namespace = namespace,
        .method = .PUT,
        .pathname = pathname,
        .body = source.service(),
        .headers = &.{ write_header, .{ .name = "content-type", .value = "application/octet-stream" } },
    }, 201);
    var download = try srv.handle(rt, gpa, .{
        .namespace = namespace,
        .method = .GET,
        .pathname = pathname,
        .headers = &.{read_header},
    });
    defer download.deinit(gpa);
    try std.testing.expectEqual(@as(u16, 200), download.status);
    try std.testing.expectEqualStrings(payload, download.body);
    try std.testing.expectEqual(@as(usize, 2), probe_rate.calls);
}

test "hosted authority requires distinct verifier digests and exactly one trusted admission path" {
    const Proof = struct {
        fn allow(_: ?*anyopaque, _: Io, _: Io.Timeout, _: []const u8, _: std.http.Method, _: http.Proof) Error!http.Admission {
            return .{ .allowed = .{ .access = .write } };
        }
    };
    var conf = default;
    conf.write_token_hash = read_hash;
    try std.testing.expectError(error.SameVerifiers, authority.Authority.init(gpa, .standard, conf));
    conf = default;
    conf.read_token_hash = fixture_read;
    try std.testing.expectError(error.InvalidVerifier, authority.Authority.init(gpa, .standard, conf));
    conf = default;
    conf.read_namespace_prefix = "pr/41/";
    try std.testing.expectError(error.InvalidNamespace, authority.Authority.init(gpa, .standard, conf));

    var auth = try authority.Authority.init(gpa, .standard, default);
    defer auth.deinit();
    var blobs = artifacts.memory.MemoryStore.init(gpa);
    defer blobs.deinit();
    const backend: http.Backend = .{ .memory = &blobs };
    try std.testing.expectError(error.InvalidConfiguration, http.Server.init(namespace, backend, .{ .context = null }, null, .{}));
    var combined = auth.service();
    combined.authorize = Proof.allow;
    try std.testing.expectError(error.InvalidConfiguration, http.Server.init(namespace, backend, combined, null, .{}));
    var proof_server = try http.Server.init(namespace, backend, .{ .context = null, .authorize = Proof.allow }, null, .{});
    try expectStatus(&proof_server, .{ .namespace = namespace, .method = .HEAD, .pathname = "/cas/" ++ write_hash }, 404);
}

const Body = struct {
    bytes: []const u8,
    read_bytes: usize = 0,
    reads: usize = 0,
    closes: usize = 0,

    fn service(body: *Body) r2.Body {
        return .{ .context = body, .read = read, .close = close };
    }

    fn read(context: ?*anyopaque, _: Io, output: []u8, _: Io.Timeout) Error!r2.ReadChunk {
        const body: *Body = @ptrCast(@alignCast(context.?));
        body.reads += 1;
        const remaining = body.bytes[body.read_bytes..];
        if (remaining.len == 0) return .eof;
        const n = @min(remaining.len, output.len);
        @memcpy(output[0..n], remaining[0..n]);
        body.read_bytes += n;
        return .{ .chunk = n };
    }

    fn close(context: ?*anyopaque, _: Io) void {
        const body: *Body = @ptrCast(@alignCast(context.?));
        body.closes += 1;
    }
};

fn expectStatus(server: *http.Server, request: http.Request, expected: u16) !void {
    var reply = try server.handle(rt, gpa, request);
    defer reply.deinit(gpa);
    try std.testing.expectEqual(expected, reply.status);
}
