//! In-process hosted CAS and RemoteArtifacts wire fixtures.
const std = @import("std");
const crypto = @import("../crypto.zig");
const contract = @import("store.zig");
const http = @import("http_server.zig");
const memory = @import("memory.zig");
const files = @import("filesystem.zig");
const remote = @import("remote.zig");
const r2 = @import("r2.zig");
const r2_fixture = @import("r2_conformance.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = contract.ArtifactStoreError;
const Digest = contract.Digest;
const alloc = std.testing.allocator;
const io = std.testing.io;
const namespace = "fixture/cache";
const rt: contract.Runtime = .{ .io = io, .hash = .{ .context = crypto.Digest.standard.context, .hash_fn = crypto.Digest.standard.sha256_fn } };
const octets: []const remote.Header = &.{.{ .name = "content-type", .value = "application/octet-stream" }};
const json_media: []const remote.Header = &.{.{ .name = "content-type", .value = "application/json" }};
const Role = enum { writer, reader, actions_only };
const writer: Role = .writer;
const reader: Role = .reader;
const actions_only: Role = .actions_only;

test "hosted CAS negotiates whole PUT fallback and reads through the existing remote client" {
    var bucket: r2_fixture.Fixture = .{};
    var hosted = try r2.Store.init(bucket.service(), .{});
    var decision: Decisions = .{};
    var server = try http.Server.init(namespace, .{ .r2 = &hosted }, decision.authority(), decision.budget(), .{});
    var local: Loopback = .{ .server = &server };
    var client = try remote.RemoteStore.init(alloc, .{ .context = &local, .exchange = Loopback.exchange }, .{
        .endpoint = "https://cas.test",
        .chunk_bytes = 3,
    });
    defer client.deinit();
    const data = "native build result";
    const address = try client.store().put(rt, alloc, data);
    try std.testing.expectEqual(@as(usize, 1), local.refused_ranges);
    try std.testing.expectEqual(@as(usize, 1), local.created);
    try std.testing.expect(address.eql(try client.store().put(rt, alloc, data)));
    try std.testing.expectEqual(@as(usize, 1), local.present);
    try std.testing.expect(try client.store().has(rt, alloc, &address.text()));
    const result = try client.store().getAddress(rt, alloc, address);
    defer result.deinit(alloc);
    try std.testing.expectEqualStrings(data, result.found);
    const absent = try rt.hash.hash("absent");
    const missing = try client.store().findMissing(rt, alloc, &.{ &absent.text(), &address.text(), &absent.text() });
    defer alloc.free(missing);
    try std.testing.expectEqualSlices(Digest, &.{absent}, missing);
    try std.testing.expect(local.closed == local.requests);
}

test "hosted CAS authorizes a fixed namespace and write role before touching request bytes" {
    var backing = memory.MemoryStore.init(alloc);
    defer backing.deinit();
    var decision: Decisions = .{};
    var server = try http.Server.init(namespace, .{ .memory = &backing }, decision.authority(), decision.budget(), .{});
    var body: Reader = .{ .bytes = "need permission" };
    const digest = try rt.hash.hash(body.bytes);
    const target = "/cas/" ++ "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    var incoming: http.Request = .{ .method = .PUT, .namespace = "separate", .pathname = target, .headers = octets, .proof = &writer, .body = body.service() };
    try expectStatus(&server, incoming, 404);
    try std.testing.expectEqual(@as(usize, 0), decision.authorizations);
    incoming.namespace = namespace;
    incoming.proof = null;
    var denied = try server.handle(rt, alloc, incoming);
    defer denied.deinit(alloc);
    try std.testing.expectEqual(@as(u16, 401), denied.status);
    try std.testing.expectEqualStrings("Bearer realm=\"smithers-build-cache\"", denied.header("www-authenticate").?);
    incoming.proof = &reader;
    try expectStatus(&server, incoming, 403);
    try std.testing.expectEqual(@as(usize, 0), decision.charges);
    incoming.proof = &writer;
    decision.allow_request = false;
    var over_budget = try server.handle(rt, alloc, incoming);
    defer over_budget.deinit(alloc);
    try std.testing.expectEqual(@as(u16, 429), over_budget.status);
    try std.testing.expectEqualStrings("10", over_budget.header("retry-after").?);
    decision.allow_request = true;
    incoming.method = .POST;
    incoming.pathname = "/cas/findMissing";
    incoming.proof = &actions_only;
    try expectStatus(&server, incoming, 403);
    try std.testing.expectEqual(@as(usize, 0), decision.probe_charges);
    try std.testing.expectEqual(@as(usize, 0), body.reads);
    try std.testing.expectEqual(@as(usize, 5), body.closes);
    try std.testing.expect(!try backing.store().has(rt, alloc, &digest.text()));
}

test "hosted CAS validates media, canonical digest and body lengths before publication" {
    var backing = memory.MemoryStore.init(alloc);
    defer backing.deinit();
    var decision: Decisions = .{};
    var server = try http.Server.init(namespace, .{ .memory = &backing }, decision.authority(), null, .{ .max_artifact_bytes = 8 });
    const address = try rt.hash.hash("bytes");
    const path = try std.fmt.allocPrint(alloc, "/cas/{s}", .{&address.text()});
    defer alloc.free(path);
    var source: Reader = .{ .bytes = "bytes" };
    var request: http.Request = .{ .namespace = namespace, .method = .PUT, .pathname = path, .proof = &writer, .body = source.service() };
    try expectStatus(&server, request, 415);
    request.headers = &.{ octets[0], .{ .name = "Content-Range", .value = "bytes */5" } };
    try expectStatus(&server, request, 400);
    request.headers = &.{ octets[0], .{ .name = "Content-Length", .value = "9" } };
    try expectStatus(&server, request, 413);
    request.headers = &.{ octets[0], .{ .name = "content-length", .value = "5" }, .{ .name = "Content-Length", .value = "5" } };
    try expectStatus(&server, request, 400);
    try std.testing.expectEqual(@as(usize, 0), source.reads);
    request.headers = &.{ octets[0], .{ .name = "content-length", .value = "7" } };
    try expectStatus(&server, request, 400);
    source.offset = 0;
    request.headers = &.{ octets[0], .{ .name = "content-length", .value = "3" } };
    try expectStatus(&server, request, 400);
    try std.testing.expect(!try backing.store().has(rt, alloc, &address.text()));

    source.offset = 0;
    request.headers = octets;
    request.pathname = "/cas/%";
    var malformed = try server.handle(rt, alloc, request);
    defer malformed.deinit(alloc);
    try std.testing.expectEqualStrings("{\"error\":\"digest must be valid URL encoding\"}", malformed.body);
    request.pathname = "/cas/0000000000000000000000000000000000000000000000000000000000000000";
    var wrong = try server.handle(rt, alloc, request);
    defer wrong.deinit(alloc);
    try std.testing.expectEqual(@as(u16, 400), wrong.status);
    try std.testing.expect(std.mem.indexOf(u8, wrong.body, &address.text()) != null);
    source.offset = 0;
    source.empty_once = true;
    request.pathname = path;
    try expectStatus(&server, request, 201);
    try std.testing.expectEqual(@as(usize, 9), source.closes);
}

test "hosted CAS holds a response slot until delivery and bounds preverified stored bodies" {
    var backing = memory.MemoryStore.init(alloc);
    defer backing.deinit();
    var decision: Decisions = .{};
    var server = try http.Server.init(namespace, .{ .memory = &backing }, decision.authority(), null, .{ .downloads = 1, .max_artifact_bytes = 5 });
    const artifact = try backing.store().put(rt, alloc, "fits");
    const larger = try backing.store().put(rt, alloc, "too large");
    const path = try std.fmt.allocPrint(alloc, "/cas/{s}", .{&artifact.text()});
    defer alloc.free(path);
    const larger_path = try std.fmt.allocPrint(alloc, "/cas/{s}", .{&larger.text()});
    defer alloc.free(larger_path);
    var request: http.Request = .{ .namespace = namespace, .method = .GET, .pathname = path, .proof = &reader };
    {
        var in_flight = try server.handle(rt, alloc, request);
        defer in_flight.deinit(alloc);
        try std.testing.expectEqualStrings("fits", in_flight.body);
        try std.testing.expectEqualStrings("result-only-v1", in_flight.header("smithers-cache-contract").?);
        var refused = try server.handle(rt, alloc, request);
        defer refused.deinit(alloc);
        try std.testing.expectEqual(@as(u16, 429), refused.status);
        try std.testing.expectEqualStrings("1", refused.header("retry-after").?);
    }
    try expectStatus(&server, request, 200);
    request.pathname = larger_path;
    var failing = std.testing.FailingAllocator.init(alloc, .{ .fail_index = 0 });
    var oversized = try server.handle(rt, failing.allocator(), request);
    defer oversized.deinit(failing.allocator());
    try std.testing.expectEqual(@as(u16, 503), oversized.status);
    request.pathname = path;
    request.method = .HEAD;
    var head = try server.handle(rt, alloc, request);
    defer head.deinit(alloc);
    try std.testing.expectEqual(@as(u16, 200), head.status);
    try std.testing.expectEqual(@as(usize, 0), head.body.len);
    request.method = .PATCH;
    var unsupported = try server.handle(rt, alloc, request);
    defer unsupported.deinit(alloc);
    try std.testing.expectEqual(@as(u16, 405), unsupported.status);
    try std.testing.expectEqualStrings("GET, HEAD, PUT", unsupported.header("allow").?);
}

test "hosted findMissing bounds its shape and closes a canceled request body" {
    var backing = memory.MemoryStore.init(alloc);
    defer backing.deinit();
    var decision: Decisions = .{ .allow_probe = false };
    var server = try http.Server.init(namespace, .{ .memory = &backing }, decision.authority(), decision.budget(), .{});
    var source: Reader = .{ .bytes = "{\"digests\":[]}", .cancel = true };
    var request: http.Request = .{ .namespace = namespace, .method = .POST, .pathname = "/cas/findMissing", .proof = &reader, .headers = json_media, .body = source.service() };
    try expectStatus(&server, request, 429);
    decision.allow_probe = true;
    try std.testing.expectError(error.Canceled, server.handle(rt, alloc, request));
    source.cancel = false;
    source.bytes = "{\"digests\":[],\"extra\":true}";
    var shape = try server.handle(rt, alloc, request);
    defer shape.deinit(alloc);
    try std.testing.expectEqualStrings("{\"error\":\"body must be exactly {\\\"digests\\\":[...]}\"}", shape.body);
    source.offset = 0;
    source.bytes = "{\"digests\":[],\"digests\":[]}";
    var duplicate = try server.handle(rt, alloc, request);
    defer duplicate.deinit(alloc);
    try std.testing.expectEqual(@as(u16, 400), duplicate.status);
    try std.testing.expectEqualStrings("{\"error\":\"body contains a duplicate object member name\"}", duplicate.body);
    const digest_text = (try rt.hash.hash("intentionally repeated")).text();
    const repeated: [1001][]const u8 = @splat(&digest_text);
    const too_many = try std.json.Stringify.valueAlloc(alloc, .{ .digests = &repeated }, .{});
    defer alloc.free(too_many);
    source.offset = 0;
    source.chunk_bytes = 8192;
    source.bytes = too_many;
    var count_refused = try server.handle(rt, alloc, request);
    defer count_refused.deinit(alloc);
    try std.testing.expectEqual(@as(u16, 413), count_refused.status);
    try std.testing.expectEqualStrings("{\"error\":\"at most 1000 digests may be probed at once\"}", count_refused.body);
    source.offset = 0;
    source.bytes = "{\"digests\":[]}";
    request.method = .GET;
    var unsupported = try server.handle(rt, alloc, request);
    defer unsupported.deinit(alloc);
    try std.testing.expectEqual(@as(u16, 405), unsupported.status);
    try std.testing.expectEqualStrings("POST", unsupported.header("allow").?);
    try std.testing.expectEqual(@as(usize, 6), source.closes);
}

test "filesystem hosted publication reports creation and reuse while honoring its read bound" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var backing = try files.FileStore.open(rt, tmp.dir, "blobs", .{});
    defer backing.deinit(rt);
    var decision: Decisions = .{};
    var server = try http.Server.init(namespace, .{ .files = &backing }, decision.authority(), null, .{ .max_artifact_bytes = 6 });
    const address = try rt.hash.hash("hex");
    const path = try std.fmt.allocPrint(alloc, "/cas/{s}", .{&address.text()});
    defer alloc.free(path);
    var source: Reader = .{ .bytes = "hex" };
    const write: http.Request = .{ .namespace = namespace, .method = .PUT, .pathname = path, .headers = octets, .proof = &writer, .body = source.service() };
    try expectStatus(&server, write, 201);
    source.offset = 0;
    try expectStatus(&server, write, 200);
    try expectStatus(&server, .{ .namespace = namespace, .method = .GET, .pathname = path, .proof = &reader }, 200);
    const oversized = try backing.store().put(rt, alloc, "oversized");
    const oversized_path = try std.fmt.allocPrint(alloc, "/cas/{s}", .{&oversized.text()});
    defer alloc.free(oversized_path);
    try expectStatus(&server, .{ .namespace = namespace, .method = .GET, .pathname = oversized_path, .proof = &reader }, 503);
}

fn expectStatus(server: *http.Server, request: http.Request, status: u16) !void {
    var response = try server.handle(rt, alloc, request);
    defer response.deinit(alloc);
    try std.testing.expectEqual(status, response.status);
}

const Decisions = struct {
    authorizations: usize = 0,
    charges: usize = 0,
    probe_charges: usize = 0,
    allow_request: bool = true,
    allow_probe: bool = true,

    fn authority(decision: *Decisions) http.Authority {
        return .{ .context = decision, .authorize = authorize };
    }

    fn budget(decision: *Decisions) http.Budget {
        return .{ .context = decision, .charge = charge };
    }

    fn authorize(context: ?*anyopaque, _: Io, timeout: Io.Timeout, target: []const u8, _: std.http.Method, proof: http.Proof) Error!http.Admission {
        const decision: *Decisions = @ptrCast(@alignCast(context orelse return error.InvalidConfiguration));
        if (!std.mem.eql(u8, target, namespace) or timeout != .deadline) return error.InvalidConfiguration;
        decision.authorizations += 1;
        const role: *const Role = @ptrCast(@alignCast(proof orelse return .unauthenticated));
        return .{ .allowed = .{ .access = if (role.* == .writer) .write else .read, .cas = role.* != .actions_only, .subject = proof } };
    }

    fn charge(context: ?*anyopaque, _: Io, timeout: Io.Timeout, target: []const u8, proof: http.Proof, kind: http.Budget.Kind) Error!bool {
        const decision: *Decisions = @ptrCast(@alignCast(context orelse return error.InvalidConfiguration));
        if (!std.mem.eql(u8, target, namespace) or timeout != .deadline or proof == null) return error.InvalidConfiguration;
        decision.charges += 1;
        if (kind == .request) return decision.allow_request;
        decision.probe_charges += 1;
        return decision.allow_probe;
    }
};

const Reader = struct {
    bytes: []const u8,
    offset: usize = 0,
    reads: usize = 0,
    closes: usize = 0,
    cancel: bool = false,
    empty_once: bool = false,
    chunk_bytes: usize = 3,

    fn service(reader_impl: *Reader) r2.Body {
        return .{ .context = reader_impl, .read = read, .close = close };
    }

    fn read(context: ?*anyopaque, _: Io, output: []u8, timeout: Io.Timeout) Error!r2.ReadChunk {
        const reader_impl: *Reader = @ptrCast(@alignCast(context orelse return error.InvalidConfiguration));
        if (timeout != .deadline) return error.InvalidConfiguration;
        reader_impl.reads += 1;
        if (reader_impl.cancel) return error.Canceled;
        if (reader_impl.empty_once) {
            reader_impl.empty_once = false;
            return .{ .chunk = 0 };
        }
        if (reader_impl.offset == reader_impl.bytes.len) return .eof;
        const count = @min(reader_impl.chunk_bytes, output.len, reader_impl.bytes.len - reader_impl.offset);
        @memcpy(output[0..count], reader_impl.bytes[reader_impl.offset..][0..count]);
        reader_impl.offset += count;
        return .{ .chunk = count };
    }

    fn close(context: ?*anyopaque, _: Io) void {
        const reader_impl: *Reader = @ptrCast(@alignCast(context orelse return));
        reader_impl.closes += 1;
    }
};

const Loopback = struct {
    server: *http.Server,
    created: usize = 0,
    present: usize = 0,
    refused_ranges: usize = 0,
    closed: usize = 0,
    requests: usize = 0,

    fn exchange(context: *anyopaque, host_io: Io, allocator: Allocator, request: remote.Request) Error!remote.Response {
        const fixture: *Loopback = @ptrCast(@alignCast(context));
        const prefix = "https://cas.test";
        if (!std.mem.startsWith(u8, request.url, prefix)) return error.TransportFailed;
        const target = request.url[prefix.len..];
        var body: Reader = .{ .bytes = request.body };
        defer fixture.closed += body.closes;
        fixture.requests += 1;
        var runtime = rt;
        runtime.io = host_io;
        runtime.timeout = request.timeout;
        var response = try fixture.server.handle(runtime, allocator, .{
            .namespace = namespace,
            .method = switch (request.method) {
                .get => .GET,
                .head => .HEAD,
                .put => .PUT,
                .post => .POST,
            },
            .pathname = target,
            .headers = request.headers,
            .proof = &writer,
            .body = body.service(),
        });
        defer response.deinit(allocator);
        if (response.status == 400 and request.method == .put and std.mem.indexOf(u8, response.body, "content-range") != null)
            fixture.refused_ranges += 1;
        if (response.status == 201) fixture.created += 1;
        if (response.status == 200 and request.method == .put) fixture.present += 1;
        const include_body = request.max_response_bytes != 0 and response.body.len != 0;
        if (include_body and response.body.len > request.max_response_bytes) return error.TransportFailed;
        return .{
            .status = response.status,
            .body = if (include_body) try allocator.dupe(u8, response.body) else null,
            .content_length = if (request.method == .get and response.status == 200) response.body.len else null,
        };
    }
};
