const std = @import("std");
const storage = @import("../effect_code_storage.zig");
const http = storage.http;
const expect = std.testing.expect;
const equal = std.testing.expectEqual;
const string = std.testing.expectEqualStrings;

const Fixture = struct {
    body: []const u8 = "",
    status: u16 = 200,
    headers: []const http.Header = &.{},
    offset: usize = 0,
    chunk: usize = 8192,
    sent: usize = 0,
    closed: usize = 0,
    observed: usize = 0,
    read_bytes: usize = 0,
    requested: []const u8 = "",
    payload: ?[]const u8 = null,
    method: std.http.Method = .GET,
    expected_scope: []const u8 = "git:read",
    expected_repo: []const u8 = "demo",
    outcome: []const u8 = "",
    reject: bool = false,
    body_failure: bool = false,

    fn client(self: *Fixture, arena: *std.heap.ArenaAllocator) !storage.Client {
        return (try storage.Client.init(arena, .{ .org = "acme" }, .{ .context = self, .send = send }, .{ .now_ms = now }, .{ .sign = sign }, .{ .context = self, .notify = observe })).ok;
    }

    fn sign(_: ?*const anyopaque, _: std.Io, _: []const u8) storage.token.SignError![64]u8 {
        return @splat(3);
    }

    fn now(_: ?*anyopaque, _: std.Io) std.Io.Cancelable!i64 {
        return 1_700_000_000_789;
    }

    fn send(context: ?*anyopaque, allocator: std.mem.Allocator, _: std.Io, request: http.Request) http.Error!http.Response {
        const self: *Fixture = @ptrCast(@alignCast(context.?));
        self.sent += 1;
        self.offset = 0;
        self.requested = try allocator.dupe(u8, request.url);
        self.method = request.method;
        self.payload = if (request.body) |body| try allocator.dupe(u8, body) else null;
        if (request.redirect != .manual or !checkToken(request.authorization.value, "Bearer ", self.expected_repo, self.expected_scope)) return error.Transport;
        if ((request.content_type != null) != (self.payload != null)) return error.Transport;
        if (self.reject) return error.Transport;
        return .{
            .status = self.status,
            .headers = self.headers,
            .body = .{ .context = self, .read = read, .close = close },
        };
    }

    fn checkToken(value: []const u8, prefix: []const u8, repo: []const u8, scope: []const u8) bool {
        if (!std.mem.startsWith(u8, value, prefix)) return false;
        var segments = std.mem.splitScalar(u8, value[prefix.len..], '.');
        const header = segments.next() orelse return false;
        if (!std.mem.eql(u8, header, "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9")) return false;
        const body = segments.next() orelse return false;
        const signature = segments.next() orelse return false;
        if (segments.next() != null) return false;
        const decoder = std.base64.url_safe_no_pad.Decoder;
        var plain: [512]u8 = undefined;
        const count = decoder.calcSizeForSlice(body) catch return false;
        if (count > plain.len) return false;
        decoder.decode(plain[0..count], body) catch return false;
        var bytes: [64]u8 = undefined;
        decoder.decode(&bytes, signature) catch return false;
        if (!std.mem.allEqual(u8, &bytes, 3)) return false;
        const Claims = struct { iss: []const u8, sub: []const u8, repo: []const u8, scopes: []const []const u8, iat: i64, exp: i64 };
        const doc = std.json.parseFromSlice(Claims, std.testing.allocator, plain[0..count], .{}) catch return false;
        defer doc.deinit();
        const claims = doc.value;
        return std.mem.eql(u8, "acme", claims.iss) and std.mem.eql(u8, storage.token.subject, claims.sub) and
            std.mem.eql(u8, repo, claims.repo) and claims.scopes.len == 1 and std.mem.eql(u8, scope, claims.scopes[0]) and
            claims.iat == 1_700_000_000 and claims.exp == claims.iat + 300;
    }

    fn read(context: ?*anyopaque, _: std.Io, buffer: []u8) http.Error!usize {
        const self: *Fixture = @ptrCast(@alignCast(context.?));
        if (self.body_failure and self.offset != 0) return error.Transport;
        const n = @min(self.body.len - self.offset, self.chunk, buffer.len);
        @memcpy(buffer[0..n], self.body[self.offset..][0..n]);
        self.offset += n;
        return n;
    }

    fn close(context: ?*anyopaque, _: std.Io) void {
        const self: *Fixture = @ptrCast(@alignCast(context.?));
        self.closed += 1;
    }

    fn observe(context: ?*anyopaque, observation: http.Observation) void {
        const self: *Fixture = @ptrCast(@alignCast(context.?));
        switch (observation) {
            .request => |event| {
                self.observed += 1;
                self.outcome = event.outcome;
            },
            .bytes => |event| self.read_bytes += event.count,
        }
    }
};

test "Code Storage writes use pinned routes and one repository-scoped token" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    var server: Fixture = .{ .status = 201, .body = "{\"repo_name\":\"github/o/a b\"}", .expected_repo = "github/o/a b", .expected_scope = "repo:write" };
    const client = try server.client(&arena);
    const create = try client.createRepo(&arena, std.testing.io, .{ .name = server.expected_repo, .defaultBranch = "main", .github = .{ .owner = "o", .name = "a b" } });
    try expect(create.ok.created);
    try string(server.expected_repo, create.ok.name);
    try equal(.POST, server.method);
    try string("https://api.acme.code.storage/api/repos", server.requested);
    try string("{\"repo_name\":\"github/o/a b\",\"default_branch\":\"main\",\"upstream\":{\"provider\":\"github\",\"owner\":\"o\",\"name\":\"a b\",\"access\":\"public\"}}", server.payload.?);
    server.status = 200;
    const duplicate = try client.createRepo(&arena, std.testing.io, .{ .name = server.expected_repo });
    try expect(!duplicate.ok.created);
    try string("{\"repo_name\":\"github/o/a b\"}", server.payload.?);
    server.status = 204;
    _ = (try client.deleteRepo(&arena, std.testing.io, server.expected_repo)).ok;
    try equal(.DELETE, server.method);
    try string("https://api.acme.code.storage/api/repos/github%2Fo%2Fa%20b", server.requested);
    try equal(@as(usize, 0), server.offset);
    server.expected_scope = "git:write";
    server.status = 202;
    _ = (try client.pullUpstream(&arena, std.testing.io, server.expected_repo)).ok;
    try equal(.POST, server.method);
    try string("https://api.acme.code.storage/api/repos/github%2Fo%2Fa%20b/upstream/pull", server.requested);
    server.status = 200;
    server.body = "{\"target_branch\":\"try\",\"commit_sha\":\"sha\"}";
    const branch = try client.createBranch(&arena, std.testing.io, server.expected_repo, .{ .from = "main", .branch = "try", .fromNamespace = .default, .namespace = .ephemeral, .force = true });
    try string("sha", branch.ok.sha.?);
    try string("https://api.acme.code.storage/api/repos/github%2Fo%2Fa%20b/branches/create", server.requested);
    try string("{\"base_ref\":\"main\",\"target_branch\":\"try\",\"base_is_ephemeral\":false,\"target_is_ephemeral\":true,\"force\":true}", server.payload.?);
    try equal(@as(usize, 5), server.closed);
    try equal(server.sent, server.observed);
}

test "Code Storage read contracts preserve scopes, pagination and provider fields" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    var server: Fixture = .{ .body = "{\"ref\":\"main\",\"paths\":[\"README.md\"],\"entries\":[{\"path\":\"README.md\",\"type\":\"blob\",\"mode\":\"100644\"}],\"has_more\":true,\"next_cursor\":\"next\"}" };
    const client = try server.client(&arena);
    const files = (try client.listFiles(&arena, std.testing.io, "demo", .{ .ref = "refs/heads/main", .namespace = .default, .path = "a b/+", .recursive = false, .cursor = "x+y", .limit = 9 })).ok;
    try string("https://api.acme.code.storage/api/repos/demo/files?ref=refs%2Fheads%2Fmain&ephemeral=false&path=a+b%2F%2B&recursive=false&cursor=x%2By&limit=9", server.requested);
    try string("100644", files.entries[0].mode);
    try string("next", files.nextCursor.?);
    try equal(server.body.len, files.bytesRead);
    server.body = "{\"commits\":[{\"sha\":\"2\",\"parent_shas\":[\"1\"],\"message\":\"change\",\"author_name\":\"A\",\"author_email\":\"a@example.test\",\"date\":\"D\"}],\"has_more\":false}";
    const commits = (try client.listCommits(&arena, std.testing.io, "demo", .{ .ref = "other", .namespace = .ephemeral, .path = "notes" })).ok;
    try string("https://api.acme.code.storage/api/repos/demo/commits?ref=other&ephemeral=true&path=notes", server.requested);
    try string("1", commits.commits[0].parentShas[0]);
    try string("a@example.test", commits.commits[0].authorEmail);
    server.body = "{\"branches\":[{\"name\":\"main\",\"head_sha\":\"1\",\"created_at\":\"D\"}],\"has_more\":false}";
    const branches = (try client.listBranches(&arena, std.testing.io, "demo", .{ .namespace = .ephemeral, .cursor = "next" })).ok;
    try string("https://api.acme.code.storage/api/repos/demo/branches?cursor=next&ephemeral=true", server.requested);
    try string("1", branches.branches[0].sha);
    server.body = "{\"tags\":[{\"name\":\"v1\",\"sha\":\"1\"}],\"has_more\":false,\"next_cursor\":\"unused\"}";
    const tags = (try client.listTags(&arena, std.testing.io, "demo", .{ .limit = 1 })).ok;
    try string("https://api.acme.code.storage/api/repos/demo/tags?limit=1", server.requested);
    try string("v1", tags.tags[0].name);
    try expect(tags.nextCursor == null);
    server.body = "{\"tags\":[],\"has_more\":true}";
    try string("invalid_response", (try client.listTags(&arena, std.testing.io, "demo", .{})).fail.code);
    try equal(server.sent, server.closed);
}

test "Code Storage byte caps and streams close on every exit" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    var server: Fixture = .{ .body = "abcde", .chunk = 2, .headers = &.{.{ .name = "Content-Length", .value = "5" }} };
    const client = try server.client(&arena);
    const declared = (try client.readFile(&arena, std.testing.io, "demo", .{ .path = "x", .maxBytes = 4 })).fail;
    try string("too_large", declared.code);
    try equal(@as(?u64, 5), declared.size);
    try equal(@as(usize, 0), server.offset);
    server.headers = &.{.{ .name = "X-Blob-Sha", .value = "blob" }};
    const truncated = (try client.readFile(&arena, std.testing.io, "demo", .{ .path = "x", .maxBytes = 3 })).fail;
    try string("too_large", truncated.code);
    try equal(@as(usize, 4), server.offset);
    const contents = (try client.readFile(&arena, std.testing.io, "demo", .{ .path = "x+y", .namespace = .ephemeral, .maxBytes = 5 })).ok;
    try string("https://api.acme.code.storage/api/repos/demo/file?path=x%2By&ephemeral=true", server.requested);
    try string("abcde", contents.bytes);
    try string("blob", contents.blobSha.?);
    var stream = (try client.streamFile(&arena, std.testing.io, "demo", .{ .path = "x" })).ok;
    defer stream.close();
    try string("blob", stream.blobSha.?);
    try equal(@as(usize, 3), server.closed);
    var buf: [3]u8 = undefined;
    try equal(@as(usize, 2), (try stream.read(&buf)).ok);
    try string("ab", buf[0..2]);
    stream.close();
    stream.close();
    try equal(@as(usize, 4), server.closed);
    server.body_failure = true;
    var failing = (try client.streamFile(&arena, std.testing.io, "demo", .{ .path = "x" })).ok;
    defer failing.close();
    _ = (try failing.read(&buf)).ok;
    try string("transport", (try failing.read(&buf)).fail.code);
    try equal(@as(usize, 5), server.closed);
    try equal(@as(usize, 13), server.read_bytes);
    try equal(server.sent, server.observed);
}

test "Code Storage redacts provider prose, surfaces retries and refuses redirects" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    var server: Fixture = .{ .status = 503, .body = "{\"code\":\"new_public_code\",\"message\":\"fixture provider prose\"}", .headers = &.{.{ .name = "Retry-After", .value = "3" }} };
    const client = try server.client(&arena);
    const failure = (try client.listFiles(&arena, std.testing.io, "demo", .{})).fail;
    try string("service_unavailable", failure.code);
    try string("new_public_code", failure.unknownCode.?);
    try equal(@as(?u64, 3000), failure.retryAfterMillis);
    try expect(failure.isTransient());
    const display = try std.fmt.allocPrint(arena.allocator(), "{f}", .{failure});
    try expect(std.mem.indexOf(u8, display, "fixture provider prose") == null);
    server.body = "{\"code\":\"repository_thawing\"}";
    server.headers = &.{.{ .name = "Retry-After", .value = "Tue, 14 Nov 2023 22:13:22 GMT" }};
    const documented = (try client.listFiles(&arena, std.testing.io, "demo", .{})).fail;
    try string("repository_thawing", documented.code);
    try equal(@as(?u64, 1211), documented.retryAfterMillis);
    const junk: [17_000]u8 = @splat('x');
    server.body = &junk;
    const oversized = (try client.listFiles(&arena, std.testing.io, "demo", .{})).fail;
    try string("service_unavailable", oversized.code);
    try equal(@as(usize, 16 * 1024 + 1), server.offset);
    server.status = 307;
    server.headers = &.{.{ .name = "Location", .value = "https://example.test/redirect" }};
    const redirected = (try client.listFiles(&arena, std.testing.io, "demo", .{})).fail;
    try string("redirect", redirected.code);
    try equal(@as(usize, 4), server.sent);
    try equal(@as(usize, 0), server.offset);
    server.reject = true;
    try string("transport", (try client.listFiles(&arena, std.testing.io, "demo", .{})).fail.code);
    try string("invalid_argument", (try client.listFiles(&arena, std.testing.io, "../demo", .{})).fail.code);
    try equal(@as(usize, 5), server.sent);
    try equal(@as(usize, 6), server.observed);
}

test "Code Storage Git credentials scope namespaced repositories without token in URL" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    var server: Fixture = .{};
    const client = try server.client(&arena);
    const remote = try client.gitRemote(&arena, std.testing.io, "github/o/a b", .ephemeral);
    try string("https://acme.code.storage/github/o/a%20b+ephemeral.git", remote.url);
    const prefix = "Basic ";
    try expect(std.mem.startsWith(u8, remote.authorization.value, prefix));
    const decoder = std.base64.standard.Decoder;
    const encoded = remote.authorization.value[prefix.len..];
    const plain = try arena.allocator().alloc(u8, try decoder.calcSizeForSlice(encoded));
    try decoder.decode(plain, encoded);
    try expect(Fixture.checkToken(plain, "t:", "github/o/a b", "git:read"));
    try string("[REDACTED]", try std.fmt.allocPrint(arena.allocator(), "{f}", .{remote.authorization}));
    try string("\"[REDACTED]\"", try std.json.Stringify.valueAlloc(arena.allocator(), remote.authorization, .{}));
    try std.testing.expectError(error.CodeStorageInvalidRepository, client.gitRemote(&arena, std.testing.io, "github//bad", .default));
    try equal(@as(usize, 0), server.sent);
}

test "Code Storage native signer accepts escaped PKCS8 PEM and emits raw verifiable ES256" {
    const P256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
    const scalar: [32]u8 = @splat(7);
    const pair = try P256.KeyPair.fromSecretKey(try P256.SecretKey.fromBytes(scalar));
    // DER PKCS#8 wrapping SEC1 with an uncompressed public key.
    const prefix = "\x30\x81\x87\x02\x01\x00\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x04\x6d\x30\x6b\x02\x01\x01\x04\x20" ++ scalar ++ "\xa1\x44\x03\x42\x00";
    const public = pair.public_key.toUncompressedSec1();
    var der: [prefix.len + public.len]u8 = undefined;
    @memcpy(der[0..prefix.len], prefix);
    @memcpy(der[prefix.len..], &public);
    const encoder = std.base64.standard.Encoder;
    var encoded: [encoder.calcSize(der.len)]u8 = undefined;
    const base64 = encoder.encode(&encoded, &der);
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const pem = try std.fmt.allocPrint(arena.allocator(), "-----BEGIN PRIVATE KEY-----\\n{s}\\n-----END PRIVATE KEY-----\\n", .{base64});
    var signer: storage.token.NativeSigner = undefined;
    var server: Fixture = .{};
    const transport: http.Transport = .{ .context = &server, .send = Fixture.send };
    const clock: http.Clock = .{ .now_ms = Fixture.now };
    const configured = (try storage.Client.initPem(&arena, .{ .org = "acme" }, .{ .value = pem }, &signer, transport, clock, null)).ok;
    defer signer.deinit();
    const service = configured.signer;
    const signature = try service.sign(service.context, std.testing.io, "inert message");
    try P256.Signature.fromBytes(signature).verify("inert message", pair.public_key);
    const broken = "-----BEGIN PRIVATE KEY-----\\nTQ==\\n-----END PRIVATE KEY-----";
    try std.testing.expectError(error.InvalidKey, storage.token.NativeSigner.fromPem(.{ .value = broken }));
    const failure = (try storage.Client.initPem(&arena, .{ .org = "acme" }, .{ .value = broken }, &signer, transport, clock, null)).fail;
    try equal(.configure, failure.operation);
    try string("invalid_key", failure.code);
}
