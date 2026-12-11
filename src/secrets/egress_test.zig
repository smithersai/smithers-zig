const std = @import("std");
const binding = @import("binding.zig");
const egress = @import("egress.zig");
const placeholder = @import("placeholder.zig");

const token = placeholder.prefix ++ "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const stale = placeholder.prefix ++ "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
const value = "demo-fixture/value";
const other_value = "another-fixture-value";
const policy: egress.Policy = .{
    .secrets = &.{
        .{
            .name = "API_TOKEN",
            .placeholder = token,
            .hosts = &.{"api.example.com"},
            .methods = &.{ "GET", "POST", "HEAD" },
        },
        .{ .name = "OTHER_TOKEN", .placeholder = stale, .hosts = &.{"packages.example.com"} },
    },
    .allow = &.{"assets.example.com"},
};

const Fixture = struct {
    revealed: usize = 0,
    audits: usize = 0,
    sent: usize = 0,
    released: usize = 0,
    read_at: usize = 0,
    observed: usize = 0,
    audit_status: union(enum) { forwarded, refused: egress.Refusal } = .forwarded,
    last_observation: egress.Outcome = .forwarded,
    observed_failure: ?egress.Telemetry.Failure = null,
    audit_fails: bool = false,
    malformed_value: bool = false,
    value_override: ?[]const u8 = null,
    body_read_fails: bool = false,
    saw_authorization: bool = false,
    saw_body: bool = false,
    saw_query: bool = false,
    saw_identity: bool = false,
    saw_range: bool = false,
    saw_manual: bool = false,
    response_headers: []const egress.Header = &.{},
    status: u16 = 302,

    fn services(fixture: *Fixture) egress.Services {
        return .{
            .vault = .{ .context = fixture, .reveal = reveal },
            .audit = .{ .context = fixture, .record = audit },
            .transport = .{ .context = fixture, .send_manual = send },
            .telemetry = .{ .context = fixture, .observe = observe },
            .clock = .{ .context = null, .millis = now },
        };
    }

    fn reveal(context: ?*anyopaque, _: std.Io, name: []const u8) error{ SecretUnavailable, Canceled }!binding.Redacted {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        fixture.revealed += 1;
        if (std.mem.eql(u8, name, "API_TOKEN")) return .init(fixture.value_override orelse value);
        if (std.mem.eql(u8, name, "OTHER_TOKEN")) return .init(if (fixture.malformed_value) "short" else other_value);
        return error.SecretUnavailable;
    }

    fn audit(context: ?*anyopaque, _: std.Io, entry: egress.Entry) error{ AuditUnavailable, Canceled }!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        fixture.audits += 1;
        switch (entry.outcome) {
            .forwarded => fixture.audit_status = .forwarded,
            .refused => |code| fixture.audit_status = .{ .refused = code },
        }
        if (fixture.audit_fails) return error.AuditUnavailable;
    }

    fn send(
        context: ?*anyopaque,
        _: std.Io,
        request: egress.Outgoing,
    ) error{ TransportFailed, Canceled }!egress.Response {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        fixture.sent += 1;
        fixture.saw_manual = request.redirects == .manual and request.trace_headers == .disabled;
        fixture.saw_query = std.mem.eql(u8, request.target.path_and_query, "/v1?token=" ++ token);
        if (request.body == .bytes) fixture.saw_body = std.mem.eql(u8, request.body.bytes, token);
        for (request.headers) |header| {
            if (std.mem.eql(u8, header.name, "authorization")) {
                const plain = "fixture:" ++ value;
                const encoder = std.base64.standard.Encoder;
                var encoded: [encoder.calcSize(plain.len)]u8 = undefined;
                _ = encoder.encode(&encoded, plain);
                const basic = "Basic ".* ++ encoded;
                fixture.saw_authorization = std.mem.eql(u8, header.value, "Bearer " ++ value) or
                    std.mem.eql(u8, header.value, &basic);
            }
            if (std.mem.eql(u8, header.name, "accept-encoding")) fixture.saw_identity =
                std.mem.eql(u8, header.value, "identity");
            if (std.mem.eql(u8, header.name, "range")) fixture.saw_range = true;
        }
        return .{
            .status = fixture.status,
            .headers = fixture.response_headers,
            .body = .{ .context = fixture, .read = read },
            .context = fixture,
            .release = close,
        };
    }

    fn read(context: ?*anyopaque, _: std.Io, buffer: []u8) error{ ReadFailed, Canceled }!usize {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        if (fixture.body_read_fails) return error.ReadFailed;
        const body = "head demo-fixture%2fvalue " ++ other_value ++ " tail";
        const chunk = @min(4, @min(buffer.len, body.len - fixture.read_at));
        @memcpy(buffer[0..chunk], body[fixture.read_at..][0..chunk]);
        fixture.read_at += chunk;
        return chunk;
    }

    fn close(context: ?*anyopaque, _: std.Io) void {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        fixture.released += 1;
    }

    fn observe(context: ?*anyopaque, observation: egress.Telemetry.Observation) void {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        fixture.observed += 1;
        fixture.last_observation = observation.outcome;
        fixture.observed_failure = observation.failure;
    }

    fn now(_: ?*anyopaque, _: std.Io) u64 {
        return 1;
    }
};

test "egress refuses moved, embedded, insecure and cross-host placeholders before vault access" {
    const cases = [_]struct { url: []const u8, authorization: []const u8, code: egress.Refusal }{
        .{ .url = "not a url", .authorization = "Bearer " ++ token, .code = .invalid_url },
        .{ .url = "https://user:password@api.example.com/", .authorization = token, .code = .invalid_url },
        .{ .url = "https://127.0x1/", .authorization = token, .code = .invalid_url },
        .{ .url = "https://api.example.com:8443/", .authorization = token, .code = .port_not_allowed },
        .{ .url = "https://elsewhere.example/", .authorization = token, .code = .host_not_allowed },
        .{ .url = "https://packages.example.com/", .authorization = token, .code = .secret_not_allowed },
        .{ .url = "https://api.example.com/", .authorization = "prefix" ++ token, .code = .embedded_placeholder },
        .{ .url = "http://api.example.com/", .authorization = token, .code = .insecure_scheme },
    };
    for (cases) |case| {
        var fixture: Fixture = .{};
        var result = try egress.execute(std.testing.allocator, std.testing.io, fixture.services(), .{
            .method = "GET",
            .url = case.url,
            .headers = &.{.{ .name = "authorization", .value = case.authorization }},
        }, policy);
        defer result.deinit(std.testing.io);
        try std.testing.expectEqual(case.code, result.refused.code);
        try std.testing.expectEqual(@as(usize, 0), fixture.revealed);
        try std.testing.expectEqual(@as(usize, 0), fixture.sent);
        try std.testing.expectEqual(@as(usize, 1), fixture.audits);
        try std.testing.expectEqual(case.code, fixture.audit_status.refused);
    }
}

test "egress substitutes only allowed headers and scrubs redirects and streamed responses" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = .{ .response_headers = &.{
        .{ .name = "Location", .value = "https://elsewhere.example/" ++ value },
        .{ .name = "Connection", .value = "x-removed" },
        .{ .name = "x-removed", .value = value },
        .{ .name = "Content-Length", .value = "47" },
    } };
    const plain = "fixture:" ++ token;
    const encoder = std.base64.standard.Encoder;
    var encoded: [encoder.calcSize(plain.len)]u8 = undefined;
    _ = encoder.encode(&encoded, plain);
    const basic = "Basic ".* ++ encoded;
    var result = try egress.forward(allocator, io, fixture.services(), .{
        .method = "POST",
        .url = "https://API.example.com:443/v1?token=" ++ token,
        .headers = &.{
            .{ .name = "Authorization", .value = &basic },
            .{ .name = "Range", .value = "bytes=0-1" },
        },
        .body = .{ .bytes = token },
    }, policy);
    defer result.deinit(io);
    try std.testing.expectEqual(@as(u16, 302), result.status());
    try std.testing.expectEqual(@as(usize, 2), fixture.revealed);
    try std.testing.expectEqual(@as(usize, 1), fixture.audits);
    try std.testing.expectEqual(@as(usize, 1), fixture.sent);
    try std.testing.expect(fixture.saw_authorization and fixture.saw_query and fixture.saw_body);
    try std.testing.expect(fixture.saw_manual and fixture.saw_identity and !fixture.saw_range);
    try std.testing.expectEqual(@as(usize, 1), result.answer.headers.len);
    try std.testing.expectEqualStrings("https://elsewhere.example/" ++ token, result.answer.headers[0].value);
    try std.testing.expectEqual(@as(usize, 0), fixture.observed);

    var body: std.Io.Writer.Allocating = .init(allocator);
    defer body.deinit();
    try result.answer.readTo(io, &body.writer);
    try std.testing.expectEqualStrings("head " ++ token ++ " " ++ stale ++ " tail", body.written());
    try std.testing.expectEqual(@as(usize, 1), fixture.released);
    try std.testing.expectEqual(@as(usize, 1), fixture.observed);
    try std.testing.expect(fixture.last_observation == .forwarded);
}

test "vault and audit failures stop transport even for unused secrets" {
    const io = std.testing.io;
    const request: egress.Request = .{ .method = "GET", .url = "https://assets.example.com/" };
    var invalid: Fixture = .{ .malformed_value = true };
    var failed = try egress.forward(std.testing.allocator, io, invalid.services(), request, policy);
    defer failed.deinit(io);
    try std.testing.expectEqualStrings("value", egress.failureBody(&failed).?);
    try std.testing.expectEqual(@as(u16, 503), failed.status());
    try std.testing.expectEqual(@as(usize, 0), invalid.sent);
    try std.testing.expectEqual(@as(usize, 0), invalid.audits);

    var auditing: Fixture = .{ .audit_fails = true };
    var unaudited = try egress.forward(std.testing.allocator, io, auditing.services(), request, policy);
    defer unaudited.deinit(io);
    try std.testing.expectEqualStrings("audit", egress.failureBody(&unaudited).?);
    try std.testing.expectEqual(@as(usize, 0), auditing.sent);
    try std.testing.expectEqual(egress.Telemetry.Failure.audit_unavailable, auditing.observed_failure.?);
}

test "raw encoded bodies close before exposure when a policy has secrets" {
    const io = std.testing.io;
    var fixture: Fixture = .{ .response_headers = &.{
        .{ .name = "Content-Encoding", .value = "gzip" },
        .{ .name = "Connection", .value = "Content-Encoding" },
    } };
    var result = try egress.forward(std.testing.allocator, io, fixture.services(), .{
        .method = "GET",
        .url = "https://assets.example.com/",
    }, policy);
    defer result.deinit(io);
    try std.testing.expectEqual(@as(usize, 1), fixture.released);
    try std.testing.expectEqual(@as(usize, 0), fixture.read_at);
    var writer: std.Io.Writer = .fixed(&.{});
    try std.testing.expectError(error.Broken, result.answer.readTo(io, &writer));
    try std.testing.expect(fixture.last_observation == .broken);
}

test "post-substitution header limit refuses before transport" {
    const io = std.testing.io;
    var large_value: [binding.maximum_value_bytes]u8 = undefined;
    @memset(&large_value, 'x');
    var fixture: Fixture = .{ .value_override = &large_value };
    const many = token ++ ":" ++ token ++ ":" ++ token ++ ":" ++ token;
    var result = try egress.execute(std.testing.allocator, io, fixture.services(), .{
        .method = "POST",
        .url = "https://api.example.com/",
        .headers = &.{.{ .name = "x-tokens", .value = many }},
    }, policy);
    defer result.deinit(io);
    try std.testing.expectEqual(egress.Refusal.headers_too_large, result.refused.code);
    try std.testing.expectEqual(@as(u16, 431), result.status());
    try std.testing.expectEqual(@as(usize, 1), fixture.audits);
    try std.testing.expectEqual(@as(usize, 0), fixture.sent);
}

test "every Connection nomination applies before placeholder discovery" {
    const io = std.testing.io;
    var fixture: Fixture = .{};
    const unknown = placeholder.prefix ++ "1111111111111111111111111111111111111111111111111111111111111111";
    var result = try egress.execute(std.testing.allocator, io, fixture.services(), .{
        .method = "HEAD",
        .url = "https://api.example.com/",
        .headers = &.{
            .{ .name = "CoNNection", .value = "X-One" },
            .{ .name = "connection", .value = "X-Two" },
            .{ .name = "x-one", .value = unknown },
            .{ .name = "X-TWO", .value = "prefix" ++ token },
        },
    }, policy);
    defer result.deinit(io);
    try std.testing.expectEqual(@as(u16, 302), result.status());
    try std.testing.expectEqual(@as(usize, 1), fixture.sent);
    try std.testing.expectEqual(@as(usize, 1), fixture.observed);
    try std.testing.expectEqual(@as(usize, 1), fixture.released);
    try std.testing.expectEqual(@as(usize, 0), fixture.read_at);
}

test "declared decoded responses can be read and stream failures settle as broken" {
    const io = std.testing.io;
    var fixture: Fixture = .{
        .response_headers = &.{.{ .name = "Content-Encoding", .value = "GZIP" }},
        .body_read_fails = true,
    };
    var services = fixture.services();
    services.decodes_content = .fetch;
    var result = try egress.forward(std.testing.allocator, io, services, .{
        .method = "GET",
        .url = "https://assets.example.com/",
    }, policy);
    defer result.deinit(io);
    try std.testing.expectEqual(@as(usize, 0), result.answer.headers.len);
    try std.testing.expectEqual(@as(usize, 0), fixture.released);
    var writer: std.Io.Writer = .fixed(&.{});
    try std.testing.expectError(error.Broken, result.answer.readTo(io, &writer));
    try std.testing.expectEqual(@as(usize, 1), fixture.released);
    try std.testing.expectEqual(@as(usize, 1), fixture.observed);
    try std.testing.expect(fixture.last_observation == .broken);
}
