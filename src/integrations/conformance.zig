//! Conformance for webhook identity and transport policy with synthetic providers.
const std = @import("std");
const integration = @import("../integrations.zig");
const core = integration.core;
const http = integration.credential_http;
const telegram = integration.telegram;
const github = integration.github;

test "signal identity round trips through the namespace and normalizes wire payloads" {
    const gpa = std.testing.allocator;
    const name = try core.signalName(gpa, " github\u{00a0}", " pull_request.opened ");
    defer gpa.free(name);
    try std.testing.expectEqualStrings("integration:github:pull_request.opened", name);
    try std.testing.expectEqualStrings("github", core.parseSignalName(name).?.service);
    try std.testing.expectEqualStrings("pull_request.opened", core.parseSignalName(name).?.event);
    for ([_][]const u8{
        "github:push",              "integration::push",               "integration:github:", "integration:github:push:extra",
        "integration: github:push", "integration:github:push\u{00a0}",
    }) |invalid| try std.testing.expect(core.parseSignalName(invalid) == null);

    const event: core.ExternalEvent = .{
        .source = "github",
        .event_name = name,
        .correlation_id = "acme/project#1",
        .dedupe_key = "key",
        .payload = .null,
        .received_at_ms = 12,
    };
    try event.validate();
    const key = (try event.coalescingKey(gpa)).?;
    defer gpa.free(key);
    try std.testing.expectEqualStrings("integration:github:pull_request.opened:acme/project#1", key);
    const wire = try std.json.Stringify.valueAlloc(gpa, event, .{});
    defer gpa.free(wire);
    try std.testing.expectEqualStrings(
        "{\"source\":\"github\",\"eventName\":\"integration:github:pull_request.opened\"," ++
            "\"correlationId\":\"acme/project#1\",\"payload\":null,\"dedupeKey\":\"key\",\"receivedAtMs\":12}",
        wire,
    );
}

test "HMAC verifies RFC 4231 bytes in hex and base64 without accepting malformed digest lengths" {
    const signatures = integration.signature;
    const secret: [20]u8 = @splat(0x0b);
    const digest = signatures.compute("Hi There", &secret);
    try std.testing.expectEqualStrings("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", &digest);
    const prefixed = " SHA256=b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7\t";
    try std.testing.expect(signatures.verify(.{ .payload = "Hi There", .secret = &secret, .signature = prefixed }));
    try std.testing.expect(signatures.verify(.{ .payload = "Hi There", .secret = &secret, .signature = &digest }));
    const base64 = "sDRMYdjbOFNcqK/OrwvxK4gdwgDJgz2nJuk3bC4yz/c=";
    try std.testing.expect(signatures.verify(.{ .payload = "Hi There", .secret = &secret, .signature = base64 }));
    try std.testing.expect(signatures.verify(.{ .payload = "Hi There", .secret = &secret, .signature = base64[0..43] }));
    try std.testing.expect(!signatures.verify(.{ .payload = "Hi There ", .secret = &secret, .signature = &digest }));
    try std.testing.expect(!signatures.verify(.{
        .payload = "Hi There",
        .secret = &secret,
        .signature = &digest,
        .prefix = "sha256=",
    }));
    try std.testing.expect(!signatures.verify(.{ .payload = "Hi There", .secret = "", .signature = &digest }));
    try std.testing.expect(!signatures.verify(.{
        .payload = "Hi There",
        .secret = &secret,
        .signature = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    }));
    const gpa = std.testing.allocator;
    const key = try signatures.signedBodyKey(gpa, @import("../crypto.zig").Digest.standard, "abc");
    defer gpa.free(key);
    try std.testing.expectEqualStrings(
        "signed-body:sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        key,
    );
}

test "credential config limits cleartext to loopback and GitHub preserves explicit blank-token suppression" {
    const Env = struct {
        fn get(_: ?*anyopaque, key: []const u8) ?[]const u8 {
            if (std.mem.eql(u8, key, "SMITHERS_GITHUB_TOKEN")) return " ";
            if (std.mem.eql(u8, key, "GITHUB_TOKEN")) return " synthetic-gh-token ";
            if (std.mem.eql(u8, key, "SMITHERS_GITHUB_API_BASE_URL")) return " http://127.0.0.1:8111/api/v3/ ";
            return null;
        }
    };
    const env: github.Environment = .{ .context = null, .get = Env.get };
    const gpa = std.testing.allocator;
    var fallback = try github.resolve(gpa, .{}, env);
    defer fallback.deinit();
    try std.testing.expectEqualStrings("synthetic-gh-token", fallback.token.?.bytes);
    try std.testing.expectEqualStrings("http://127.0.0.1:8111/api/v3", fallback.api_base_url);
    try std.testing.expectEqual(@as(u64, 30_000), fallback.request_timeout_ms);
    const formatted = try std.json.Stringify.valueAlloc(gpa, fallback.token.?, .{});
    defer gpa.free(formatted);
    try std.testing.expectEqualStrings("\"[REDACTED]\"", formatted);

    var suppressed = try github.resolve(gpa, .{ .token = " ", .api_base_url = "https://github.example" }, env);
    defer suppressed.deinit();
    try std.testing.expect(suppressed.token == null);
    try std.testing.expectEqualStrings("http://[::1]:9999", try http.endpoint("http://[::1]:9999"));
    for ([_][]const u8{
        "http://example.invalid",          "http://127.0.0.1.example.invalid", "http://127.1",
        "https://user:secret@api.invalid", "https://api.invalid/?secret",      "https://api.invalid/#secret",
        "http://[::1]malformed",           "http://127.0.0.1:0x80",            "https://api.invalid\\alternate",
    }) |bad| try std.testing.expectError(error.InvalidConfig, http.endpoint(bad));
    try std.testing.expectEqual(@as(?u64, 60_000), http.retryAfter(&.{
        .{ .name = "Retry-After", .value = "99999999999999999999999999999" },
    }));
    try std.testing.expect(http.retryAfter(&.{.{ .name = "retry-after", .value = "0x10" }}) == null);
}

test "GitHub push admission distinguishes branch creation, deletion, tags, and malformed refs" {
    const gpa = std.testing.allocator;
    const prior = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const next = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const zero = "0000000000000000000000000000000000000000";
    var payload: std.json.ObjectMap = .empty;
    defer payload.deinit(gpa);
    try payload.put(gpa, "before", .{ .string = zero });
    try payload.put(gpa, "after", .{ .string = next });
    try payload.put(gpa, "ref", .{ .string = "refs/heads/feature/test" });
    const json: core.Json = .{ .object = payload };
    try std.testing.expectEqual(.no_candidate, github.pushSource(json).refused);

    try payload.put(gpa, "created", .{ .bool = true });
    try std.testing.expectEqualStrings("feature/test", github.pushSource(.{ .object = payload }).accepted.commit.branch.?);
    try payload.put(gpa, "ref", .{ .string = "refs/tags/v1.0.0" });
    try std.testing.expectEqualStrings("v1.0.0", github.pushSource(.{ .object = payload }).accepted.commit.tag.?);
    try payload.put(gpa, "ref", .{ .string = "refs/tags/v1\u{3000}0" });
    try std.testing.expectEqual(.malformed, github.pushSource(.{ .object = payload }).refused);

    try payload.put(gpa, "ref", .{ .string = "refs/heads/discard" });
    try payload.put(gpa, "deleted", .{ .bool = true });
    try std.testing.expectEqual(.deleted_identity, github.pushSource(.{ .object = payload }).refused);
    try payload.put(gpa, "before", .{ .string = prior });
    try payload.put(gpa, "after", .{ .string = zero });
    try std.testing.expectEqualStrings("refs/heads/discard", github.pushSource(.{ .object = payload }).accepted.deleted);
}

const TelegramFixture = struct {
    requests: usize = 0,
    credential_calls: usize = 0,
    stamps: usize = 0,
    status: u16 = 200,
    body: []const u8 =
        \\{"ok":true,"result":[{"update_id":7,"message":{"chat":{"id":9},"message_thread_id":"thread"}},
        \\{"update_id":11,"edited_message":{"chat":{"id":"9"},"text":"edited"}},
        \\{"update_id":14,"message":{"chat":{"id":10},"text":"refused"}},
        \\{"update_id":12,"inline_query":{"id":"ignored"}}]}
    ,
    transport_error: ?http.TransportError = null,

    fn token(context: ?*anyopaque, allocator: core.Allocator, _: std.Io, key: []const u8) core.IntegrationError!?http.Secret {
        const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidConfig));
        if (!std.mem.eql(u8, key, telegram.token_env)) return error.InvalidConfig;
        fixture.credential_calls += 1;
        return .{ .bytes = try allocator.dupe(u8, "12345:Synthetic_Token") };
    }

    fn time(context: ?*anyopaque, _: std.Io) std.Io.Cancelable!i64 {
        const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.Canceled));
        fixture.stamps += 1;
        return 123_456;
    }

    fn send(
        context: ?*anyopaque,
        _: core.Allocator,
        _: std.Io,
        request: http.Request,
    ) http.TransportError!http.Response {
        const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.Unreachable));
        if (request.method != .POST or request.redirect != .manual or request.tracing != .disabled or
            request.deadline_ms != 35_000 or request.max_body_bytes != telegram.max_body_bytes or
            !std.mem.eql(u8, request.url.bytes, "https://api.telegram.org/bot12345:Synthetic_Token/getUpdates") or
            !std.mem.startsWith(u8, request.body, "{\"timeout\":25,\"allowed_updates\":[\"message\",\"edited_message\"]"))
            return error.Unreachable;
        fixture.requests += 1;
        if (fixture.transport_error) |failure| return failure;
        return .{ .status = fixture.status, .body = fixture.body };
    }

    fn source(fixture: *@This(), options: telegram.Options) core.IntegrationError!telegram.Source {
        return telegram.Source.init(
            std.testing.allocator,
            std.testing.io,
            .{ .context = fixture, .now_millis = time },
            .{ .context = fixture, .send = send },
            .{ .context = fixture, .load = token },
            options,
        );
    }
};

test "Telegram poll proposes an offset past unrecognized and denied updates and emits both chat and thread identities" {
    var fixture: TelegramFixture = .{};
    var source = try fixture.source(.{ .source_id = "bot:🧪", .allowed_chat_ids = &.{.{ .number = 9 }} });
    defer source.deinit();
    try std.testing.expectError(error.InvalidConfig, source.poll(std.testing.allocator, "1e3"));
    try std.testing.expectEqual(@as(usize, 0), fixture.requests);
    var result = try source.poll(std.testing.allocator, "7");
    defer result.deinit();
    try std.testing.expectEqualStrings("15", result.batch.cursor.?);
    try std.testing.expectEqual(@as(usize, 3), result.batch.events.len);
    try std.testing.expectEqualStrings("update:6:bot:🧪:7", result.batch.events[0].dedupe_key);
    try std.testing.expectEqualStrings("update:6:bot:🧪:7:thread", result.batch.events[1].dedupe_key);
    try std.testing.expectEqualStrings("chat:9:thread:thread", result.batch.events[1].correlation_id.?);
    try std.testing.expectEqualStrings(telegram.edited_message_event, result.batch.events[2].event_name);
    try std.testing.expectEqual(@as(i64, 123_456), result.batch.events[2].received_at_ms);
    try std.testing.expectEqual(@as(usize, 1), fixture.credential_calls);
    try std.testing.expectEqual(@as(usize, 1), fixture.stamps);
}

test "Telegram refuses malformed batches atomically, never retries redirects, and bounds retry waits" {
    var fixture: TelegramFixture = .{ .status = 429, .body =
        \\{"ok":false,"parameters":{"retry_after":9999},"description":"provider response"}
    };
    var source = try fixture.source(.{ .allowed_chat_ids = &.{.{ .text = "9" }}, .bot_token = "12345:Synthetic_Token" });
    defer source.deinit();
    var limited = try source.poll(std.testing.allocator, null);
    defer limited.deinit();
    try std.testing.expect(limited.failure.retryable);
    try std.testing.expectEqual(@as(?u64, 60_000), limited.failure.retry_after_ms);
    try std.testing.expectEqual(@as(usize, 0), fixture.credential_calls);

    fixture.status = 302;
    var redirect = try source.poll(std.testing.allocator, null);
    defer redirect.deinit();
    try std.testing.expect(!redirect.failure.retryable);
    try std.testing.expectEqual(@as(?u16, 302), redirect.failure.status);

    fixture.status = 200;
    fixture.body =
        \\{"ok":true,"result":[{"update_id":1,"message":{"chat":{"id":9}}},{"update_id":"2"}]}
    ;
    var malformed = try source.poll(std.testing.allocator, null);
    defer malformed.deinit();
    try std.testing.expectEqual(core.Reason.@"decode-failed", malformed.failure.reason);
    try std.testing.expectEqual(@as(?usize, 1), malformed.failure.update_index);

    fixture.transport_error = error.Timeout;
    var timed_out = try source.poll(std.testing.allocator, null);
    defer timed_out.deinit();
    try std.testing.expect(timed_out.failure.retryable);
    try std.testing.expect(timed_out.failure.timed_out);
    fixture.transport_error = error.Canceled;
    try std.testing.expectError(error.Canceled, source.poll(std.testing.allocator, null));
}

test "signed webhook verifies first and binds dedupe identity to the signed bytes" {
    const ingress = integration.ingress;
    const sig = integration.signature;
    const Fixture = struct {
        calls: usize = 0,
        decoded: usize = 0,

        fn credential(context: ?*anyopaque, allocator: core.Allocator, _: std.Io, name: []const u8) core.IntegrationError!?http.Secret {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidConfig));
            fixture.calls += 1;
            if (!std.mem.eql(u8, name, "fixture-webhook")) return error.CredentialsMissing;
            return .{ .bytes = try allocator.dupe(u8, "synthetic-webhook-material") };
        }

        fn decode(context: ?*anyopaque, _: core.Allocator, _: ingress.Raw, payload: core.Json) core.IntegrationError!ingress.Decoded {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidConfig));
            fixture.decoded += 1;
            return .{
                .source = "github",
                .event_name = "integration:github:push",
                .correlation_id = core.readString(payload, "repository.full_name"),
                .payload = payload,
            };
        }
    };
    var fixture: Fixture = .{};
    const gpa = std.testing.allocator;
    const digest = @import("../crypto.zig").Digest.standard;
    const credentials: http.Credentials = .{ .context = &fixture, .load = Fixture.credential };
    const decoder: ingress.Decoder = .{ .context = &fixture, .decode = Fixture.decode };
    const options: ingress.Options = .{
        .credential_ref = "fixture-webhook",
        .signature_header = "x-hub-signature-256",
        .required_prefix = sig.github_prefix,
    };
    const body =
        \\{"repository":{"full_name":"example/project"}}
    ;
    const hex = sig.compute(body, "synthetic-webhook-material");
    const signed = sig.github_prefix.* ++ hex;
    var raw: ingress.Raw = .{
        .body = "{bad json",
        .received_at_ms = 100,
        .headers = &.{.{ .name = "X-Hub-Signature-256", .value = &signed }},
    };
    try std.testing.expectError(error.InvalidSignature, ingress.admit(gpa, std.testing.io, digest, credentials, decoder, options, raw));
    try std.testing.expectEqual(@as(usize, 0), fixture.decoded);

    raw.body = body;
    var event = try ingress.admit(gpa, std.testing.io, digest, credentials, decoder, options, raw);
    defer event.deinit();
    try std.testing.expectEqualStrings("example/project", event.event.correlation_id.?);
    raw.headers = &.{
        .{ .name = "X-Github-Delivery", .value = "different-delivery-id" },
        .{ .name = "X-Hub-Signature-256", .value = &signed },
    };
    var replay = try ingress.admit(gpa, std.testing.io, digest, credentials, decoder, options, raw);
    defer replay.deinit();
    try std.testing.expectEqualStrings(event.event.dedupe_key, replay.event.dedupe_key);
    try std.testing.expectEqual(@as(usize, 2), fixture.decoded);
    try std.testing.expectEqual(@as(usize, 3), fixture.calls);
}

test "PKCE matches the RFC S256 challenge and validates secret verifier and entropy inputs" {
    const pkce = integration.pkce;
    const digest = @import("../crypto.zig").Digest.standard;
    const RFC = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    const challenge = try pkce.challenge(digest, RFC);
    try std.testing.expectEqualStrings(expected, &challenge);
    try std.testing.expectError(error.InvalidConfig, pkce.challenge(digest, RFC[1..]));
    try std.testing.expectError(error.InvalidConfig, pkce.challenge(digest, RFC ++ " "));

    const Random = struct {
        fn fill(_: ?*anyopaque, _: std.Io, bytes: []u8) std.Io.RandomSecureError!void {
            @memset(bytes, 0);
        }
    };
    const gpa = std.testing.allocator;
    const entropy: pkce.Entropy = .{ .context = null, .fill = Random.fill };
    var pair = try pkce.create(gpa, std.testing.io, entropy, digest, 32);
    defer pair.deinit(gpa);
    try std.testing.expectEqualStrings("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", pair.verifier.bytes);
    try std.testing.expectEqual(@as(usize, 43), pair.challenge.len);
    try std.testing.expectError(error.InvalidConfig, pkce.create(gpa, std.testing.io, entropy, digest, 31));
}
