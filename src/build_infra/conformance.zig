//! Source-grounded build worker policy and publication tests with injected hosts.
const std = @import("std");
const crypto = @import("../crypto.zig");
const infra = @import("../build_infra.zig");

const Allocator = std.mem.Allocator;
const policy = infra.policy;
const admission = infra.admission;
const pub_cache = infra.publication;
const retention = infra.retention;
const a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const c = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

const read_token = "TestOnlyReadCredential1234567890";
const write_token = "TestOnlyWriteCredential1234567890";
const read_header = "Bearer " ++ read_token;
const write_header = "Bearer " ++ write_token;

test "deployment keeps the production budgets stable and refuses unsafe stage and credential inputs" {
    try std.testing.expectError(error.StateSyncRequired, policy.stateSyncGuard(null));
    try std.testing.expectError(error.StateSyncRequired, policy.stateSyncGuard("true"));
    try policy.stateSyncGuard("1");
    try std.testing.expect(policy.cacheOnly("1"));
    try std.testing.expect(!policy.cacheOnly("true"));
    try std.testing.expect(!policy.forceDestroyBucket("prod", true));
    try std.testing.expect(!policy.forceDestroyBucket("vibelang", true));
    try std.testing.expect(policy.forceDestroyBucket("test", true));
    try std.testing.expect(!policy.forceDestroyBucket("test", false));
    try std.testing.expectEqual(@as(u32, 1001), policy.budgetNamespaces("prod").request);
    try std.testing.expectEqual(@as(u32, 1002), policy.budgetNamespaces("prod").find_missing);
    const dev = policy.budgetNamespaces("dev");
    try std.testing.expectEqual(@as(u32, 159_837_112), dev.request);
    try std.testing.expectEqual(dev.request + 1, dev.find_missing);
    const dataset = try policy.metricsDataset(std.testing.allocator, "feat.x/🧪");
    defer std.testing.allocator.free(dataset);
    try std.testing.expectEqualStrings("smithers_build_cache_requests_feat_x___", dataset);
    try std.testing.expectError(error.TokenClasses, policy.validateToken("12345678901234567890123456789012"));
    try std.testing.expectError(error.TokenShape, policy.validateToken(" TestOnlyReadCredential1234567890"));
    try std.testing.expectError(error.SameVerifiers, policy.Verifiers.fromTokens(.standard, read_token, read_token));
    const verifiers = try policy.Verifiers.fromTokens(.standard, read_token, write_token);
    try std.testing.expectEqual(try crypto.Digest.standard.hash(read_token), verifiers.read);
    const key = try policy.budgetKey(std.testing.allocator, "dev", verifiers.read);
    defer std.testing.allocator.free(key);
    const hex = std.fmt.bytesToHex(verifiers.read, .lower);
    try std.testing.expectEqualStrings("dev/", key[0..4]);
    try std.testing.expectEqualStrings(&hex, key[4..]);
}

const BudgetFixture = struct {
    calls: [16]admission.BudgetRoute = undefined,
    count: usize = 0,
    refuse: ?admission.BudgetRoute = null,
    failure: bool = false,

    fn charge(ptr: ?*anyopaque, _: std.Io, digest: [32]u8, route: admission.BudgetRoute) admission.Error!bool {
        const fixture: *@This() = @ptrCast(@alignCast(ptr orelse return error.DependencyFailed));
        if (fixture.count >= fixture.calls.len) return error.DependencyFailed;
        const reader = crypto.Digest.standard.hash(read_token) catch return error.DependencyFailed;
        const writer = crypto.Digest.standard.hash(write_token) catch return error.DependencyFailed;
        if (!std.mem.eql(u8, &digest, &reader) and !std.mem.eql(u8, &digest, &writer)) return error.DependencyFailed;
        fixture.calls[fixture.count] = route;
        fixture.count += 1;
        if (fixture.failure) return error.DependencyFailed;
        return fixture.refuse != route;
    }

    fn authorizer(fixture: *@This(), namespace: []const u8) !admission.Authorizer {
        const verifiers = try policy.Verifiers.fromTokens(.standard, read_token, write_token);
        return admission.Authorizer.init(.standard, verifiers, namespace, .{ .context = fixture, .charge = charge });
    }
};

test "cache admission checks write authority before budgets and constrains namespaced readers" {
    var budget: BudgetFixture = .{};
    var namespace = "repo/".*;
    const authorizer = try budget.authorizer(&namespace);
    namespace[0] = 'x';
    var state: admission.State = .{};
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const unauthenticated = try authorizer.admit(alloc, io, &state, .{ .method = .GET, .target = "/ac/repo%2Fkey" });
    try std.testing.expectEqual(@as(u16, 401), unauthenticated.refused.status);
    const forbidden_put = try authorizer.admit(alloc, io, &state, .{ .method = .PUT, .target = "/unknown", .authorization = read_header });
    try std.testing.expectEqual(@as(u16, 403), forbidden_put.refused.status);
    try std.testing.expectEqual(@as(usize, 0), budget.count);

    var read = try authorizer.admit(alloc, io, &state, .{ .method = .GET, .target = "/ac/repo%2Fkey", .authorization = read_header });
    defer read.authorized.deinit();
    try std.testing.expectEqualStrings("repo/key", read.authorized.route.action.key);
    try std.testing.expectEqual(.read, read.authorized.route.action.op);
    const other_namespace = try authorizer.admit(alloc, io, &state, .{
        .method = .GET,
        .target = "/ac/other%2Fkey",
        .authorization = read_header,
    });
    try std.testing.expectEqual(@as(u16, 403), other_namespace.refused.status);
    const forbidden_cas = try authorizer.admit(alloc, io, &state, .{
        .method = .POST,
        .target = "/cas/findMissing",
        .authorization = read_header,
    });
    try std.testing.expectEqual(@as(u16, 403), forbidden_cas.refused.status);
    try std.testing.expectEqualSlices(admission.BudgetRoute, &.{ .request, .request, .request }, budget.calls[0..budget.count]);
}

test "findMissing charges both budgets and releases both slots when charging fails" {
    var budget: BudgetFixture = .{ .refuse = .find_missing };
    const authorizer = try budget.authorizer("");
    var state: admission.State = .{ .limits = .{ .request = 1, .find_missing = 1 } };
    const alloc = std.testing.allocator;
    const request: admission.Request = .{ .method = .POST, .target = "/cas/findMissing", .authorization = read_header };
    const exhausted = try authorizer.admit(alloc, std.testing.io, &state, request);
    try std.testing.expectEqual(@as(u16, 429), exhausted.refused.status);
    try std.testing.expectEqualSlices(admission.BudgetRoute, &.{ .request, .find_missing }, budget.calls[0..budget.count]);

    budget.refuse = null;
    var found = try authorizer.admit(alloc, std.testing.io, &state, request);
    try std.testing.expect(found.authorized.route == .find_missing);
    const concurrent = try authorizer.admit(alloc, std.testing.io, &state, request);
    try std.testing.expectEqual(@as(u16, 503), concurrent.refused.status);
    found.authorized.deinit();

    budget.failure = true;
    try std.testing.expectError(error.DependencyFailed, authorizer.admit(alloc, std.testing.io, &state, request));
    budget.failure = false;
    var retried = try authorizer.admit(alloc, std.testing.io, &state, request);
    defer retried.authorized.deinit();
    try std.testing.expect(retried.authorized.route == .find_missing);
}

test "cache route receipts retain download slots and action deletion fences validate as a pair" {
    var budget: BudgetFixture = .{};
    const authorizer = try budget.authorizer("");
    var state: admission.State = .{ .limits = .{ .artifact_read = 1 } };
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const artifact: admission.Request = .{ .method = .GET, .target = "/cas/" ++ a, .authorization = read_header };
    var first = try authorizer.admit(gpa, io, &state, artifact);
    try std.testing.expectEqualStrings(a, &first.authorized.route.artifact.digest);
    const busy = try authorizer.admit(gpa, io, &state, artifact);
    try std.testing.expectEqual(@as(u16, 503), busy.refused.status);
    first.authorized.deinit();
    var resumed = try authorizer.admit(gpa, io, &state, artifact);
    defer resumed.authorized.deinit();

    var deletion = try authorizer.admit(gpa, io, &state, .{
        .method = .DELETE,
        .target = "/ac/test?recordedRunId=run+one&recordedEventSeq=007",
        .authorization = write_header,
    });
    defer deletion.authorized.deinit();
    try std.testing.expectEqualStrings("run one", deletion.authorized.route.action.fence.?.run_id);
    try std.testing.expectEqual(@as(u64, 7), deletion.authorized.route.action.fence.?.event_seq);
    for ([_][]const u8{
        "recordedRunId=x",
        "recordedRunId=%00&recordedEventSeq=0",
        "recordedRunId=x&recordedRunId=y&recordedEventSeq=0",
        "recordedRunId=x&recordedEventSeq=9007199254740992",
    }) |query| {
        const target = try std.mem.concat(gpa, u8, &.{ "/ac/test?", query });
        defer gpa.free(target);
        const refused = try authorizer.admit(gpa, io, &state, .{ .method = .DELETE, .target = target, .authorization = write_header });
        try std.testing.expectEqual(@as(u16, 400), refused.refused.status);
    }
    const unsupported = try authorizer.admit(gpa, io, &state, .{
        .method = .GET,
        .target = "/ac/test?recordedEventSeq=0",
        .authorization = read_header,
    });
    try std.testing.expectEqual(@as(u16, 422), unsupported.refused.status);
}

test "result-only publication preserves body bytes and refuses lossy JSON, invalid references and provenance" {
    const gpa = std.testing.allocator;
    const raw = "{ \"keyDigest\": \"entry\", \"result\": {\"b\":2,\"a\":1}, \"createdAtMs\": 4 }";
    var first = try pub_cache.parseAction(gpa, "entry", .{ .bytes = raw, .content_type = "Application/JSON; charset=utf-8" });
    defer first.deinit();
    try std.testing.expectEqualStrings(raw, first.body);
    try std.testing.expectEqualStrings("{\"a\":1,\"b\":2}", first.result_json);
    try std.testing.expectEqual(@as(?u64, 4), first.created_at_ms);
    var retry = try pub_cache.parseAction(gpa, "entry", .{
        .bytes = "{\"result\":{\"a\":1,\"b\":2},\"keyDigest\":\"entry\",\"createdAtMs\":12,\"meta\":{\"more\":true}}",
        .content_type = "application/vnd.smithers+json",
    });
    defer retry.deinit();
    try std.testing.expectEqual(.identical, pub_cache.arbitrate(first.result_json, retry));

    for ([_][]const u8{ "-0", "0.0", "1e0", "1000000000000000000000", "9007199254740993" }) |lexeme| {
        try std.testing.expectError(error.LossyNumber, pub_cache.parseAction(gpa, "entry", .{ .bytes = lexeme, .content_type = "application/json" }));
    }
    try std.testing.expectError(error.DuplicateMember, pub_cache.parseAction(gpa, "entry", .{
        .bytes = "{\"x\":1,\"\\u0078\":2}",
        .content_type = "application/json",
    }));
    try std.testing.expectError(error.KeyMismatch, pub_cache.parseAction(gpa, "entry", .{
        .bytes = "{\"keyDigest\":\"different\",\"result\":1}",
        .content_type = "application/json",
    }));
    try std.testing.expectError(error.InvalidMetadata, pub_cache.parseAction(gpa, "entry", .{
        .bytes = "{\"keyDigest\":\"entry\",\"result\":1,\"meta\":{\"boundary\":{\"declaredOutputs\":{\"outputs\":[{\"digest\":\"invalid\"}]}}}}",
        .content_type = "application/json",
    }));
    try std.testing.expectError(error.UnsupportedProvenance, pub_cache.parseAction(gpa, "entry", .{
        .bytes = "{\"keyDigest\":\"entry\",\"result\":1,\"recordedRunId\":\"run\",\"recordedEventSeq\":2}",
        .content_type = "application/json",
    }));
    try std.testing.expectError(error.InvalidContentLength, pub_cache.parseAction(gpa, "entry", .{
        .bytes = "{}",
        .content_type = "application/json",
        .content_length = "1",
    }));
    try pub_cache.validateStoredBody(gpa, "entry", "{\"keyDigest\":\"entry\",\"result\":1.0}");
    try std.testing.expectError(error.LossyNumber, pub_cache.validateStoredBody(gpa, "entry", "-0"));
}

test "artifact and findMissing validation preserve digest identity and requested order" {
    const gpa = std.testing.allocator;
    const content: pub_cache.Body = .{ .bytes = "abc", .content_type = "application/octet-stream", .content_length = "3" };
    const digest = try crypto.Digest.standard.digest(content.bytes);
    try pub_cache.validateArtifact(.standard, digest, content, false, pub_cache.max_artifact_body_bytes);
    try std.testing.expectError(error.UnsupportedContentRange, pub_cache.validateArtifact(.standard, digest, content, true, 3));
    try std.testing.expectError(error.DigestMismatch, pub_cache.validateArtifact(.standard, a.*, content, false, 3));

    const requested = try pub_cache.parseFindMissing(gpa, .{
        .bytes = "{\"digests\":[\"" ++ b ++ "\",\"" ++ a ++ "\",\"" ++ b ++ "\"]}",
        .content_type = "application/json",
    });
    defer gpa.free(requested);
    try std.testing.expectEqual(@as(usize, 2), requested.len);
    try std.testing.expectEqualStrings(b, &requested[0]);
    try std.testing.expectEqualStrings(a, &requested[1]);
    const missing = try pub_cache.missing(gpa, requested, &.{b.*});
    defer gpa.free(missing);
    try std.testing.expectEqualStrings(a, &missing[0]);
    try std.testing.expectError(error.UnrequestedDigest, pub_cache.missing(gpa, requested, &.{c.*}));
}

test "retention reports backlog at the time boundary and counts a final short batch" {
    const Fixture = struct {
        clock_calls: u64 = 0,
        count: usize = 0,
        always_full: bool = true,

        fn time(ptr: ?*anyopaque, _: std.Io) std.Io.Cancelable!u64 {
            const fixture: *@This() = @ptrCast(@alignCast(ptr orelse return error.Canceled));
            fixture.clock_calls += 1;
            return fixture.clock_calls * 10_000;
        }

        fn remove(ptr: ?*anyopaque, _: Allocator, _: std.Io, cutoff: []const u8, size: usize) retention.Error!usize {
            const fixture: *@This() = @ptrCast(@alignCast(ptr orelse return error.DependencyFailed));
            if (size != 500 or !std.mem.eql(u8, cutoff, "2026-04-01T00:00:00.000Z")) return error.DependencyFailed;
            fixture.count += 1;
            return if (fixture.always_full or fixture.count == 1) 500 else 2;
        }
    };
    var fixture: Fixture = .{};
    const clock: retention.Clock = .{ .context = &fixture, .millis = Fixture.time };
    const repo: retention.DeleteBatch = .{ .context = &fixture, .remove = Fixture.remove };
    const cutoff = "2026-04-01T00:00:00.000Z";
    const full = try retention.sweep(std.testing.allocator, std.testing.io, repo, clock, cutoff, .{ .millis = 20_000 });
    try std.testing.expect(full.backlog);
    try std.testing.expectEqual(@as(usize, 1000), full.removed);
    fixture = .{ .always_full = false };
    const done = try retention.sweep(std.testing.allocator, std.testing.io, repo, clock, cutoff, .{});
    try std.testing.expect(!done.backlog);
    try std.testing.expectEqual(@as(usize, 502), done.removed);
}

test "stage budget bindings share a credential digest without exposing the bearer" {
    const Recorder = struct {
        hit: bool = false,
        allowed: bool,

        fn charge(ptr: ?*anyopaque, _: std.Io, key: []const u8) admission.Error!bool {
            const recorder: *@This() = @ptrCast(@alignCast(ptr orelse return error.DependencyFailed));
            const digest = crypto.Digest.standard.digest(read_token) catch return error.DependencyFailed;
            if (!std.mem.startsWith(u8, key, "review-2/") or
                !std.mem.eql(u8, key["review-2/".len..], &digest)) return error.DependencyFailed;
            recorder.hit = true;
            return recorder.allowed;
        }
    };
    var all: Recorder = .{ .allowed = true };
    var find: Recorder = .{ .allowed = false };
    var limited: admission.StageBudget = .{
        .allocator = std.testing.allocator,
        .stage = "review-2",
        .request = .{ .context = &all, .charge_key = Recorder.charge },
        .find_missing = .{ .context = &find, .charge_key = Recorder.charge },
    };
    const service = limited.service();
    const digest = try crypto.Digest.standard.hash(read_token);
    try std.testing.expect(try service.charge(service.context, std.testing.io, digest, .request));
    try std.testing.expect(!try service.charge(service.context, std.testing.io, digest, .find_missing));
    try std.testing.expect(all.hit and find.hit);
}

test "action publication accounts for storage bytes even when the request fits its body limit" {
    const gpa = std.testing.allocator;
    const text = try gpa.alloc(u8, 1_004_000);
    defer gpa.free(text);
    @memset(text, 'q');
    text[0] = '"';
    text[text.len - 1] = '"';
    try std.testing.expect(text.len < pub_cache.max_action_body_bytes);
    try std.testing.expectError(error.RowTooLarge, pub_cache.parseAction(gpa, "entry", .{
        .bytes = text,
        .content_type = "application/json",
    }));
}

// Fixtures checked against canonicalJson and jsonTextFault from the pinned
// build-cache Worker in Node. The hosted profile retains these wire strings.
test "hosted action profile matches Worker surrogate arbitration and keeps strict identity checks" {
    const gpa = std.testing.allocator;
    const media = "application/json";
    const first =
        \\{"keyDigest":"k","result":{"\uDC00":"\uD800","😀":"pair","\uD800":"€\u0000\u0420\uE000\uD800\uE000","A":1,"𐀀":"pair-low"},"createdAtMs":4}
    ;
    const retry =
        \\{"result":{"𐀀":"pair-low","\ud800":"€\u0000Р\ud800","A":1,"\udc00":"\ud800","\uD83D\uDE00":"pair"},"keyDigest":"k"}
    ;
    const canonical =
        \\{"A":1,"\ud800":"€\u0000Р\ud800","𐀀":"pair-low","😀":"pair","\udc00":"\ud800"}
    ;
    try std.testing.expectError(error.InvalidJson, pub_cache.parseAction(gpa, "k", .{ .bytes = first, .content_type = media }));
    try std.testing.expectError(error.InvalidJson, pub_cache.validateStoredBody(gpa, "k", first));
    var stored = try pub_cache.parseActionWith(gpa, "k", .{ .bytes = "\xef\xbb\xbf" ++ first, .content_type = media }, .hosted);
    defer stored.deinit();
    try std.testing.expectEqualStrings(first, stored.body);
    try std.testing.expectEqualStrings(canonical, stored.result_json);
    try std.testing.expectEqual(@as(?u64, 4), stored.created_at_ms);
    var equivalent = try pub_cache.parseActionWith(gpa, "k", .{ .bytes = retry, .content_type = media }, .hosted);
    defer equivalent.deinit();
    try std.testing.expectEqual(.identical, pub_cache.arbitrate(stored.result_json, equivalent));
    try pub_cache.validateStoredBodyWith(gpa, "k", first, .hosted);
    try pub_cache.validateStoredBodyWith(gpa, "k", "{\"\\ud800\":1,\"\\uD800\":2}", .hosted);

    for ([_]struct { bytes: []const u8, err: pub_cache.Error }{
        .{ .bytes = "{\"\\ud800\":1,\"\\uD800\":2}", .err = error.DuplicateMember },
        .{ .bytes = "{\"𐀀\":1,\"\\uD800\\uDC00\":2,\"\\uD800\":3}", .err = error.DuplicateMember },
        .{ .bytes = "{\"result\":\"\\uD800\",\"other\":0.0}", .err = error.LossyNumber },
        .{ .bytes = "{\"keyDigest\":\"\\ud800\",\"result\":0}", .err = error.KeyMismatch },
        .{ .bytes = "{\"keyDigest\":\"k\",\"result\":\"\\ud800\",\"recordedRunId\":\"\\ud800\",\"recordedEventSeq\":0}", .err = error.InvalidProvenance },
        .{ .bytes = "{\"keyDigest\":\"k\",\"result\":\"\\ud800\",\"createdAtMs\":-1}", .err = error.InvalidCreatedAt },
        .{ .bytes = "{\"keyDigest\":\"k\",\"result\":\"\\ud800\",\"recordedEventSeq\":0}", .err = error.IncompleteProvenance },
        .{ .bytes = "{\"keyDigest\":\"k\",\"result\":\"\\ud800\",\"meta\":{\"boundary\":{\"declaredOutputs\":{\"outputs\":[{\"digest\":\"\\ud800\"}]}}}}", .err = error.InvalidMetadata },
        .{ .bytes = "\"\xed\xa0\x80\"", .err = error.InvalidUtf8 },
    }) |fixture| {
        try std.testing.expectError(fixture.err, pub_cache.parseActionWith(gpa, "k", .{ .bytes = fixture.bytes, .content_type = media }, .hosted));
    }
}

test "hosted action profile enforces pinned structural bounds on escaped documents" {
    const gpa = std.testing.allocator;
    const width = pub_cache.max_json_depth;
    const escaped = "\"\\ud800\"";
    var exact: [2 * width + escaped.len]u8 = undefined;
    @memset(exact[0..width], '[');
    exact[width..][0..escaped.len].* = escaped.*;
    @memset(exact[width + escaped.len ..], ']');
    var allowed = try pub_cache.parseActionWith(gpa, "k", .{ .bytes = &exact, .content_type = "application/json" }, .hosted);
    defer allowed.deinit();
    try std.testing.expectEqualStrings(&exact, allowed.result_json);
    var too_deep: [exact.len + 2]u8 = undefined;
    too_deep[0] = '[';
    too_deep[1..][0..exact.len].* = exact;
    too_deep[too_deep.len - 1] = ']';
    try std.testing.expectError(error.InvalidMetadata, pub_cache.parseActionWith(gpa, "k", .{
        .bytes = &too_deep,
        .content_type = "application/json",
    }, .hosted));
    const suffix = "\"\\ud800\"]";
    const too_many = try gpa.alloc(u8, 1 + 2 * pub_cache.max_members + suffix.len);
    defer gpa.free(too_many);
    too_many[0] = '[';
    for (0..pub_cache.max_members) |index| too_many[1 + 2 * index ..][0..2].* = "0,".*;
    too_many[too_many.len - suffix.len ..][0..suffix.len].* = suffix.*;
    try std.testing.expectError(error.InvalidMetadata, pub_cache.parseActionWith(gpa, "k", .{
        .bytes = too_many,
        .content_type = "application/json",
    }, .hosted));
}
