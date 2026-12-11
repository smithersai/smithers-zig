//! Frozen key bytes and native-safe material from the pinned key suite.
const std = @import("std");
const keys = @import("../keys.zig");
const crypto = @import("../crypto.zig");
const canonical = @import("../canonical.zig");
const Material = keys.Material;

test "key1 stored decoding and checked encoding preserve exact wire width" {
    const stored = "key1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const parsed = try keys.StoredKey.decode(.{ .string = stored });
    try std.testing.expectEqualStrings(stored, &(try parsed.encode()));
    try std.testing.expectEqualStrings(stored[5..], &keys.digest(parsed));
    try std.testing.expectEqual(parsed, try keys.KeyV1.parse(stored));
    const derived = try keys.DerivedKey.decode(std.testing.allocator, .standard, .{ .string = stored });
    try std.testing.expect(!std.mem.eql(u8, &derived.key.text(), stored));

    inline for (.{ "\n", "\r", "\r\n", "\u{2028}", "\u{2029}" }) |suffix| {
        try std.testing.expectError(error.InvalidStoredKey, keys.StoredKey.parse(stored ++ suffix));
    }
    try std.testing.expectError(error.InvalidStoredKey, keys.StoredKey.parse("key2_" ++ stored[5..]));
    try std.testing.expectError(error.InvalidStoredKey, keys.StoredKey.parse("key01_" ++ stored[5..]));
    try std.testing.expectError(error.InvalidStoredKey, keys.StoredKey.parse(stored[0..68]));
    try std.testing.expectError(error.InvalidStoredKey, keys.StoredKey.parse(stored ++ "a"));
    try std.testing.expectError(error.InvalidStoredKey, keys.StoredKey.decode(.null));
    const forged: keys.KeyV1 = .{ .hash = @splat('A') };
    try std.testing.expectError(error.InvalidStoredKey, forged.encode());
}

test "key1 detailed derivation reproduces frozen wire vectors and canonical text boundaries" {
    const allocator = std.testing.allocator;
    const fixtures = [_]struct { json: []const u8, key: []const u8 }{
        .{ .json = "null", .key = "key1_74234e98afe7498fb5daf1f36ac2d78acc339464f950703b8c019892f982b90b" },
        .{ .json = "{\"b\":2,\"a\":1}", .key = "key1_43258cff783fe7036d8a43033f830adfc60ec037382473548ac742b888292777" },
        .{ .json = "{\"text\":\"λ\"}", .key = "key1_195d9a15927fe2bd86e32921e890c4a06362e93114b6aba2188499350682611f" },
        .{ .json = "\"\"", .key = "key1_12ae32cb1ec02d01eda3581b127c1fee3b0dc53572ed6baf239721a03d82e126" },
        .{ .json = "{\"list\":[\"2026-11-22T00:00:00.000Z\",7,null,true],\"text\":\"text:stable\"}", .key = "key1_9ac0dfe29549bb03003a90ac37949886e4bc40fd629fdebe9b0b636fd64419d6" },
    };
    for (fixtures) |fixture| {
        const parsed = try std.json.parseFromSlice(std.json.Value, allocator, fixture.json, .{});
        defer parsed.deinit();
        const result = try keys.deriveDetailed(allocator, .standard, parsed.value);
        const legacy = try keys.deriveKey(allocator, .standard, parsed.value);
        try std.testing.expectEqualStrings(fixture.key, &result.key.text());
        try std.testing.expectEqual(legacy, result.key);
    }

    const pairs = [_][2][]const u8{
        .{ "[\"a\",\"bc\"]", "[\"ab\",\"c\"]" },
        .{ "[\"a\\\",\\\"b\"]", "[\"a\",\"b\"]" },
        .{ "{\"a\":\"b\"}", "{\"ab\":\"\"}" },
        .{ "{\"a\":{\"b\":1}}", "{\"a.b\":1}" },
    };
    for (pairs) |pair| {
        const left = try std.json.parseFromSlice(std.json.Value, allocator, pair[0], .{});
        defer left.deinit();
        const right = try std.json.parseFromSlice(std.json.Value, allocator, pair[1], .{});
        defer right.deinit();
        const before = (try keys.deriveDetailed(allocator, .standard, left.value)).key;
        const after = (try keys.deriveDetailed(allocator, .standard, right.value)).key;
        try std.testing.expect(!std.mem.eql(u8, &before.hash, &after.hash));
    }
}

test "key material markers follow positional omission and refusal" {
    const allocator = std.testing.allocator;
    const omitted = [_]Material.Member{
        .{ .name = "a", .value = .{ .marker = .undefined } },
        .{ .name = "b", .value = .{ .marker = .symbol } },
        .{ .name = "c", .value = .{ .marker = .function } },
        .{ .name = "kept", .value = .{ .json = .{ .integer = 1 } } },
    };
    const admitted = (try keys.deriveMaterial(allocator, .standard, .{ .object = &omitted })).key;
    const expected = try std.json.parseFromSlice(std.json.Value, allocator, "{\"kept\":1}", .{});
    defer expected.deinit();
    try std.testing.expectEqual(try keys.deriveKey(allocator, .standard, expected.value), admitted);
    const refused = [_]struct { marker: keys.Marker, message: []const u8 }{
        .{ .marker = .undefined, .message = "undefined cannot be keyed" },
        .{ .marker = .symbol, .message = "symbol cannot be keyed" },
        .{ .marker = .function, .message = "function cannot be keyed" },
        .{ .marker = .redacted, .message = "redacted value cannot be keyed" },
        .{ .marker = .invalidDate, .message = "invalid date" },
        .{ .marker = .unsupported, .message = "Key input could not be canonicalized" },
        .{ .marker = .bigint, .message = "Key input could not be canonicalized" },
        .{ .marker = .maskedCollection, .message = "unsupported collection cannot be keyed" },
        .{ .marker = .urlWithoutSerializer, .message = "URL without a serializer cannot be keyed" },
    };
    for (refused) |fixture| {
        const marked: Material = .{ .marker = fixture.marker };
        const nested = [_]Material{marked};
        for ([_]Material{ marked, .{ .array = &nested } }) |input| {
            const failure = (try keys.deriveMaterial(allocator, .standard, input)).refused;
            try std.testing.expectEqual(keys.KeyDerivationErrorCode.canonicalization_failed, failure.code);
            try std.testing.expectEqualStrings(fixture.message, failure.message);
        }
    }
    const record = try std.json.parseFromSlice(std.json.Value, allocator, "{\"x\":\"redacted\",\"n\":\"nan\"}", .{});
    defer record.deinit();
    try std.testing.expectEqual(
        try keys.deriveKey(allocator, .standard, record.value),
        (try keys.deriveDetailed(allocator, .standard, record.value)).key,
    );
}

test "key material preserves first refusal order, shared subtrees, and an explicit cycle refusal" {
    const allocator = std.testing.allocator;
    const fields = [_]Material.Member{
        .{ .name = "\u{e000}", .value = .{ .marker = .redacted } },
        .{ .name = "😀", .value = .{ .marker = .invalidDate } },
    };
    const first = (try keys.deriveMaterial(allocator, .standard, .{ .object = &fields })).refused;
    try std.testing.expectEqualStrings("invalid date", first.message);
    const malformed = [_]Material.Member{
        .{ .name = "a", .value = .{ .marker = .redacted } },
        .{ .name = "\xed\xa0\x80", .value = .{ .json = .null } },
    };
    const before_members = (try keys.deriveMaterial(allocator, .standard, .{ .object = &malformed })).refused;
    try std.testing.expectEqual(.canonical_lone_surrogate, before_members.cause.canonical.cause);

    const leaf = [_]Material.Member{.{ .name = "x", .value = .{ .json = .{ .integer = 1 } } }};
    const repeated = [_]Material{ .{ .object = &leaf }, .{ .object = &leaf } };
    const equal = try std.json.parseFromSlice(std.json.Value, allocator, "[{\"x\":1},{\"x\":1}]", .{});
    defer equal.deinit();
    try std.testing.expectEqual(
        try keys.deriveKey(allocator, .standard, equal.value),
        (try keys.deriveMaterial(allocator, .standard, .{ .array = &repeated })).key,
    );
    var loop: [1]Material = undefined;
    loop[0] = .{ .array = &loop };
    const cycle = (try keys.deriveMaterial(allocator, .standard, loop[0])).refused;
    try std.testing.expectEqual(.canonical_circular, cycle.cause.canonical.cause);

    const duplicates = [_]Material.Member{
        .{ .name = "a", .value = .{ .json = .null } },
        .{ .name = "a", .value = .{ .json = .{ .integer = 1 } } },
    };
    const duplicate = (try keys.deriveMaterial(allocator, .standard, .{ .object = &duplicates })).refused;
    try std.testing.expectEqual(.canonical_unsupported_value, duplicate.cause.canonical.cause);
}

test "key material caps depth after checking a value and writes a complete boundary document" {
    const allocator = std.testing.allocator;
    const depth = canonical.max_depth;
    const nodes = try allocator.alloc(Material, depth + 1);
    defer allocator.free(nodes);
    const intended = try allocator.alloc(u8, depth * 2 + 4);
    defer allocator.free(intended);
    @memset(intended[0..depth], '[');
    @memcpy(intended[depth .. depth + 4], "null");
    @memset(intended[depth + 4 ..], ']');
    const expected_hex = try crypto.Digest.standard.digest(intended);
    nodes[0] = .{ .json = .null };
    for (1..nodes.len) |n| nodes[n] = .{ .array = nodes[n - 1 .. n] };
    try std.testing.expectEqual(expected_hex, (try keys.deriveMaterial(allocator, .standard, nodes[depth])).key.hash);
    const too_deep: Material = .{ .array = nodes[depth..] };
    const failure = (try keys.deriveMaterial(allocator, .standard, too_deep)).refused;
    try std.testing.expectEqual(.canonical_depth_exceeded, failure.cause.canonical.cause);
    nodes[0] = .{ .json = .{ .float = std.math.nan(f64) } };
    try std.testing.expectEqualStrings("NaN cannot be keyed", (try keys.deriveMaterial(allocator, .standard, too_deep)).refused.message);
    nodes[0] = .{ .marker = .redacted };
    try std.testing.expectEqualStrings("redacted value cannot be keyed", (try keys.deriveMaterial(allocator, .standard, too_deep)).refused.message);
    const omitted = [_]Material.Member{.{ .name = "a", .value = .{ .marker = .undefined } }};
    nodes[0] = .{ .object = &omitted };
    const last_member_at_limit = try keys.deriveMaterial(allocator, .standard, nodes[depth - 1]);
    try std.testing.expect(last_member_at_limit == .key);
    const too_deep_even_when_omitted = (try keys.deriveMaterial(allocator, .standard, nodes[depth])).refused;
    try std.testing.expectEqual(.canonical_depth_exceeded, too_deep_even_when_omitted.cause.canonical.cause);
}

test "key diagnostics omit native material across both public failure boundaries" {
    const Rejecting = struct {
        calls: usize = 0,

        fn hash(context: ?*anyopaque, _: []const u8) crypto.DigestError![32]u8 {
            const state: *@This() = @ptrCast(@alignCast(context.?));
            state.calls += 1;
            return error.DigestFailed;
        }
    };
    var harness: Rejecting = .{};
    var digester = crypto.Digest.standard;
    digester.context = &harness;
    digester.sha256_fn = Rejecting.hash;
    const allocator = std.testing.allocator;
    const native = [_]Material.Member{.{ .name = "inert-sensitive-label", .value = .{ .marker = .bigint } }};
    const issue = (try keys.DerivedKey.decodeMaterial(allocator, digester, .{ .object = &native })).refused;
    const failure = issue.InvalidValue;
    try std.testing.expectEqual(@as(usize, 0), harness.calls);
    try std.testing.expectEqual(.canonical_bigint, failure.cause.canonical.cause);
    const encoded = try std.json.Stringify.valueAlloc(allocator, failure, .{});
    defer allocator.free(encoded);
    try std.testing.expectEqualStrings(
        "{\"_tag\":\"@smthrs/keys/KeyDerivationError\",\"code\":\"canonicalization_failed\",\"message\":\"Key input could not be canonicalized\"}",
        encoded,
    );
    const issue_json = try std.json.Stringify.valueAlloc(allocator, issue, .{});
    defer allocator.free(issue_json);
    try std.testing.expect(std.mem.find(u8, issue_json, "[canonicalization_failed] Key input could not be canonicalized") != null);
    try std.testing.expect(std.mem.find(u8, issue_json, "inert-sensitive-label") == null);
    try std.testing.expect(std.mem.find(u8, issue_json, "canonical_bigint") == null);

    const hashed = (try keys.deriveDetailed(allocator, digester, .{ .string = "inert-text" })).refused;
    try std.testing.expectEqual(@as(usize, 1), harness.calls);
    try std.testing.expectEqual(keys.KeyDerivationErrorCode.digest_failed, hashed.code);
    try std.testing.expectEqualStrings("Canonical key material could not be hashed", hashed.message);
    try std.testing.expectEqualStrings("DigestFailed", @errorName(hashed.cause.digest));
    const known = (try keys.deriveDetailed(allocator, .standard, .null)).key;
    const direction = keys.DerivedKey.encode(known);
    var message: [256]u8 = undefined;
    try std.testing.expectEqualStrings("A key cannot be converted back into its input", try std.fmt.bufPrint(&message, "{f}", .{direction}));
}

test "key material reuses canonical number and Unicode bytes" {
    const allocator = std.testing.allocator;
    const input = "{\"\u{e000}\":false,\"😀\":true,\"a\":[-0.0,1e+21,1e-6,1e-7,333333333.33333329,\"\\u000f\"]}";
    const document = try std.json.parseFromSlice(std.json.Value, allocator, input, .{});
    defer document.deinit();
    const parsed = try keys.deriveKey(allocator, .standard, document.value);
    const detailed = (try keys.deriveDetailed(allocator, .standard, document.value)).key;
    try std.testing.expectEqual(parsed, detailed);
    const zero = (try keys.deriveDetailed(allocator, .standard, .{ .integer = 0 })).key;
    const negative_zero = (try keys.deriveDetailed(allocator, .standard, .{ .float = -0.0 })).key;
    try std.testing.expectEqual(zero, negative_zero);
    try std.testing.expectEqualStrings("Infinity cannot be keyed", (try keys.deriveDetailed(allocator, .standard, .{ .float = std.math.inf(f64) })).refused.message);
    try std.testing.expectEqualStrings("-Infinity cannot be keyed", (try keys.deriveDetailed(allocator, .standard, .{ .number_string = "-1e400" })).refused.message);
}

test "key material releases projection allocations when a reporting boundary fails" {
    const Fixture = struct {
        fn run(allocator: std.mem.Allocator) !void {
            const left = [_]Material{
                .{ .json = .{ .string = "fixture" } },
                .{ .json = .{ .integer = 42 } },
            };
            const members = [_]Material.Member{
                .{ .name = "b", .value = .{ .array = &left } },
                .{ .name = "a", .value = .{ .marker = .undefined } },
            };
            const result = try keys.DerivedKey.decodeMaterial(allocator, .standard, .{ .object = &members });
            try std.testing.expect(result == .key);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Fixture.run, .{});
}
