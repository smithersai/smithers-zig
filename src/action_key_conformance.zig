const std = @import("std");
const capability = @import("capability.zig");
const key = @import("action_key.zig");
const keys = @import("keys.zig");

test "pinned ActionKey string vectors retain the ordered distinct historical addresses" {
    const allocator = std.testing.allocator;
    const Json = std.json.Value;
    const success = try std.json.parseFromSlice(Json, allocator,
        \\{"representation":{"_tag":"String","checks":[]},"references":{}}
    , .{});
    defer success.deinit();
    const failure = try std.json.parseFromSlice(Json, allocator,
        \\{"representation":{"_tag":"Never","checks":[]},"references":{}}
    , .{});
    defer failure.deinit();
    const pair: key.Schemas = .{ .success = success.value, .failure = failure.value };
    var action: key.ActionIdentity = .{
        .name = "ActionKeys/fixture",
        .idempotency_key = .{ .string = "row" },
        .schemas = .{ .current = pair, .v2 = pair, .v1 = pair },
    };
    const unbranded = try action.candidates(allocator, .standard, "run", "scope", 1);
    try std.testing.expectEqualStrings("key1_995e164aac4f8773355b2afc0b5aaa75e17f1bfda1428db446e44fa2e42c6577", &unbranded.current.text());
    try std.testing.expectEqual(2, unbranded.older().len);
    try std.testing.expectEqualStrings("key1_e61fb72d3a7a261dd0ae28244d4893a2b4676d011fcf640b0ab853c4e4323692", &unbranded.older()[0].text());
    try std.testing.expectEqualStrings("key1_5ba06eea63e4a5187bb73bb4ea7951e5048014dd09e18c33d7408b80dc4bc124", &unbranded.older()[1].text());

    const branded = try std.json.parseFromSlice(Json, allocator,
        \\{"representation":{"_tag":"String","annotations":{"brands":["OrderedString"]},"checks":[]},"references":{}}
    , .{});
    defer branded.deinit();
    action.schemas.v1 = .{ .success = branded.value, .failure = failure.value };
    const prior = try action.candidates(allocator, .standard, "run", "scope", 1);
    try std.testing.expectEqual(unbranded.current, prior.current);
    try std.testing.expectEqual(3, prior.older().len);
    try std.testing.expectEqualStrings("key1_faf5babcb3851cc049671d07f7a3890f03d1c4d79bb900b53cde83f41a28a80d", &prior.older()[2].text());
}

test "caller ActionKey ignores names and schema while an irreversible key keeps its scoped ordinal" {
    const allocator = std.testing.allocator;
    const Json = std.json.Value;
    const wants = try std.json.parseFromSlice(Json, allocator, "{\"lookup\":1}", .{});
    defer wants.deinit();
    const descriptor = try std.json.parseFromSlice(Json, allocator,
        \\{"readSet":[{"path":"a","digest":"b"}],"writeSet":[],"boundaryMode":"hard"}
    , .{});
    defer descriptor.deinit();
    var action: key.ActionIdentity = .{
        .name = "ActionKeys/object",
        .idempotency_key = .{ .object = wants.value.object },
        .implementation_version = "🚀",
        .nondeterministic = true,
        .schemas = .{ .current = .{ .success = .null, .failure = .null } },
        .boundary_digest = try keys.deriveKey(allocator, .standard, descriptor.value),
    };
    const initial = try action.candidates(allocator, .standard, "run", "scope", 1);
    try std.testing.expectEqualStrings("key1_8959517031363e908818644c6b075e7bb267ae481bd01ae71e3d186fe7397797", &initial.current.text());
    try std.testing.expectEqual(2, initial.older().len);
    action.name = "ActionKeys/renamed";
    action.schemas.current = .{ .success = .{ .string = "different" }, .failure = .null };
    const renamed = try action.candidates(allocator, .standard, "run", "other", 9);
    try std.testing.expectEqual(initial.current, renamed.current);
    try std.testing.expectEqualSlices(keys.StoredKey, initial.older(), renamed.older());

    action.tier = .irreversible;
    const invocation = try action.candidates(allocator, .standard, "run", "action/9:fixture/v:2:🚀", 7);
    try std.testing.expectEqualStrings("key1_eec7c4dcf32a07cabb646ab3049d58e16e195b3d5a4407ec5e93366d004a08d6", &invocation.current.text());
    try std.testing.expectEqual(0, invocation.older().len);

    action.name = "🚀/step";
    action.idempotency_key = null;
    const site = try action.ordinalScope(allocator, .standard, "β🪐");
    defer allocator.free(site);
    try std.testing.expectEqualStrings("action/7:🚀/step/g:3:β🪐/v:2:🚀", site);
}

test "sealed composition keys match the pinned environment and effective ceiling wire" {
    const allocator = std.testing.allocator;
    const Json = std.json.Value;
    const value = try std.json.parseFromSlice(Json, allocator, "{\"lookup\":1}", .{});
    defer value.deinit();
    const descriptor = try std.json.parseFromSlice(Json, allocator,
        \\{"readSet":[{"path":"a","digest":"b"}],"writeSet":[],"boundaryMode":"hard"}
    , .{});
    defer descriptor.deinit();
    const action: key.ActionIdentity = .{
        .name = "ActionKeys/object",
        .idempotency_key = .{ .object = value.value.object },
        .implementation_version = "🚀",
        .nondeterministic = true,
        .schemas = .{ .current = .{ .success = .null, .failure = .null } },
        .boundary_digest = try keys.deriveKey(allocator, .standard, descriptor.value),
    };
    var authority = try capability.CapabilitySet.fromGroups(allocator, &.{
        &.{.{ .action = .@"fs:read", .resource = "src/main.zig" }},
        &.{
            .{ .action = .@"net:get", .resource = "api.example" },
            .{ .action = .@"fs:read", .resource = "src/**" },
        },
    });
    defer authority.deinit();
    const caps: []const key.CacheEnvironment.Group = &.{
        .{ .name = "net", .patterns = &.{} },
        .{ .name = "fs", .patterns = &.{ "ref-a", "ref-b" } },
    };
    var context: key.CacheContext = .{
        .environment = .{ .layers = &.{ "runtime/2", "tools/1" }, .capabilities = caps },
        .ceiling = &authority,
    };
    const first = try action.compositionCandidates(allocator, .standard, "first", "scope", 1, context);
    const second = try action.compositionCandidates(allocator, .standard, "second", "another-scope", 7, context);
    try std.testing.expectEqual(first.current, second.current);
    try std.testing.expectEqualStrings("key1_4991b8c1afd11ca5e2b9bce326aa70a9b14ae6bd79c1810db0be54c1e30f68a8", &first.current.text());
    try std.testing.expectEqualSlices(keys.StoredKey, first.older(), second.older());
    const local_first = try action.invocationKey(allocator, .standard, "first", "scope", 1, .v4);
    const local_second = try action.invocationKey(allocator, .standard, "second", "scope", 1, .v4);
    try std.testing.expect(!std.mem.eql(u8, &local_first.hash, &local_second.hash));

    var unrestricted = try capability.CapabilitySet.fromGroups(allocator, &.{});
    defer unrestricted.deinit();
    context.ceiling = &unrestricted;
    const no_ceiling = try action.compositionKey(allocator, .standard, "first", "scope", 1, .v4, context);
    try std.testing.expectEqualStrings("key1_51b48034bd5a9c6384d9e3bb2c66c40dc8787934f1fc23d2ce327f372316b603", &no_ceiling.text());
    var denied = try capability.CapabilitySet.fromGroups(allocator, &.{&.{}});
    defer denied.deinit();
    context.ceiling = &denied;
    const empty_group = try action.compositionKey(allocator, .standard, "first", "scope", 1, .v4, context);
    try std.testing.expectEqualStrings("key1_853760f733073ca238027777e77fd2a75379f24819c76f3fee94f5bc305f8f33", &empty_group.text());

    context.ceiling = &authority;
    context.environment.layers = &.{ "tools/1", "runtime/2" };
    const new_order = try action.compositionKey(allocator, .standard, "first", "scope", 1, .v4, context);
    try std.testing.expect(!std.mem.eql(u8, &first.current.hash, &new_order.hash));
    context.environment.capabilities = &.{ caps[0], caps[0] };
    try std.testing.expectError(error.InvalidActionKey, action.compositionKey(allocator, .standard, "first", "scope", 1, .v4, context));
}
