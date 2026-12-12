const std = @import("std");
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
