// SPDX-License-Identifier: Apache-2.0
//! Pinned Rust structural hashes and fixture bytes from the pinned WASI backend.
const std = @import("std");
const store = @import("../op_store.zig");
const model = @import("model.zig");
const proto = @import("../proto.zig");
const allocator = std.testing.allocator;

const wasi_view = hexFixture(
    "0a408dfaf74ca5dbcbb3ee1cc2dbfaed396512d036a934b80a1344dfdd491a184d2917adb9dcaa448b654791570730b75609c70806b84203da4556be008c3f8e7451" ++
        "424b0a0764656661756c7412408dfaf74ca5dbcbb3ee1cc2dbfaed396512d036a934b80a1344dfdd491a184d2917adb9dcaa448b654791570730b75609c70806b84203da4556be008c3f8e74516001",
);
const wasi_operation = hexFixture(
    "0a40a00da6050137f2a40ba9d78a98f11d97c3eb86330bd68041dd926ec8d2d923dc221926e1b9991a7f19a82fdc4a946a68bf895ed447084bc2d27cd70845109cd7" ++
        "124000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000" ++
        "1a390a0708b1d9d6b5a634120708bfd9d6b5a6341a1761646420776f726b7370616365202764656661756c74272205666c6f77732a05666c6f7773" ++
        "22420a40e37fd39db28fe08bc973638edb68eaae3e13b4ebc96ec45c553687aa072385fdad2a4267f186c0ed68030d0f4a5f706f48097a42270d808dd4bd3011ced6b52c2801",
);

fn hexFixture(comptime input: []const u8) [input.len / 2]u8 {
    return comptime fixture: {
        var bytes: [input.len / 2]u8 = undefined;
        _ = std.fmt.hexToBytes(&bytes, input) catch @compileError("invalid pinned hex fixture");
        break :fixture bytes;
    };
}

test "pinned WASI view and operation bytes decode to their original structural IDs" {
    var input = wasi_view;
    var view = try store.decodeView(allocator, &input, .{});
    defer view.deinit();
    @memset(&input, 0);
    try std.testing.expectEqual(@as(usize, 1), view.value.head_ids.len);
    try std.testing.expectEqualSlices(u8, view.value.head_ids[0], view.value.workspaceCommit("default").?);
    try std.testing.expectEqualStrings(
        "994e0e275db279286860c5ffc3e4773a9dab358bb0d88fbe001fe054c1228f2c39e67e6e97178c1cb61cb4fe6ed7d35fd20047c67c3a527bdb6af2a1761d8f4c",
        &std.fmt.bytesToHex(view.value.contentHash(), .lower),
    );
    var operation = try store.decodeOperation(allocator, &wasi_operation);
    defer operation.deinit();
    try std.testing.expectEqualStrings("add workspace 'default'", operation.value.metadata.description);
    try std.testing.expectEqualStrings("flows", operation.value.metadata.hostname);
    try std.testing.expectEqualSlices(store.OperationId, &.{store.root_operation_id}, operation.value.readParents());
    try std.testing.expectEqual(@as(usize, 1), operation.value.commit_predecessors.?.len);
    try std.testing.expectEqual(@as(usize, 0), operation.value.commit_predecessors.?[0].value.len);
    try std.testing.expectEqualStrings(
        "15843c700679ce38946636b86e91581499567a5906704c80bb9498e6459eeda2d79d348467bb64dbd1b2fe938cf7cd646b5c84c8eb62854f2892525c7bd1bb46",
        &std.fmt.bytesToHex(operation.value.contentHash(), .lower),
    );
    const view_bytes = try store.encodeView(allocator, view.value);
    defer allocator.free(view_bytes);
    try std.testing.expectEqualSlices(u8, &wasi_view, view_bytes);
    const operation_bytes = try store.encodeOperation(allocator, operation.value);
    defer allocator.free(operation_bytes);
    try std.testing.expectEqualSlices(u8, &wasi_operation, operation_bytes);
}

test "structural hashes match pinned Rust snapshots including remote conflicts and predecessor maps" {
    const main: model.RefTarget = .{ .terms = &.{"\xff\xf1\x11"} };
    const view: model.View = .{
        .head_ids = &.{ "\xaa\xa1\x11", "\xaa\xa2\x22" },
        .local_bookmarks = &.{.{ .name = "main", .value = .{ .terms = &.{"\xcc\xc1\x11"} } }},
        .local_tags = &.{.{ .name = "v1.0", .value = .{ .terms = &.{"\xdd\xd1\x11"} } }},
        .remote_views = &.{.{ .name = "origin", .value = .{
            .bookmarks = &.{
                .{ .name = "deleted", .value = .{ .target = .{ .terms = &.{"\xcc\xc3\x33"} } } },
                .{ .name = "main", .value = .{ .target = .{ .terms = &.{"\xcc\xc2\x22"} }, .state = .tracked } },
            },
            .tags = &.{
                .{ .name = "deleted", .value = .{ .target = .{ .terms = &.{"\xdd\xd3\x33"} } } },
                .{ .name = "v1.0", .value = .{ .target = .{ .terms = &.{"\xdd\xd2\x22"} }, .state = .tracked } },
            },
        } }},
        .git_refs = &.{
            .{ .name = "refs/heads/feature", .value = .{ .terms = &.{ "\xff\xf2\x22", "\xff\xf1\x11", "\xff\xf3\x33" } } },
            .{ .name = "refs/heads/main", .value = main },
        },
        .git_heads = &.{.{ .name = "default", .value = main }},
        .wc_commit_ids = &.{
            .{ .name = "default", .value = "\xab\xc1\x11" },
            .{ .name = "test", .value = "\xab\xc2\x22" },
        },
    };
    try std.testing.expectEqualStrings(
        "b37a61a743f394241cd44e9016cc6f9b68321d7ae0e21e432d9124d08a1b5f98f08f6a1d04534ea0652ea4be74e9c4fb2075bdf00343165b5d380aa196790a14",
        &std.fmt.bytesToHex(view.contentHash(), .lower),
    );
    const zero: [61]u8 = @splat(0);
    const operation: model.Operation = .{
        .view_id = "\xaa\xa1\x11".* ++ zero,
        .parents = &.{ "\xbb\xb1\x11".* ++ zero, "\xbb\xb2\x22".* ++ zero },
        .metadata = .{
            .start_time = .{ .millis_since_epoch = 123456789, .tz_offset = 3600 },
            .end_time = .{ .millis_since_epoch = 123456800, .tz_offset = 3600 },
            .description = "check out foo",
            .hostname = "some.host.example.com",
            .username = "someone",
            .workspace_name = "test",
            .attributes = &.{
                .{ .name = "key1", .value = "value1" },
                .{ .name = "key2", .value = "value2" },
            },
        },
        .commit_predecessors = &.{
            .{ .name = "\x11\x11\x11", .value = &.{} },
            .{ .name = "\x22\x22\x22", .value = &.{ "\x33\x33\x33", "\x44\x44\x44" } },
        },
    };
    try std.testing.expectEqualStrings(
        "f5963c593a63bb852061a86ad919c12c6ba1940eeef30a832524c39ccea6a9f768aa2aa53becec34d379eb291ec6726837c4113857849cb9dcc62dbe0a517176",
        &std.fmt.bytesToHex(operation.contentHash(), .lower),
    );
    // Wire fixtures independently composed from the pinned Prost field schema
    // using create_view() and create_operation() as structural inputs.
    const expected_view = hexFixture(
        "0a03aaa1110a03aaa2221a2d0a12726566732f68656164732f666561747572651a171a150a050a03fff11112050a03fff222" ++
            "12050a03fff3331a1c0a0f726566732f68656164732f6d61696e1a091a0712050a03fff1112a260a0764656c657465641204" ++
            "1a0212001a150a066f726967696e12091a0712050a03ccc33318002a280a046d61696e12091a0712050a03ccc1111a150a06" ++
            "6f726967696e12091a0712050a03ccc222180132110a0476312e3012091a0712050a03ddd111420e0a0764656661756c7412" ++
            "03abc111420b0a04746573741203abc2224a091a0712050a03fff1115a4e0a066f726967696e12100a0764656c6574656412" ++
            "050a03ccc333120f0a046d61696e12050a03ccc22218011a100a0764656c6574656412050a03ddd3331a0f0a0476312e3012" ++
            "050a03ddd222180160016a140a0764656661756c7412091a0712050a03fff111",
    );
    const expected_operation = hexFixture(
        "0a40aaa111000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000" ++
            "000000000000000000000000000000001240bbb1110000000000000000000000000000000000000000000000000000000000" ++
            "00000000000000000000000000000000000000000000000000000000000000001240bbb22200000000000000000000000000" ++
            "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001a69" ++
            "0a0808959aef3a10901c120808a09aef3a10901c1a0d636865636b206f757420666f6f2215736f6d652e686f73742e657861" ++
            "6d706c652e636f6d2a07736f6d656f6e65320e0a046b657931120676616c756531320e0a046b657932120676616c75653242" ++
            "047465737422050a03111111220f0a03222222120333333312034444442801",
    );
    const view_bytes = try store.encodeView(allocator, view);
    defer allocator.free(view_bytes);
    try std.testing.expectEqualSlices(u8, &expected_view, view_bytes);
    const operation_bytes = try store.encodeOperation(allocator, operation);
    defer allocator.free(operation_bytes);
    try std.testing.expectEqualSlices(u8, &expected_operation, operation_bytes);
    var roundtrip_view = try store.decodeView(allocator, view_bytes, .{});
    defer roundtrip_view.deinit();
    try std.testing.expectEqual(view.contentHash(), roundtrip_view.value.contentHash());
    var roundtrip_operation = try store.decodeOperation(allocator, operation_bytes);
    defer roundtrip_operation.deinit();
    try std.testing.expectEqual(operation.contentHash(), roundtrip_operation.value.contentHash());
}

test "legacy workspace and Git head fall back while virtual root remains unparented" {
    var encoded: proto.Encoder = .init(allocator);
    defer encoded.deinit();
    try encoded.bytes(2, "old-default");
    try encoded.bytes(7, "old-head");
    try encoded.bytes(1, "z");
    try encoded.bytes(1, "a");
    try encoded.bytes(1, "a");
    const first = try encoded.finish();
    defer allocator.free(first);
    var view = try store.decodeView(allocator, first, .{});
    defer view.deinit();
    try std.testing.expectEqualStrings("old-default", view.value.workspaceCommit("default").?);
    try std.testing.expectEqualStrings("old-head", view.value.git_heads[0].value.normalId().?);
    try std.testing.expectEqual(@as(usize, 2), view.value.head_ids.len);
    try std.testing.expectEqualStrings("a", view.value.head_ids[0]);
    var root = try store.rootView(allocator, "root");
    defer root.deinit();
    try std.testing.expectEqualStrings("root", root.value.head_ids[0]);
    try std.testing.expectEqual(@as(usize, 0), store.Operation.root().readParents().len);
    try std.testing.expectEqual(store.root_view_id, store.Operation.root().view_id);
}

test "current workspace duplicate keys take the last entry and outrank the legacy default" {
    const input = hexFixture(
        "12036f6c64420c0a0764656661756c74120161420c0a0764656661756c7412016242060a017a120163",
    );
    var decoded = try store.decodeView(allocator, &input, .{});
    defer decoded.deinit();
    try std.testing.expectEqualStrings("b", decoded.value.workspaceCommit("default").?);
    try std.testing.expectEqualStrings("c", decoded.value.workspaceCommit("z").?);
}

test "modern remote views replace legacy tracking while conflict topology and Git migration survive" {
    const legacy = hexFixture("2a1a0a046d61696e12030a01431a0d0a066f726967696e12030a014c2a1d0a0764656c657465641a120a066f726967696e120812060a0152120148");
    var old = try store.decodeView(allocator, &legacy, .{});
    defer old.deinit();
    try std.testing.expectEqualStrings("main", old.value.local_bookmarks[0].name);
    try std.testing.expectEqualStrings("C", old.value.local_bookmarks[0].value.normalId().?);
    const tracked = old.value.remote_views[0].value.bookmarks;
    try std.testing.expectEqualStrings("deleted", tracked[0].name);
    try std.testing.expectEqualStrings("H", tracked[0].value.target.terms[0].?);
    try std.testing.expectEqualStrings("R", tracked[0].value.target.terms[1].?);
    try std.testing.expect(tracked[0].value.target.terms[2] == null);
    try std.testing.expectEqual(store.RemoteRefState.new, tracked[0].value.state);
    try std.testing.expectEqualStrings("L", tracked[1].value.target.normalId().?);

    const modern = hexFixture("5a290a066f726967696e12140a046d61696e12030a0141120012030a014218011a090a02763112030a014e");
    const git = hexFixture("1a110a0c726566732f746167732f7632120147");
    const heads = hexFixture("3a036f6c644a041a021200");
    const combined = legacy ++ modern ++ git ++ heads;
    var plain = try store.decodeView(allocator, &combined, .{});
    defer plain.deinit();
    try std.testing.expectEqual(@as(usize, 1), plain.value.remote_views.len);
    try std.testing.expectEqual(@as(usize, 0), plain.value.git_heads.len);
    const origin = plain.value.remote_views[0].value;
    try std.testing.expectEqual(@as(usize, 1), origin.bookmarks.len);
    const newest = origin.bookmarks[0].value;
    try std.testing.expectEqual(store.RemoteRefState.tracked, newest.state);
    try std.testing.expectEqualStrings("A", newest.target.terms[0].?);
    try std.testing.expect(newest.target.terms[1] == null);
    try std.testing.expectEqualStrings("B", newest.target.terms[2].?);
    try std.testing.expectEqualStrings("N", origin.tags[0].value.target.normalId().?);

    var migrated = try store.decodeView(allocator, &combined, .{ .migrate_git_tags = true });
    defer migrated.deinit();
    try std.testing.expectEqual(@as(usize, 2), migrated.value.remote_views.len);
    const local_git = migrated.value.remote_views[0];
    try std.testing.expectEqualStrings("git", local_git.name);
    try std.testing.expectEqualStrings("v2", local_git.value.tags[0].name);
    try std.testing.expectEqualStrings("G", local_git.value.tags[0].value.target.normalId().?);
    try std.testing.expectEqual(store.RemoteRefState.tracked, local_git.value.tags[0].value.state);
}

test "malformed protobuf, object IDs, and remote term cardinality fail with typed errors" {
    try std.testing.expectError(error.UnexpectedEnd, store.decodeOperation(allocator, "\x0a\x40\x00"));
    try std.testing.expectError(error.InvalidHashLength, store.decodeOperation(allocator, "\x0a\x01a"));
    try std.testing.expectError(error.InvalidOpStoreWire, store.decodeView(allocator, "\x08\x00", .{}));
    try std.testing.expectError(error.InvalidRefTarget, store.decodeView(allocator, "\x32\x02\x12\x00", .{}));
    try std.testing.expectError(error.EvenNumberOfRefTargetTerms, store.decodeView(allocator, "\x5a\x02\x12\x00", .{}));
    try std.testing.expectError(error.InvalidRemoteRefStateValue, store.decodeView(allocator, "\x5a\x06\x12\x04\x12\x00\x18\x02", .{}));
}

test "legacy missing parents, signed timestamps, and singular message merge follow the stored representation" {
    const snapshot =
        "\x0a\x40" ++ (&@as([64]u8, @splat(0x11))).* ++
        "\x1a\x0d\x0a\x0b\x08\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01" ++
        "\x1a\x0f\x0a\x0b\x10\xa0\xfc\xff\xff\xff\xff\xff\xff\xff\x01\x42\x00\x28\x01";
    var value = try store.decodeOperation(allocator, snapshot);
    defer value.deinit();
    try std.testing.expectEqual(@as(i64, -1), value.value.metadata.start_time.millis_since_epoch);
    try std.testing.expectEqual(@as(i32, -480), value.value.metadata.start_time.tz_offset);
    try std.testing.expectEqualStrings("", value.value.metadata.workspace_name.?);
    try std.testing.expectEqual(@as(usize, 0), value.value.parents.len);
    try std.testing.expectEqualSlices(store.OperationId, &.{store.root_operation_id}, value.value.readParents());
    try std.testing.expectEqual(@as(usize, 0), value.value.commit_predecessors.?.len);
}

test "whole owned operation and view release allocations under failure injection" {
    const Fixture = struct {
        fn decode(gpa: std.mem.Allocator) !void {
            var view = try store.decodeView(gpa, &wasi_view, .{});
            defer view.deinit();
            var operation = try store.decodeOperation(gpa, &wasi_operation);
            defer operation.deinit();
            const view_bytes = try store.encodeView(gpa, view.value);
            defer gpa.free(view_bytes);
            const operation_bytes = try store.encodeOperation(gpa, operation.value);
            defer gpa.free(operation_bytes);
            try std.testing.expectEqual(@as(usize, 1), view.value.wc_commit_ids.len);
            try std.testing.expectEqual(@as(usize, 1), operation.value.parents.len);
        }
    };
    try std.testing.checkAllAllocationFailures(allocator, Fixture.decode, .{});
}

test "writer keeps optional defaults and repeated empty IDs distinct" {
    const view_id: store.ViewId = @splat(0x11);
    const parents = [_]store.OperationId{store.root_operation_id};
    const operation: store.Operation = .{
        .view_id = view_id,
        .parents = &parents,
        .metadata = .{
            .start_time = .{ .millis_since_epoch = -1, .tz_offset = -480 },
            .is_snapshot = true,
            .workspace_name = "",
            .attributes = &.{.{ .name = "", .value = "" }},
        },
        .commit_predecessors = &.{.{ .name = "", .value = &.{""} }},
    };
    const encoded = try store.encodeOperation(allocator, operation);
    defer allocator.free(encoded);
    const expected = "\x0a\x40".* ++ view_id ++ "\x12\x40".* ++ parents[0] ++
        "\x1a\x20\x0a\x16\x08\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01".* ++
        "\x10\xa0\xfc\xff\xff\xff\xff\xff\xff\xff\x01\x12\x00\x32\x00\x38\x01\x42\x00".* ++
        "\x22\x02\x12\x00\x28\x01".*;
    try std.testing.expectEqualSlices(u8, &expected, encoded);
    var decoded = try store.decodeOperation(allocator, encoded);
    defer decoded.deinit();
    try std.testing.expectEqual(operation.contentHash(), decoded.value.contentHash());
}

test "writer refuses unordered or duplicate views and operations without persistable parents" {
    try std.testing.expectError(error.InvalidOpStoreOperation, store.encodeOperation(allocator, store.Operation.root()));
    try std.testing.expectError(error.InvalidOpStoreOperation, store.encodeOperation(allocator, .{ .view_id = store.root_view_id }));
    try std.testing.expectError(error.InvalidOpStoreOrder, store.encodeView(allocator, .{ .head_ids = &.{ "b", "a" } }));
    try std.testing.expectError(error.InvalidOpStoreOrder, store.encodeView(allocator, .{ .head_ids = &.{ "a", "a" } }));
    const unsorted: store.View = .{ .wc_commit_ids = &.{
        .{ .name = "z", .value = "x" },
        .{ .name = "a", .value = "y" },
    } };
    try std.testing.expectError(error.InvalidOpStoreOrder, store.encodeView(allocator, unsorted));
    try std.testing.expectError(error.InvalidRefTarget, store.encodeView(allocator, .{
        .local_bookmarks = &.{.{ .name = "absent", .value = .{} }},
    }));
    try std.testing.expectError(error.InvalidRefTarget, store.encodeView(allocator, .{
        .git_heads = &.{.{ .name = "bad", .value = .{ .terms = &.{ "id", null } } }},
    }));
    try std.testing.expectError(error.InvalidUtf8, store.encodeView(allocator, .{
        .wc_commit_ids = &.{.{ .name = "\xff", .value = "id" }},
    }));
}
