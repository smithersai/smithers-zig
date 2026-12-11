// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const object = @import("object.zig");
const commit = @import("commit.zig");

pub const upstream_tree_id = "f371a510353b4441c3dafcd823335d86bcdc511b4c4453fc7280e74826cfc2ca0cd" ++
    "51b90ca24312de93bd8501a4185be9502a88b27f0d89c7dde7103c79b86e7";
pub const upstream_tree =
    "0a520a0a6e65737465642e747874124412420a403da488a38a107f54077707cdfb81257efa7bf9bf6a74c5f26a66f73b558e8d55" ++
    "ecab95ae6a200ed03558d80ae81dbb4d8a61aa848166e294f620581ed358a8b7";
pub const upstream_commit_id = "e37fd39db28fe08bc973638edb68eaae3e13b4ebc96ec45c553687aa072385fdad" ++
    "2a4267f186c0ed68030d0f4a5f706f48097a42270d808dd4bd3011ced6b52c";
pub const upstream_commit =
    "0a4000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000" ++
    "1a40482ae5a29fbe856c7272f2071b8b0f0359ee2d89ff392b8a900643fbd0836eccd067b8bf41909e206c90d45d6e7d8b6686b93ecaee5fe1a9060d87b672101310" ++
    "22100d0de6b378e4a033cf31cbd49158c39232210a05466c6f7773120f666c6f7773406c6f63616c686f73741a0708b2d9d6b5a634" ++
    "3a210a05466c6f7773120f666c6f7773406c6f63616c686f73741a0708b2d9d6b5a634";

test "SimpleBackend verifies the pinned Smithers WASI tree and blob identities" {
    const allocator = std.testing.allocator;
    var buffer: [upstream_tree.len / 2]u8 = undefined;
    const bytes = try std.fmt.hexToBytes(&buffer, upstream_tree);
    const id = try object.parseId(upstream_tree_id);
    var tree = try object.readTree(allocator, id, bytes);
    defer tree.deinit();
    try std.testing.expectEqual(@as(usize, 1), tree.value.entries.len);
    const entry = tree.value.entries[0];
    try std.testing.expectEqualStrings("nested.txt", entry.name);
    try std.testing.expectEqual(object.blobId("nested\n"), entry.value.file.id);
    try std.testing.expect(!entry.value.file.executable);
    try std.testing.expectEqual(object.empty_tree, try (object.Tree{ .entries = &.{} }).contentHash());
    const encoded = try object.encodeTree(allocator, tree.value);
    defer allocator.free(encoded);
    try std.testing.expectEqualSlices(u8, bytes, encoded);
    try std.testing.expectError(error.ObjectIdentityMismatch, object.readTree(allocator, object.empty_tree, bytes));
    try std.testing.expectError(error.InvalidObject, object.decodeTree(allocator, bytes[0 .. bytes.len - 1]));
}

test "SimpleBackend verifies and re-encodes a commit emitted by the pinned WASI reactor" {
    const allocator = std.testing.allocator;
    var buffer: [upstream_commit.len / 2]u8 = undefined;
    const bytes = try std.fmt.hexToBytes(&buffer, upstream_commit);
    const id = try object.parseId(upstream_commit_id);
    var owned = try commit.readCommit(allocator, id, bytes);
    defer owned.deinit();
    const value = owned.value;
    try std.testing.expectEqualSlices(object.Id, &.{object.root_commit}, value.parents);
    try std.testing.expectEqualSlices(object.Id, &.{object.empty_tree}, value.root_trees);
    try std.testing.expectEqualStrings("zmzmltowsrlv", &value.shortChangeId());
    try std.testing.expectEqualStrings("flows@localhost", value.author.email);
    const encoded = try commit.encode(allocator, value, true);
    defer allocator.free(encoded);
    try std.testing.expectEqualSlices(u8, bytes, encoded);
    try std.testing.expectError(error.ObjectIdentityMismatch, commit.readCommit(allocator, object.root_commit, bytes));
    try std.testing.expectError(error.InvalidObject, commit.decode(allocator, bytes[0 .. bytes.len - 1]));
}

test "SimpleBackend signed commit identity includes canonical unsigned wire and raw signature" {
    const allocator = std.testing.allocator;
    const id = try object.parseId("6dbdb44989cb42f9219ba3e0431953081c9cefac6753926e118036921a3cab42fd" ++
        "af1774bfa7ad4a5a129cf7777aaf9ebf4aebcc683de80545c4f4291ec4b764");
    const value: commit.Commit = .{
        .parents = &.{object.root_commit},
        .root_trees = &.{object.empty_tree},
        .change_id = .{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
        .author = .{ .name = "A", .timestamp = .{ .millis = -1, .offset_minutes = -60 } },
        .secure_signature = "\x00sig",
    };
    try std.testing.expectEqual(id, try value.contentHash(allocator));
    const bytes = try commit.encode(allocator, value, true);
    defer allocator.free(bytes);
    var owned = try commit.readCommit(allocator, id, bytes);
    defer owned.deinit();
    try std.testing.expectEqual(value.author.timestamp, owned.value.author.timestamp);
    try std.testing.expectEqualStrings(value.secure_signature.?, owned.value.secure_signature.?);
    var invalid = value;
    invalid.root_trees = &.{ object.empty_tree, object.empty_tree };
    try std.testing.expectError(error.InvalidObject, commit.encode(allocator, invalid, true));
}
