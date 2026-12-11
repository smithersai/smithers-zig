// SPDX-License-Identifier: Apache-2.0
//! Snapshot recovery state for the native SimpleBackend writer. Jujutsu stores
//! the operation head and the two working-copy files separately.
const std = @import("std");
const crypto = @import("../../crypto.zig");
const object = @import("object.zig");
const wc = @import("working_copy.zig");

const Allocator = std.mem.Allocator;
const Digest = [32]u8;
const Id = object.Id;
const signature = "SMTHRS-JJ-SNAPSHOT\x00\x01";
const header_bytes = signature.len + 2 * @sizeOf(Id) + 2 * @sizeOf(Digest) + 8;
pub const max_bytes = header_bytes + 2 * object.max_object_bytes;

pub const Error = wc.Error || crypto.DigestError || error{ InvalidSnapshotIntent, SnapshotDiverged };
pub const Metadata = struct { tree: []const u8, checkout: []const u8 };
pub const Base = struct { head: Id, metadata: Metadata };
pub const Target = struct { head: Id, metadata: Metadata };
const Preimage = struct { tree: Digest, checkout: Digest };

pub const Intent = struct {
    before_head: Id,
    after_head: Id,
    before: Preimage,
    after: Metadata,

    /// Files borrow the input buffers through serialization.
    pub fn prepare(allocator: Allocator, digest: crypto.Digest, base: Base, target: Target) Error!Intent {
        return prepareWith(allocator, digest, base, target, .snapshot);
    }

    pub fn prepareCheckout(allocator: Allocator, digest: crypto.Digest, base: Base, target: Target) Error!Intent {
        return prepareWith(allocator, digest, base, target, .checkout);
    }

    pub fn prepareReattach(allocator: Allocator, digest: crypto.Digest, base: Base, target: Target) Error!Intent {
        return prepareWith(allocator, digest, base, target, .reattach);
    }

    fn prepareWith(allocator: Allocator, digest: crypto.Digest, base: Base, target: Target, mode: enum { snapshot, checkout, reattach }) Error!Intent {
        var initial = try wc.decodeSnapshot(allocator, base.metadata.checkout, base.metadata.tree);
        defer initial.deinit();
        var desired = try wc.decodeSnapshot(allocator, target.metadata.checkout, target.metadata.tree);
        defer desired.deinit();
        if ((mode != .reattach and !sameId(initial.value.checkout.operation_id, base.head)) or
            !sameId(desired.value.checkout.operation_id, target.head) or
            !std.mem.eql(u8, initial.value.checkout.workspace_name.value, desired.value.checkout.workspace_name.value))
            return error.InvalidSnapshotIntent;
        const old_root = initial.value.tree_state.root;
        const new_root = desired.value.tree_state.root;
        if (old_root.tree_ids.len != 1 or new_root.tree_ids.len != 1) return error.InvalidSnapshotIntent;
        const same_tree = sameId(old_root.tree_ids[0], new_root.tree_ids[0]);
        const same_head = sameId(base.head, target.head);
        switch (mode) {
            .snapshot => if (same_tree != same_head) return error.InvalidSnapshotIntent,
            .checkout, .reattach => if (same_head) return error.InvalidSnapshotIntent,
        }
        if (same_head and !std.mem.eql(u8, base.metadata.checkout, target.metadata.checkout))
            return error.InvalidSnapshotIntent;

        return .{
            .before_head = base.head,
            .after_head = target.head,
            .before = .{ .tree = try digest.hash(base.metadata.tree), .checkout = try digest.hash(base.metadata.checkout) },
            .after = target.metadata,
        };
    }

    pub fn encode(intent: Intent, allocator: Allocator) Error![]u8 {
        try checkSize(intent.after);
        const bytes = try allocator.alloc(u8, header_bytes + intent.after.tree.len + intent.after.checkout.len);
        var at: usize = 0;
        put(bytes, &at, signature);
        put(bytes, &at, &intent.before_head);
        put(bytes, &at, &intent.after_head);
        put(bytes, &at, &intent.before.tree);
        put(bytes, &at, &intent.before.checkout);
        var lengths: [8]u8 = undefined;
        std.mem.writeInt(u32, lengths[0..4], @intCast(intent.after.tree.len), .little);
        std.mem.writeInt(u32, lengths[4..8], @intCast(intent.after.checkout.len), .little);
        put(bytes, &at, &lengths);
        put(bytes, &at, intent.after.tree);
        put(bytes, &at, intent.after.checkout);
        return bytes;
    }

    pub fn decode(allocator: Allocator, digest: crypto.Digest, bytes: []const u8) Error!Intent {
        if (bytes.len < header_bytes or bytes.len > max_bytes or !std.mem.startsWith(u8, bytes, signature))
            return error.InvalidSnapshotIntent;
        var at: usize = signature.len;
        const before = take(bytes, &at, @sizeOf(Id)).*;
        const after = take(bytes, &at, @sizeOf(Id)).*;
        const tree = take(bytes, &at, @sizeOf(Digest)).*;
        const checkout = take(bytes, &at, @sizeOf(Digest)).*;
        const lengths = take(bytes, &at, 8);
        const tree_len = std.mem.readInt(u32, lengths[0..4], .little);
        const checkout_len = std.mem.readInt(u32, lengths[4..8], .little);
        if (tree_len > object.max_object_bytes or checkout_len > object.max_object_bytes or
            @as(usize, tree_len) + checkout_len != bytes.len - at) return error.InvalidSnapshotIntent;
        const metadata: Metadata = .{ .tree = bytes[at .. at + tree_len], .checkout = bytes[at + tree_len ..] };
        var parsed = try wc.decodeSnapshot(allocator, metadata.checkout, metadata.tree);
        defer parsed.deinit();
        if (parsed.value.tree_state.root.tree_ids.len != 1 or !sameId(parsed.value.checkout.operation_id, after))
            return error.InvalidSnapshotIntent;
        if (sameId(before, after) and !sameDigest(checkout, try digest.hash(metadata.checkout)))
            return error.InvalidSnapshotIntent;
        return .{ .before_head = before, .after_head = after, .before = .{ .tree = tree, .checkout = checkout }, .after = metadata };
    }
};

pub const Action = enum {
    publish_head,
    retire_head,
    replace_tree_state,
    replace_checkout,
    clear_intent,
};

/// The caller observes these files under the same workspace and operation-head
/// locks held across each transition. No step overwrites an unknown preimage.
pub fn next(intent: Intent, digest: crypto.Digest, heads: []const Id, files: Metadata) Error!Action {
    try checkSize(files);
    const tree_now = try digest.hash(files.tree);
    const checkout_now = try digest.hash(files.checkout);
    const tree_before = sameDigest(tree_now, intent.before.tree);
    const checkout_before = sameDigest(checkout_now, intent.before.checkout);
    const tree_after = sameDigest(tree_now, try digest.hash(intent.after.tree));
    const checkout_after = sameDigest(checkout_now, try digest.hash(intent.after.checkout));
    if ((!tree_before and !tree_after) or (!checkout_before and !checkout_after)) return error.SnapshotDiverged;

    if (sameId(intent.before_head, intent.after_head)) {
        if (heads.len != 1 or !sameId(heads[0], intent.before_head) or !checkout_before or !checkout_after)
            return error.SnapshotDiverged;
        return if (tree_after) .clear_intent else .replace_tree_state;
    }
    if (heads.len == 2 and
        ((sameId(heads[0], intent.before_head) and sameId(heads[1], intent.after_head)) or
            (sameId(heads[0], intent.after_head) and sameId(heads[1], intent.before_head))))
    {
        if (!tree_before or !checkout_before) return error.SnapshotDiverged;
        return .retire_head;
    }
    if (heads.len != 1) return error.SnapshotDiverged;
    if (sameId(heads[0], intent.before_head)) {
        if (!tree_before or !checkout_before) return error.SnapshotDiverged;
        return .publish_head;
    }
    if (!sameId(heads[0], intent.after_head)) return error.SnapshotDiverged;
    if (tree_after and checkout_after) return .clear_intent;
    if (!checkout_before) return error.SnapshotDiverged;
    return if (tree_after) .replace_checkout else .replace_tree_state;
}

fn checkSize(state: Metadata) Error!void {
    if (state.tree.len > object.max_object_bytes or state.checkout.len > object.max_object_bytes)
        return error.InvalidSnapshotIntent;
}

fn put(destination: []u8, cursor: *usize, bytes: []const u8) void {
    @memcpy(destination[cursor.*..][0..bytes.len], bytes);
    cursor.* += bytes.len;
}

fn take(input: []const u8, cursor: *usize, comptime n: usize) *const [n]u8 {
    const start = cursor.*;
    cursor.* += n;
    return input[start..][0..n];
}

fn sameId(left: Id, right: Id) bool {
    return std.mem.eql(u8, &left, &right);
}

fn sameDigest(left: Digest, right: Digest) bool {
    return std.mem.eql(u8, &left, &right);
}

test {
    _ = @import("snapshot_intent_conformance.zig");
}
