// SPDX-License-Identifier: Apache-2.0
//! Durable cursor for idempotent filesystem actions and the Jujutsu metadata handoff.
const std = @import("std");
const object = @import("object.zig");
const crypto = @import("../../crypto.zig");
const metadata = @import("snapshot_intent.zig");

const Id = object.Id;
const Digest = [32]u8;
const signature = "SMTHRS-JJ-CHECKOUT\x00\x01";
pub const Bytes = [signature.len + 4 * @sizeOf(Id) + 2 * @sizeOf(Digest) + 8]u8;
pub const max_actions = 200_000;
const forgotten_flag: u32 = 1 << 31;
pub const Error = crypto.DigestError || error{ InvalidCheckoutIntent, CheckoutDiverged };
pub const Origin = enum { attached, forgotten };

pub const Intent = struct {
    before_head: Id,
    after_head: Id,
    before_tree: Id,
    after_tree: Id,
    tree_stamp: Digest,
    checkout_stamp: Digest,
    actions: u32,
    cursor: u32 = 0,
    origin: Origin = .attached,

    pub fn start(digest: crypto.Digest, base: metadata.Base, before: Id, after_head: Id, after: Id, count: usize) Error!Intent {
        return startWithOrigin(digest, base, before, after_head, after, count, .attached);
    }

    pub fn startWithOrigin(digest: crypto.Digest, base: metadata.Base, before: Id, after_head: Id, after: Id, count: usize, origin: Origin) Error!Intent {
        if (count > max_actions) return error.InvalidCheckoutIntent;
        const state: Intent = .{
            .before_head = base.head,
            .after_head = after_head,
            .before_tree = before,
            .after_tree = after,
            .tree_stamp = try digest.hash(base.metadata.tree),
            .checkout_stamp = try digest.hash(base.metadata.checkout),
            .actions = @intCast(count),
            .origin = origin,
        };
        try state.validate();
        return state;
    }

    fn validate(state: Intent) Error!void {
        if (state.actions > max_actions or state.cursor > state.actions or
            same(state.before_head, state.after_head) or same(state.after_head, object.root_commit)) return error.InvalidCheckoutIntent;
    }

    pub fn encode(state: Intent) Error!Bytes {
        try state.validate();
        var bytes: Bytes = undefined;
        var at: usize = 0;
        put(&bytes, &at, signature);
        put(&bytes, &at, &state.before_head);
        put(&bytes, &at, &state.after_head);
        put(&bytes, &at, &state.before_tree);
        put(&bytes, &at, &state.after_tree);
        put(&bytes, &at, &state.tree_stamp);
        put(&bytes, &at, &state.checkout_stamp);
        // Existing attached intents keep the same bytes. The high count
        // bit records an absent workspace with a hashed stale checkout.
        const count = state.actions | if (state.origin == .forgotten) forgotten_flag else 0;
        std.mem.writeInt(u32, bytes[at..][0..4], count, .little);
        std.mem.writeInt(u32, bytes[at + 4 ..][0..4], state.cursor, .little);
        return bytes;
    }

    pub fn decode(bytes: []const u8) Error!Intent {
        if (bytes.len != @sizeOf(Bytes) or !std.mem.startsWith(u8, bytes, signature))
            return error.InvalidCheckoutIntent;
        var at: usize = signature.len;
        var state: Intent = .{
            .before_head = take(bytes, &at, @sizeOf(Id)).*,
            .after_head = take(bytes, &at, @sizeOf(Id)).*,
            .before_tree = take(bytes, &at, @sizeOf(Id)).*,
            .after_tree = take(bytes, &at, @sizeOf(Id)).*,
            .tree_stamp = take(bytes, &at, @sizeOf(Digest)).*,
            .checkout_stamp = take(bytes, &at, @sizeOf(Digest)).*,
            .actions = std.mem.readInt(u32, take(bytes, &at, 4), .little),
            .cursor = std.mem.readInt(u32, take(bytes, &at, 4), .little),
        };
        if (state.actions & forgotten_flag != 0) {
            state.origin = .forgotten;
            state.actions &= ~forgotten_flag;
        }
        try state.validate();
        return state;
    }

    pub fn confirmed(state: Intent, action: u32) Error!Intent {
        if (action != state.cursor or action >= state.actions) return error.InvalidCheckoutIntent;
        var advanced = state;
        advanced.cursor += 1;
        return advanced;
    }
};

pub const Observation = struct {
    heads: []const Id,
    metadata: metadata.Metadata,
    checkout_operation: Id,
    tree: Id,
};

pub const Stage = union(enum) { action: u32, prepare_metadata, resume_metadata, complete };

pub fn stage(intent: Intent, digest: crypto.Digest, observed: Observation) Error!Stage {
    try intent.validate();
    const head = if (observed.heads.len == 1) observed.heads[0] else null;
    if (head != null and same(head.?, intent.before_head)) {
        if ((intent.origin == .attached and !same(observed.checkout_operation, intent.before_head)) or !same(observed.tree, intent.before_tree) or
            !sameStamp(try digest.hash(observed.metadata.tree), intent.tree_stamp) or
            !sameStamp(try digest.hash(observed.metadata.checkout), intent.checkout_stamp)) return error.CheckoutDiverged;
        if (intent.cursor == intent.actions) return .prepare_metadata;
        return .{ .action = intent.cursor };
    }
    if (intent.cursor != intent.actions) return error.CheckoutDiverged;
    if (head != null and same(head.?, intent.after_head)) {
        if (same(observed.checkout_operation, intent.after_head) and same(observed.tree, intent.after_tree)) return .complete;
        return .resume_metadata;
    }
    if (observed.heads.len == 2) {
        const lhs, const rhs = .{ observed.heads[0], observed.heads[1] };
        if ((same(lhs, intent.before_head) and same(rhs, intent.after_head)) or
            (same(rhs, intent.before_head) and same(lhs, intent.after_head))) return .resume_metadata;
    }
    return error.CheckoutDiverged;
}

fn put(bytes: []u8, at: *usize, data: []const u8) void {
    @memcpy(bytes[at.*..][0..data.len], data);
    at.* += data.len;
}

fn take(bytes: []const u8, at: *usize, comptime n: usize) *const [n]u8 {
    const start = at.*;
    at.* += n;
    return bytes[start..][0..n];
}

fn same(left: Id, right: Id) bool {
    return std.mem.eql(u8, &left, &right);
}

fn sameStamp(left: Digest, right: Digest) bool {
    return std.mem.eql(u8, &left, &right);
}

test "checkout cursor retries each fenced action before handing off to metadata publication" {
    const old: Id = @splat(1);
    const target: Id = @splat(2);
    const initial_tree: Id = @splat(3);
    const target_tree: Id = @splat(4);
    const old_bytes: metadata.Metadata = .{ .tree = "previous tree state", .checkout = "previous checkout" };
    var state = try Intent.start(.standard, .{ .head = old, .metadata = old_bytes }, initial_tree, target, target_tree, 2);
    const bytes = try state.encode();
    try std.testing.expectEqual(state, try Intent.decode(&bytes));
    try std.testing.expectError(error.InvalidCheckoutIntent, Intent.decode(bytes[0 .. bytes.len - 1]));
    var observed: Observation = .{ .heads = &.{old}, .metadata = old_bytes, .checkout_operation = old, .tree = initial_tree };
    try std.testing.expectEqual(@as(u32, 0), (try stage(state, .standard, observed)).action);
    try std.testing.expectError(error.InvalidCheckoutIntent, state.confirmed(1));
    state = try state.confirmed(0);
    try std.testing.expectEqual(@as(u32, 1), (try stage(state, .standard, observed)).action);
    observed.heads = &.{target};
    try std.testing.expectError(error.CheckoutDiverged, stage(state, .standard, observed));
    state = try state.confirmed(1);
    try std.testing.expectError(error.InvalidCheckoutIntent, state.confirmed(2));
    try std.testing.expect((try stage(state, .standard, observed)) == .resume_metadata);
    observed.heads = &.{ old, target };
    try std.testing.expect((try stage(state, .standard, observed)) == .resume_metadata);
    observed.heads = &.{old};
    try std.testing.expect((try stage(state, .standard, observed)) == .prepare_metadata);
    observed.metadata.tree = "foreign bytes";
    try std.testing.expectError(error.CheckoutDiverged, stage(state, .standard, observed));
    observed = .{ .heads = &.{target}, .metadata = old_bytes, .checkout_operation = target, .tree = target_tree };
    try std.testing.expect((try stage(state, .standard, observed)) == .complete);
}
