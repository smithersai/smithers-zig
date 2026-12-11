// SPDX-License-Identifier: Apache-2.0
//! Apply an authenticated checkout plan with one durable cursor per action.
const std = @import("std");
const journal = @import("checkout_journal.zig");
const plan = @import("checkout_plan.zig");
const writer = @import("working_write.zig");
const metadata = @import("snapshot_intent.zig");
const object = @import("object.zig");
const wc = @import("working_copy.zig");
const encode = @import("working_copy_encode.zig");

const Io = std.Io;
const Dir = Io.Dir;
const Allocator = std.mem.Allocator;
pub const Error = writer.Error || wc.Error || encode.Error || error{ CheckoutActionFailed, CheckoutPostimageMismatch, PreimageMismatch, ConcurrentCheckout, RecoveryRequired };

pub const Materializer = struct {
    context: ?*anyopaque,
    /// The staging directory belongs to this action's durable cursor. The
    /// executor verifies any leftover candidate or displaced material on retry.
    apply: *const fn (?*anyopaque, Allocator, Io, Dir, Dir, plan.Action) Error!void,
    /// Verify the materialized target and return owned tree_state bytes.
    finish: *const fn (?*anyopaque, Allocator, Io, Dir, object.Id) Error![]u8,
};

pub fn start(session: writer.Session, allocator: Allocator, workspace: Dir, base: metadata.Base, target: object.Id, planned: plan.Plan, materializer: Materializer) Error!void {
    return startWithOrigin(session, allocator, workspace, base, target, planned, materializer, .attached);
}

pub fn startWithOrigin(session: writer.Session, allocator: Allocator, workspace: Dir, base: metadata.Base, target: object.Id, planned: plan.Plan, materializer: Materializer, origin: journal.Origin) Error!void {
    const intent = try journal.Intent.startWithOrigin(session.options.digest, base, planned.before, target, planned.after, planned.actions.len, origin);
    const bytes = try intent.encode();
    try session.storeCheckoutIntent(allocator, null, bytes);
    try resumeCheckout(session, allocator, workspace, bytes, planned, materializer);
}

pub fn resumeCheckout(session: writer.Session, allocator: Allocator, workspace: Dir, initial: journal.Bytes, planned: plan.Plan, materializer: Materializer) Error!void {
    const io = session.reader.io;
    var bytes = initial;
    var intent = try journal.Intent.decode(&bytes);
    if (!same(intent.before_tree, planned.before) or !same(intent.after_tree, planned.after) or
        intent.actions != planned.actions.len) return error.InvalidCheckoutIntent;

    if (intent.cursor != 0) try removeStage(session, intent.after_head, intent.cursor - 1);

    // Recover a previous metadata handoff before observing its final state.
    if (intent.cursor == intent.actions) _ = try session.recoverCheckout(allocator, intent.before_head, intent.after_head);
    const heads = try session.readHeads(allocator);
    defer allocator.free(heads);
    const current = try session.readMetadata(allocator);
    defer writer.freeMetadata(allocator, current);
    var seen = try wc.decodeSnapshot(allocator, current.checkout, current.tree);
    defer seen.deinit();
    if (seen.value.tree_state.root.tree_ids.len != 1) return error.CheckoutDiverged;
    const observed: journal.Observation = .{
        .heads = heads,
        .metadata = current,
        .checkout_operation = seen.value.checkout.operation_id,
        .tree = seen.value.tree_state.root.tree_ids[0],
    };
    const phase = try journal.stage(intent, session.options.digest, observed);
    switch (phase) {
        .complete => return session.clearCheckoutIntent(allocator, bytes),
        .resume_metadata => return error.CheckoutDiverged,
        .prepare_metadata => {},
        .action => {
            while (intent.cursor < intent.actions) {
                try io.checkCancel();
                const staging = try openStage(session, intent);
                defer staging.close(io);
                try materializer.apply(materializer.context, allocator, io, workspace, staging, planned.actions[intent.cursor]);
                const cursor = intent.cursor;
                intent = try intent.confirmed(cursor);
                const next = try intent.encode();
                try session.storeCheckoutIntent(allocator, bytes, next);
                bytes = next;
                try removeStage(session, intent.after_head, cursor);
            }
        },
    }
    try finish(session, allocator, workspace, current, seen.value.checkout.workspace_name, intent, materializer);
    try session.clearCheckoutIntent(allocator, bytes);
}

fn finish(session: writer.Session, allocator: Allocator, workspace: Dir, current: metadata.Metadata, name: wc.WorkspaceName, intent: journal.Intent, materializer: Materializer) Error!void {
    const io = session.reader.io;
    const tree = try materializer.finish(materializer.context, allocator, io, workspace, intent.after_tree);
    defer allocator.free(tree);
    var recorded = try wc.decodeTreeState(allocator, tree);
    defer recorded.deinit();
    if (recorded.value.root.tree_ids.len != 1 or !same(recorded.value.root.tree_ids[0], intent.after_tree))
        return error.CheckoutPostimageMismatch;
    const checkout = try encode.encodeCheckout(allocator, .{ .operation_id = intent.after_head, .workspace_name = name });
    defer allocator.free(checkout);
    try session.publishCheckout(allocator, .{ .head = intent.before_head, .metadata = current }, .{
        .head = intent.after_head,
        .metadata = .{ .tree = tree, .checkout = checkout },
    });
}

const stage_prefix = ".smithers-checkout-";
fn stageName(id: object.Id, cursor: u32) [stage_prefix.len + 128 + 1 + 8]u8 {
    var bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &bytes, cursor, .big);
    return stage_prefix.* ++ object.hex(id) ++ "-".* ++ std.fmt.bytesToHex(bytes, .lower);
}

fn openStage(session: writer.Session, intent: journal.Intent) Error!Dir {
    const io = session.reader.io;
    const name = stageName(intent.after_head, intent.cursor);
    session.working.createDir(io, &name, .fromMode(0o700)) catch |err| switch (err) {
        error.PathAlreadyExists => {},
        error.Canceled => return error.Canceled,
        else => return error.CheckoutActionFailed,
    };
    const openers = session.reader.options.openers;
    const pinned = try openers.iterable_directory(openers.context, io, session.working, &name);
    errdefer pinned.close(io);
    const stat = pinned.stat(io) catch |err| return stageError(err);
    const named = session.working.statFile(io, &name, .{ .follow_symlinks = false }) catch |err| return stageError(err);
    if (stat.kind != .directory or named.kind != .directory or stat.inode != named.inode or
        stat.permissions.toMode() & 0o777 != 0o700) return error.UnsafePath;
    try session.options.sync.directorySync(session.options.sync.context, io, session.working);
    return pinned;
}

fn removeStage(session: writer.Session, target: object.Id, cursor: u32) Error!void {
    const name = stageName(target, cursor);
    const io = session.reader.io;
    session.working.deleteDir(io, &name) catch |err| switch (err) {
        error.FileNotFound => return,
        error.DirNotEmpty => return error.RecoveryRequired,
        else => return stageError(err),
    };
    try session.options.sync.directorySync(session.options.sync.context, io, session.working);
}

fn stageError(err: anyerror) Error {
    return switch (err) {
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        else => error.CheckoutActionFailed,
    };
}

fn same(left: object.Id, right: object.Id) bool {
    return std.mem.eql(u8, &left, &right);
}
