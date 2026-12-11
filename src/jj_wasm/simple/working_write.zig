// SPDX-License-Identifier: Apache-2.0
//! Durable working-copy metadata publication beneath pinned Jujutsu directories.
const std = @import("std");
const builtin = @import("builtin");
const crypto = @import("../../crypto.zig");
const directory = @import("directory.zig");
const lock = @import("repo_lock.zig");
const object = @import("object.zig");
const snapshot = @import("snapshot_intent.zig");
const checkout_journal = @import("checkout_journal.zig");
const wc = @import("working_copy.zig");
const forget = @import("workspace_forget_engine.zig");
const add = @import("workspace_add_intent.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const Id = object.Id;
const intent_name = "smithers-snapshot-intent.v1";
pub const checkout_intent_name = "smithers-checkout-intent.v1";
pub const Error = directory.HeadsError || lock.Error || snapshot.Error || checkout_journal.Error || error{
    SnapshotRecoveryRequired,
    SnapshotPublicationFailed,
    SnapshotCommitUncertain,
    InvalidSnapshotTarget,
    CheckoutRecoveryRequired,
    WorkspaceMutationRecoveryRequired,
};

pub const Sync = struct {
    context: ?*anyopaque = null,
    directorySync: *const fn (?*anyopaque, Io, Dir) Error!void = syncDirectory,
};

pub const Verify = struct {
    context: ?*anyopaque,
    /// Verifies the immutable operation, parents, workspace, target commit,
    /// tree and index association before publishing any metadata.
    target: *const fn (?*anyopaque, Allocator, Io, snapshot.Intent) Error!void,
};

pub const Options = struct {
    opener: lock.Open = .{},
    sync: Sync = .{},
    digest: crypto.Digest,
    verify: Verify,
};

pub const Session = struct {
    reader: *const directory.Reader,
    working: Dir,
    heads: Dir,
    working_lock: lock.Lock,
    heads_lock: lock.Lock,
    options: Options,

    pub fn acquire(allocator: Allocator, reader: *const directory.Reader, working: Dir, options: Options) Error!Session {
        if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.UnsupportedPlatform;
        const io = reader.io;
        const openers = reader.options.openers;
        const root = try openers.iterable_directory(openers.context, io, working, ".");
        errdefer root.close(io);
        var working_lock = try lock.Lock.acquire(io, root, .working_copy, options.opener);
        errdefer working_lock.release();
        const op_heads = try openers.directory(openers.context, io, reader.repo, "op_heads");
        defer op_heads.close(io);
        const marker = try directory.readRegular(allocator, io, openers, op_heads, "type", 32);
        defer allocator.free(marker);
        if (!std.mem.eql(u8, marker, "simple_op_heads_store")) return error.UnsupportedStore;
        const heads = try openers.iterable_directory(openers.context, io, op_heads, "heads");
        errdefer heads.close(io);
        var heads_lock = try lock.Lock.acquire(io, heads, .operation_heads, options.opener);
        errdefer heads_lock.release();
        try guardRegistryIntent(reader);
        return .{ .reader = reader, .working = root, .heads = heads, .working_lock = working_lock, .heads_lock = heads_lock, .options = options };
    }

    pub fn deinit(session: *Session) void {
        const io = session.reader.io;
        session.heads_lock.release();
        session.heads.close(io);
        session.working_lock.release();
        session.working.close(io);
        session.* = undefined;
    }

    pub fn readMetadata(session: Session, allocator: Allocator) Error!snapshot.Metadata {
        const io = session.reader.io;
        const openers = session.reader.options.openers;
        const tree = try directory.readRegular(allocator, io, openers, session.working, "tree_state", object.max_object_bytes);
        errdefer allocator.free(tree);
        const checkout = try directory.readRegular(allocator, io, openers, session.working, "checkout", object.max_object_bytes);
        return .{ .tree = tree, .checkout = checkout };
    }

    pub fn readHeads(session: Session, allocator: Allocator) Error![]Id {
        const io = session.reader.io;
        const options = session.reader.options;
        const iter = try options.openers.iterable_directory(options.openers.context, io, session.heads, ".");
        defer iter.close(io);
        return directory.readHeadNames(io, allocator, iter, options.max_head_entries);
    }

    pub fn readCheckoutIntent(session: Session, allocator: Allocator) Error!?checkout_journal.Bytes {
        const bytes = directory.readRegular(allocator, session.reader.io, session.reader.options.openers, session.working, checkout_intent_name, @sizeOf(checkout_journal.Bytes)) catch |err| switch (err) {
            error.ObjectNotFound => return null,
            else => return err,
        };
        defer allocator.free(bytes);
        if (bytes.len != @sizeOf(checkout_journal.Bytes)) return error.InvalidCheckoutIntent;
        return bytes[0..@sizeOf(checkout_journal.Bytes)].*;
    }

    pub fn storeCheckoutIntent(session: Session, allocator: Allocator, previous: ?checkout_journal.Bytes, current: checkout_journal.Bytes) Error!void {
        const persisted = try session.readCheckoutIntent(allocator);
        if (previous) |prior| {
            if (persisted == null or !std.mem.eql(u8, &persisted.?, &prior)) return error.CheckoutDiverged;
            const intent = try checkout_journal.Intent.decode(&prior);
            const expected = try (try intent.confirmed(intent.cursor)).encode();
            if (!std.mem.eql(u8, &expected, &current)) return error.InvalidCheckoutIntent;
        } else {
            if (persisted != null) return error.CheckoutRecoveryRequired;
            const intent = try checkout_journal.Intent.decode(&current);
            if (intent.cursor != 0) return error.InvalidCheckoutIntent;
        }
        try session.write(session.working, checkout_intent_name, &current, previous != null);
    }

    pub fn clearCheckoutIntent(session: Session, allocator: Allocator, expected: checkout_journal.Bytes) Error!void {
        const persisted = (try session.readCheckoutIntent(allocator)) orelse return error.CheckoutDiverged;
        if (!std.mem.eql(u8, &persisted, &expected)) return error.CheckoutDiverged;
        const intent = try checkout_journal.Intent.decode(&persisted);
        if (intent.cursor != intent.actions) return error.CheckoutDiverged;
        try session.syncDir(session.working);
        session.working.deleteFile(session.reader.io, checkout_intent_name) catch |err| return writeError(err);
        try session.syncDir(session.working);
    }

    /// Refresh a checkout proven by the caller to be an ancestor with the
    /// same resolved working tree. Only the checkout record changes.
    pub fn refreshCheckout(session: Session, allocator: Allocator, prior: snapshot.Metadata, head: Id, updated: []const u8) Error!void {
        if (try session.readCheckoutIntent(allocator) != null) return error.CheckoutRecoveryRequired;
        if (try session.readIntent(allocator)) |pending| {
            allocator.free(pending);
            return error.SnapshotRecoveryRequired;
        }
        const heads = try session.readHeads(allocator);
        defer allocator.free(heads);
        if (heads.len != 1 or !std.mem.eql(u8, &heads[0], &head)) return error.SnapshotDiverged;
        const current = try session.readMetadata(allocator);
        defer freeMetadata(allocator, current);
        if (!std.mem.eql(u8, prior.tree, current.tree) or !std.mem.eql(u8, prior.checkout, current.checkout))
            return error.SnapshotDiverged;
        var old = try wc.decodeCheckout(allocator, prior.checkout);
        defer old.deinit();
        var refreshed = try wc.decodeCheckout(allocator, updated);
        defer refreshed.deinit();
        if (!std.mem.eql(u8, &head, &refreshed.value.operation_id) or
            !std.mem.eql(u8, old.value.workspace_name.value, refreshed.value.workspace_name.value))
            return error.InvalidSnapshotTarget;
        try session.write(session.working, "checkout", updated, true);
    }

    pub fn publish(session: Session, allocator: Allocator, base: snapshot.Base, target: snapshot.Target) Error!void {
        if (try session.readCheckoutIntent(allocator) != null) return error.CheckoutRecoveryRequired;
        return session.publishWith(allocator, base, target, .snapshot);
    }

    pub fn publishCheckout(session: Session, allocator: Allocator, base: snapshot.Base, target: snapshot.Target) Error!void {
        const bytes = (try session.readCheckoutIntent(allocator)) orelse return error.InvalidCheckoutIntent;
        const state = try checkout_journal.Intent.decode(&bytes);
        if (state.cursor != state.actions or !std.mem.eql(u8, &state.before_head, &base.head) or
            !std.mem.eql(u8, &state.after_head, &target.head)) return error.InvalidCheckoutIntent;
        return session.publishWith(allocator, base, target, if (state.origin == .forgotten) .reattach else .checkout);
    }

    fn publishWith(session: Session, allocator: Allocator, base: snapshot.Base, target: snapshot.Target, mode: enum { snapshot, checkout, reattach }) Error!void {
        if (try session.readIntent(allocator)) |pending| {
            allocator.free(pending);
            return error.SnapshotRecoveryRequired;
        }
        const current = try session.readMetadata(allocator);
        defer freeMetadata(allocator, current);
        const heads = try session.readHeads(allocator);
        defer allocator.free(heads);
        if (heads.len != 1 or !std.mem.eql(u8, &heads[0], &base.head) or
            !std.mem.eql(u8, current.tree, base.metadata.tree) or
            !std.mem.eql(u8, current.checkout, base.metadata.checkout)) return error.SnapshotDiverged;
        const intent = switch (mode) {
            .snapshot => try snapshot.Intent.prepare(allocator, session.options.digest, base, target),
            .checkout => try snapshot.Intent.prepareCheckout(allocator, session.options.digest, base, target),
            .reattach => try snapshot.Intent.prepareReattach(allocator, session.options.digest, base, target),
        };
        try session.verify(allocator, intent);
        const bytes = try intent.encode(allocator);
        defer allocator.free(bytes);
        try session.write(session.working, intent_name, bytes, false);
        try session.apply(allocator, intent);
    }

    /// Recover an interrupted native publication before admitting new effects.
    pub fn recover(session: Session, allocator: Allocator) Error!?Id {
        const bytes = (try session.readIntent(allocator)) orelse return null;
        defer allocator.free(bytes);
        const intent = try snapshot.Intent.decode(allocator, session.options.digest, bytes);
        try session.verify(allocator, intent);
        try session.apply(allocator, intent);
        return intent.after_head;
    }

    pub fn recoverCheckout(session: Session, allocator: Allocator, before_head: Id, after_head: Id) Error!?Id {
        const bytes = (try session.readIntent(allocator)) orelse return null;
        defer allocator.free(bytes);
        const intent = try snapshot.Intent.decode(allocator, session.options.digest, bytes);
        if (!std.mem.eql(u8, &before_head, &intent.before_head) or !std.mem.eql(u8, &after_head, &intent.after_head))
            return error.CheckoutDiverged;
        try session.verify(allocator, intent);
        try session.apply(allocator, intent);
        return intent.after_head;
    }

    fn verify(session: Session, allocator: Allocator, intent: snapshot.Intent) Error!void {
        const verifier = session.options.verify;
        try verifier.target(verifier.context, allocator, session.reader.io, intent);
    }

    fn readIntent(session: Session, allocator: Allocator) Error!?[]u8 {
        const bytes = directory.readRegular(allocator, session.reader.io, session.reader.options.openers, session.working, intent_name, snapshot.max_bytes) catch |err| switch (err) {
            error.ObjectNotFound => return null,
            else => return err,
        };
        return bytes;
    }

    fn apply(session: Session, allocator: Allocator, intent: snapshot.Intent) Error!void {
        const io = session.reader.io;
        const old = object.hex(intent.before_head);
        const new = object.hex(intent.after_head);
        for (0..6) |_| {
            try io.checkCancel();
            const heads = try session.readHeads(allocator);
            defer allocator.free(heads);
            const files = try session.readMetadata(allocator);
            defer freeMetadata(allocator, files);
            switch (try snapshot.next(intent, session.options.digest, heads, files)) {
                .publish_head => {
                    try session.checkHead(allocator, &old);
                    try session.syncDir(session.working);
                    try session.write(session.heads, &new, "", false);
                },
                .retire_head => {
                    try session.checkHead(allocator, &old);
                    try session.checkHead(allocator, &new);
                    try session.syncDir(session.heads);
                    session.heads.deleteFile(io, &old) catch |err| return writeError(err);
                    try session.syncDir(session.heads);
                },
                .replace_tree_state => {
                    try session.checkHead(allocator, &new);
                    try session.syncDir(session.heads);
                    try session.write(session.working, "tree_state", intent.after.tree, true);
                },
                .replace_checkout => {
                    try session.syncDir(session.working);
                    try session.write(session.working, "checkout", intent.after.checkout, true);
                },
                .clear_intent => {
                    try session.checkHead(allocator, &new);
                    try session.syncDir(session.heads);
                    try session.syncDir(session.working);
                    session.working.deleteFile(io, intent_name) catch |err| return writeError(err);
                    try session.syncDir(session.working);
                    return;
                },
            }
        }
        return error.SnapshotCommitUncertain;
    }

    fn checkHead(session: Session, allocator: Allocator, name: []const u8) Error!void {
        const bytes = try directory.readRegular(allocator, session.reader.io, session.reader.options.openers, session.heads, name, 0);
        defer allocator.free(bytes);
    }

    fn syncDir(session: Session, dir: Dir) Error!void {
        return session.options.sync.directorySync(session.options.sync.context, session.reader.io, dir);
    }

    fn write(session: Session, dir: Dir, name: []const u8, bytes: []const u8, replace: bool) Error!void {
        const io = session.reader.io;
        var target = dir.createFileAtomic(io, name, .{ .permissions = .fromMode(0o600), .replace = replace }) catch |err| return writeError(err);
        defer target.deinit(io);
        target.file.writePositionalAll(io, bytes, 0) catch |err| return writeError(err);
        target.file.sync(io) catch |err| return writeError(err);
        if (replace) {
            target.replace(io) catch |err| return writeError(err);
        } else {
            target.link(io) catch |err| return writeError(err);
        }
        try session.syncDir(dir);
    }
};

fn guardRegistryIntent(reader: *const directory.Reader) Error!void {
    for ([_][]const u8{ forget.intent_name, add.filename }) |name| {
        if (reader.repo.statFile(reader.io, name, .{ .follow_symlinks = false })) |_| {
            return error.WorkspaceMutationRecoveryRequired;
        } else |err| switch (err) {
            error.FileNotFound => {},
            error.Canceled => return error.Canceled,
            else => return error.ReadFailed,
        }
    }
}

pub fn freeMetadata(allocator: Allocator, files: snapshot.Metadata) void {
    allocator.free(files.checkout);
    allocator.free(files.tree);
}

fn syncDirectory(_: ?*anyopaque, io: Io, dir: Dir) Error!void {
    const file: Io.File = .{ .handle = dir.handle, .flags = .{ .nonblocking = false } };
    file.sync(io) catch |err| return if (err == error.Canceled) error.Canceled else error.SnapshotCommitUncertain;
}

fn writeError(err: anyerror) Error {
    return switch (err) {
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        error.PathAlreadyExists => error.SnapshotRecoveryRequired,
        error.SymLinkLoop, error.NotDir, error.IsDir => error.UnsafePath,
        else => error.SnapshotPublicationFailed,
    };
}

test {
    _ = @import("working_write_conformance.zig");
}
