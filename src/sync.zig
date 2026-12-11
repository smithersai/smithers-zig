//! Versioned public projection snapshots and compaction recovery.
const std = @import("std");
const bounded_json = @import("bounded_json.zig");
const canonical = @import("canonical.zig");
pub const protocol = @import("sync/protocol.zig");
pub const read = @import("sync/read.zig");

pub const SyncError = protocol.SyncError;
pub const SyncErrorCode = protocol.ErrorCode;
pub const SyncGapError = protocol.SyncGapError;
pub const Scope = protocol.Scope;
pub const RunId = protocol.RunId;
pub const RunCursor = protocol.RunCursor;
pub const ServerCursor = protocol.ServerCursor;
pub const Resync = protocol.Resync;
pub const Snapshot = protocol.Snapshot;
pub const SnapshotRequest = protocol.SnapshotRequest;
pub const Json = protocol.Json;

pub const HostError = std.mem.Allocator.Error || std.Io.Cancelable;

pub fn Result(comptime T: type) type {
    return union(enum) { ok: T, refused: SyncError };
}

pub const Clock = struct {
    context: ?*anyopaque,
    nowMillis: *const fn (?*anyopaque, std.Io) std.Io.Cancelable!u64,
};

pub const Authorization = struct {
    context: ?*anyopaque,
    /// A null grant denies the request. A grant without a deadline is permanent.
    grant: *const fn (?*anyopaque, std.mem.Allocator, std.Io, Scope, ?protocol.ShareCapability) anyerror!?Grant,

    pub const Grant = struct {
        expires_at_ms: ?u64 = null,
    };
};

pub const SnapshotSource = struct {
    context: ?*anyopaque,
    /// Supplies only public, complete projection state through `seq`.
    /// Returned strings and state must survive the immediate admission call.
    read: *const fn (?*anyopaque, std.mem.Allocator, std.Io, SnapshotRequest) anyerror!Snapshot,
};

pub const OwnedSnapshot = struct {
    value: Snapshot,
    encoded_bytes: usize,
    state: bounded_json.Result,

    pub fn deinit(snapshot: *OwnedSnapshot) void {
        snapshot.state.deinit();
        snapshot.* = undefined;
    }
};

pub const SnapshotServer = struct {
    authorization: Authorization,
    clock: Clock,
    source: ?SnapshotSource = null,
    max_frame_bytes: usize = protocol.default_max_frame_bytes,

    pub fn snapshot(
        server: SnapshotServer,
        allocator: std.mem.Allocator,
        io: std.Io,
        input: SnapshotRequest,
    ) HostError!Result(OwnedSnapshot) {
        if (validateRequest(input)) |refusal| return .{ .refused = refusal };
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const expected = try input.clone(scratch);
        const authorization = try expected.clone(scratch);
        const audit = server.authorization;
        const grant = audit.grant(
            audit.context,
            scratch,
            io,
            .{ .run = authorization.identity.run_id },
            authorization.capability,
        ) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.OutOfMemory => return error.OutOfMemory,
            else => return .{ .refused = .{ .code = .unknown, .message = "Sync authorization lookup failed" } },
        } orelse return .{ .refused = .{
            .code = .unauthorized,
            .message = "Reading this run requires authorization",
        } };
        if (try expired(server.clock, io, grant)) return .{ .refused = credential_expired };

        const source = server.source orelse return .{
            .refused = .{ .code = .not_found, .message = "Public snapshots are unavailable" },
        };
        const provider_request = try expected.clone(scratch);
        const supplied = source.read(source.context, scratch, io, provider_request) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.OutOfMemory => return error.OutOfMemory,
            else => return .{ .refused = .{ .code = .not_found, .message = "Public snapshot is unavailable" } },
        };
        if (try expired(server.clock, io, grant)) return .{ .refused = credential_expired };
        var result = try admitSnapshot(allocator, expected, supplied, server.max_frame_bytes);
        if (result == .refused) {
            if (result.refused.resync) |*resync| resync.run_id = input.identity.run_id;
        }
        return result;
    }
};

const credential_expired: SyncError = .{
    .code = .unauthorized,
    .message = "The capability authorizing this subscription has expired",
};

fn expired(clock: Clock, io: std.Io, grant: Authorization.Grant) std.Io.Cancelable!bool {
    const deadline = grant.expires_at_ms orelse return false;
    return deadline <= try clock.nowMillis(clock.context, io);
}

pub fn validateRequest(input: SnapshotRequest) ?SyncError {
    input.validate() catch return .{ .code = .invalid_request, .message = "Invalid public snapshot request" };
    return checkVersion(input.identity.protocol_version);
}

pub fn checkVersion(version: ?i64) ?SyncError {
    if (version == protocol.version) return null;
    return .{
        .code = .protocol_violation,
        .message = "Expected sync protocol version 1",
        .cause = "protocol_version_mismatch",
    };
}

/// Detaches an untrusted public snapshot and checks the exact requested identity.
/// A refused compaction floor borrows the run id from `expected`.
pub fn admitSnapshot(
    allocator: std.mem.Allocator,
    expected: SnapshotRequest,
    supplied: Snapshot,
    max_bytes: usize,
) std.mem.Allocator.Error!Result(OwnedSnapshot) {
    if (validateRequest(expected)) |refusal| return .{ .refused = refusal };
    supplied.validate() catch return .{ .refused = bad_snapshot };
    var buf: [512]u8 = undefined;
    var counter: std.Io.Writer.Discarding = .init(&buf);
    var shell = supplied;
    shell.state = .null;
    shell.write(allocator, &counter.writer) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .refused = bad_snapshot },
    };
    const envelope = counter.fullCount() - 4;
    if (envelope >= max_bytes) return .{ .refused = oversized_snapshot };
    const remaining = max_bytes - @as(usize, @intCast(envelope));
    var state = try bounded_json.admit(allocator, supplied.state, .{
        .max_bytes = remaining,
        .max_depth = canonical.max_depth,
        .max_members = remaining,
        .max_nodes = remaining,
    }, .{});
    errdefer state.deinit();
    if (state == .refused) {
        const code = state.refused.code;
        state.deinit();
        return .{ .refused = switch (code) {
            .bytes, .nodes, .members, .array_length => oversized_snapshot,
            else => bad_snapshot,
        } };
    }
    if (checkVersion(supplied.identity.protocol_version)) |refusal| {
        state.deinit();
        return .{ .refused = refusal };
    }
    if (!expected.identity.eql(supplied.identity)) {
        state.deinit();
        return .{ .refused = .{
            .code = .protocol_violation,
            .message = "Public snapshot identity does not match the request",
            .cause = "snapshot_identity_mismatch",
        } };
    }
    if (supplied.seq < expected.at_least_seq) {
        state.deinit();
        return .{ .refused = .{
            .code = .compacted,
            .message = "Public snapshot does not cover the required history",
            .resync = .{ .run_id = expected.identity.run_id, .checkpoint_seq = expected.at_least_seq },
        } };
    }
    return .{ .ok = .{
        .value = .{
            .identity = try supplied.identity.clone(state.ok.arena.allocator()),
            .seq = supplied.seq,
            .state = state.ok.value,
        },
        .encoded_bytes = @as(usize, @intCast(envelope)) + state.ok.bytes,
        .state = state,
    } };
}

const bad_snapshot: SyncError = .{ .code = .decode_failed, .message = "Invalid public snapshot response" };
const oversized_snapshot: SyncError = .{
    .code = .frame_too_large,
    .message = "Public snapshot exceeds the response byte limit",
};

pub const Recover = struct {
    context: ?*anyopaque,
    /// The host commits replacement state and the returned cursor together.
    restore: *const fn (?*anyopaque, std.mem.Allocator, std.Io, Resync) anyerror!RunCursor,
};

/// Recovers only a compaction floor above the cursor covered by this follower.
/// A working receipt requires a generation, supplied by the restorer or the floor.
pub fn recover(
    allocator: std.mem.Allocator,
    io: std.Io,
    scope: Scope,
    current: ?RunCursor,
    refusal: SyncError,
    restorer: ?Recover,
) !Result(ServerCursor) {
    if (refusal.code != .compacted) return .{ .refused = refusal };
    const target = refusal.resync orelse return .{ .refused = refusal };
    target.validate() catch return .{ .refused = invalid_receipt };
    if (current) |cursor| {
        if (std.mem.eql(u8, cursor.run_id, target.run_id) and cursor.after_seq >= target.checkpoint_seq)
            return .{ .refused = refusal };
    }
    if (!scope.covers(target.run_id)) {
        return .{ .refused = .{
            .code = .protocol_violation,
            .message = "Compaction target is outside the subscription scope",
        } };
    }
    const restore = restorer orelse return .{ .refused = refusal };
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    var offered = target;
    offered.run_id = try scratch.dupe(u8, target.run_id);
    const receipt = try restore.restore(restore.context, scratch, io, offered);
    return recoveryReceipt(target, receipt);
}

const invalid_receipt: SyncError = .{
    .code = .invalid_request,
    .message = "Recovery must return the restored run cursor at or above its compaction floor",
};

pub fn recoveryReceipt(target: Resync, receipt: RunCursor) Result(ServerCursor) {
    target.validate() catch return .{ .refused = invalid_receipt };
    receipt.validate() catch return .{ .refused = invalid_receipt };
    if (!std.mem.eql(u8, target.run_id, receipt.run_id) or receipt.after_seq < target.checkpoint_seq)
        return .{ .refused = invalid_receipt };
    const generation = receipt.generation orelse target.generation orelse return .{ .refused = .{
        .code = .protocol_violation,
        .message = "Compaction refusal names no generation for a receipt that omits one",
    } };
    return .{ .ok = .{ .run_id = target.run_id, .after_seq = receipt.after_seq, .generation = generation } };
}

pub const ProjectionStore = struct {
    context: ?*anyopaque,
    /// Stores the versioned state and cursor in one transaction. A failure
    /// must leave the previously committed state and cursor visible together.
    replace: *const fn (?*anyopaque, std.Io, Snapshot, ServerCursor) anyerror!void,
};

/// Restores a validated snapshot through its own sequence and returns an
/// acknowledgment only after the injected durable transaction succeeds.
pub fn restoreSnapshot(
    io: std.Io,
    store: ProjectionStore,
    target: Resync,
    admitted: *const OwnedSnapshot,
    generation: ?u64,
) !Result(ServerCursor) {
    const snapshot = admitted.value;
    const receipt = recoveryReceipt(target, .{
        .run_id = snapshot.identity.run_id,
        .after_seq = snapshot.seq,
        .generation = generation,
    });
    if (receipt == .ok) try store.replace(store.context, io, snapshot, receipt.ok);
    return receipt;
}

test {
    _ = protocol;
    _ = read;
}

test "snapshot authorization precedes the provider and expires across its read" {
    const Fixture = struct {
        allowed: bool = false,
        can_read: bool = true,
        now_ms: u64 = 1,
        read_takes: u64 = 0,
        auth_calls: usize = 0,
        read_calls: usize = 0,

        fn authorize(
            ctx: ?*anyopaque,
            _: std.mem.Allocator,
            _: std.Io,
            scope: Scope,
            _: ?protocol.ShareCapability,
        ) !?Authorization.Grant {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.auth_calls += 1;
            try std.testing.expectEqualStrings("run", scope.run);
            return if (self.allowed) .{ .expires_at_ms = 10 } else null;
        }

        fn now(ctx: ?*anyopaque, _: std.Io) std.Io.Cancelable!u64 {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            return self.now_ms;
        }

        fn read(ctx: ?*anyopaque, _: std.mem.Allocator, _: std.Io, input: SnapshotRequest) !Snapshot {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.read_calls += 1;
            self.now_ms += self.read_takes;
            if (!self.can_read) return error.FixtureProviderFailed;
            return .{
                .identity = input.identity,
                .seq = input.at_least_seq + 2,
                .state = .{ .string = "checkpoint fixture" },
            };
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = .{};
    var server: SnapshotServer = .{
        .authorization = .{ .context = &fixture, .grant = Fixture.authorize },
        .clock = .{ .context = &fixture, .nowMillis = Fixture.now },
    };
    var request: SnapshotRequest = .{
        .identity = .{ .run_id = "run", .lineage_id = "line", .projection = "summary", .projection_version = 1 },
        .at_least_seq = 10,
    };
    const unauthorized = try server.snapshot(allocator, io, request);
    try std.testing.expectEqual(.unauthorized, unauthorized.refused.code);
    fixture.allowed = true;
    const unavailable = try server.snapshot(allocator, io, request);
    try std.testing.expectEqual(.not_found, unavailable.refused.code);

    server.source = .{ .context = &fixture, .read = Fixture.read };
    request.identity.protocol_version = 2;
    const invalid_version = try server.snapshot(allocator, io, request);
    try std.testing.expectEqual(.protocol_violation, invalid_version.refused.code);
    try std.testing.expectEqual(@as(usize, 0), fixture.read_calls);
    try std.testing.expectEqual(@as(usize, 2), fixture.auth_calls);

    request.identity.protocol_version = protocol.version;
    fixture.can_read = false;
    const failure = try server.snapshot(allocator, io, request);
    try std.testing.expectEqual(.not_found, failure.refused.code);
    try std.testing.expectEqualStrings("Public snapshot is unavailable", failure.refused.message);
    try std.testing.expect(failure.refused.cause == null);

    fixture.can_read = true;
    fixture.read_takes = 9;
    const too_late = try server.snapshot(allocator, io, request);
    try std.testing.expectEqual(.unauthorized, too_late.refused.code);
    try std.testing.expectEqual(@as(usize, 2), fixture.read_calls);
    _ = try server.snapshot(allocator, io, request);
    try std.testing.expectEqual(@as(usize, 2), fixture.read_calls);

    fixture.now_ms = 1;
    fixture.read_takes = 0;
    var accepted = (try server.snapshot(allocator, io, request)).ok;
    defer accepted.deinit();
    try std.testing.expectEqual(@as(u64, 12), accepted.value.seq);
    try std.testing.expectEqualStrings("checkpoint fixture", accepted.value.state.string);
    try std.testing.expect(accepted.value.identity.eql(request.identity));
}

test "snapshot bytes are bounded exactly and state is detached after matching projection identity" {
    const allocator = std.testing.allocator;
    const request: SnapshotRequest = .{
        .identity = .{ .run_id = "run", .lineage_id = "line", .projection = "summary", .projection_version = 3 },
        .at_least_seq = 10,
    };
    var state = "λ\u{1f600}".*;
    var snapshot: Snapshot = .{ .identity = request.identity, .seq = 10, .state = .{ .string = &state } };
    var encoded: std.Io.Writer.Allocating = .init(allocator);
    defer encoded.deinit();
    try snapshot.write(allocator, &encoded.writer);
    const size = encoded.written().len;
    const below = try admitSnapshot(allocator, request, snapshot, size - 1);
    try std.testing.expectEqual(.frame_too_large, below.refused.code);
    var admitted = (try admitSnapshot(allocator, request, snapshot, size)).ok;
    defer admitted.deinit();
    try std.testing.expectEqual(size, admitted.encoded_bytes);
    var over = (try admitSnapshot(allocator, request, snapshot, size + 1)).ok;
    defer over.deinit();
    @memset(&state, 'a');
    try std.testing.expectEqualStrings("λ\u{1f600}", admitted.value.state.string);

    const decoded = try Snapshot.decode(allocator, encoded.written(), .{});
    defer decoded.deinit();
    try std.testing.expect(decoded.value.identity.eql(request.identity));
    try std.testing.expectEqualStrings(admitted.value.state.string, decoded.value.state.string);
    snapshot.identity.lineage_id = "other";
    const mismatch = try admitSnapshot(allocator, request, snapshot, size + 8);
    try std.testing.expectEqual(.protocol_violation, mismatch.refused.code);
    try std.testing.expectEqualStrings("snapshot_identity_mismatch", mismatch.refused.cause.?);
    snapshot.identity = request.identity;
    snapshot.seq = 9;
    const old_snapshot = try admitSnapshot(allocator, request, snapshot, size);
    try std.testing.expectEqual(.compacted, old_snapshot.refused.code);
    try std.testing.expectEqual(@as(u64, 10), old_snapshot.refused.resync.?.checkpoint_seq);
    try std.testing.expect(old_snapshot.refused.resync.?.generation == null);
    snapshot.state = .{ .float = std.math.inf(f64) };
    const invalid = try admitSnapshot(allocator, request, snapshot, size);
    try std.testing.expectEqual(.decode_failed, invalid.refused.code);
}

test "recovery advances to the restored sequence and preserves history generation" {
    const Fixture = struct {
        calls: usize = 0,
        receipt: RunCursor = .{ .run_id = "run", .after_seq = 12 },
        available: bool = true,

        fn restore(ctx: ?*anyopaque, _: std.mem.Allocator, _: std.Io, floor: Resync) !RunCursor {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.calls += 1;
            try std.testing.expectEqualStrings("run", floor.run_id);
            try std.testing.expectEqual(@as(u64, 10), floor.checkpoint_seq);
            if (!self.available) return error.Canceled;
            return self.receipt;
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = .{};
    const callback: Recover = .{ .context = &fixture, .restore = Fixture.restore };
    var error_value: SyncError = .{
        .code = .compacted,
        .message = "fixture",
        .resync = .{ .run_id = "run", .checkpoint_seq = 10, .generation = 7 },
    };
    const foreign_scope = try recover(allocator, io, .{ .run = "other" }, null, error_value, callback);
    try std.testing.expectEqual(.protocol_violation, foreign_scope.refused.code);
    const current: RunCursor = .{ .run_id = "run", .after_seq = 10 };
    const covered = try recover(allocator, io, .workspace, current, error_value, callback);
    try std.testing.expectEqual(.compacted, covered.refused.code);
    const no_restorer = try recover(allocator, io, .workspace, null, error_value, null);
    try std.testing.expectEqual(.compacted, no_restorer.refused.code);
    try std.testing.expectEqual(@as(usize, 0), fixture.calls);

    const restored = try recover(allocator, io, .workspace, null, error_value, callback);
    try std.testing.expectEqual(@as(u64, 12), restored.ok.after_seq);
    try std.testing.expectEqual(@as(u64, 7), restored.ok.generation);
    fixture.receipt.generation = 8;
    const stated_generation = try recover(allocator, io, .workspace, null, error_value, callback);
    try std.testing.expectEqual(@as(u64, 8), stated_generation.ok.generation);

    fixture.receipt.generation = null;
    error_value.resync.?.generation = null;
    const missing_generation = try recover(allocator, io, .workspace, null, error_value, callback);
    try std.testing.expectEqual(.protocol_violation, missing_generation.refused.code);
    fixture.receipt.after_seq = 9;
    const early_receipt = try recover(allocator, io, .workspace, null, error_value, callback);
    try std.testing.expectEqual(.invalid_request, early_receipt.refused.code);

    fixture.available = false;
    try std.testing.expectError(error.Canceled, recover(allocator, io, .workspace, null, error_value, callback));
}

test "snapshot restore acknowledges state only after its cursor transaction succeeds" {
    const Fixture = struct {
        failure: bool = true,
        progress: ?ServerCursor = null,

        fn replace(ctx: ?*anyopaque, _: std.Io, snapshot: Snapshot, cursor: ServerCursor) !void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            try std.testing.expectEqualStrings("summary", snapshot.identity.projection);
            try std.testing.expectEqualStrings("fixture", snapshot.state.string);
            try std.testing.expectEqual(snapshot.seq, cursor.after_seq);
            if (self.failure) return error.WriteFailed;
            self.progress = cursor;
        }
    };
    const allocator = std.testing.allocator;
    const request: SnapshotRequest = .{
        .identity = .{ .run_id = "run", .lineage_id = "line", .projection = "summary", .projection_version = 1 },
        .at_least_seq = 5,
    };
    const supplied: Snapshot = .{ .identity = request.identity, .seq = 7, .state = .{ .string = "fixture" } };
    var admitted = (try admitSnapshot(allocator, request, supplied, 1024)).ok;
    defer admitted.deinit();
    var fixture: Fixture = .{};
    const store: ProjectionStore = .{ .context = &fixture, .replace = Fixture.replace };
    const target: Resync = .{ .run_id = "run", .checkpoint_seq = 5, .generation = 9 };
    try std.testing.expectError(error.WriteFailed, restoreSnapshot(std.testing.io, store, target, &admitted, null));
    try std.testing.expect(fixture.progress == null);
    fixture.failure = false;
    const completed = try restoreSnapshot(std.testing.io, store, target, &admitted, null);
    try std.testing.expectEqual(completed.ok.after_seq, fixture.progress.?.after_seq);
    try std.testing.expectEqual(@as(u64, 9), fixture.progress.?.generation);
}
