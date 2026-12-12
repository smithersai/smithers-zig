//! Pinned compensable action admission and restart recovery. The authorized
//! workspace host is held by a scoped permit and never runs in SQL.
const std = @import("std");
const action_context = @import("../action_context.zig");
const db = @import("../database.zig");
const journal = @import("../journal.zig");
const runs = @import("../run_store_upstream.zig");
const run_model = @import("../run_store_upstream/model.zig");
const owner_lock = @import("../owned_flow_wait.zig");
const attempt = @import("action_attempt.zig");
const rows = @import("action_attempt_rows.zig");
const history = @import("action_history.zig");
const generation = @import("step_cache_publish_sql.zig").generation;
const provenance = @import("provenance.zig");
const wire = @import("action_compensation_wire.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Tx = db.Transaction;
const Json = std.json.Value;
const Owned = @import("waits.zig").Owned;

pub const Error = attempt.Error || runs.RunStoreError || error{ SnapshotBoundaryRequired, SnapshotUnavailable, SnapshotLimitExceeded };
pub const Handle = wire.Handle;
pub const Snapshot = wire.Snapshot;
pub const max_retry_attempts = 4096;
pub const max_handle_bytes = 1024 * 1024;

pub const ReplayRequest = struct {
    invocation: attempt.Invocation,
    owner: runs.OwnerId,
    generation: u53,
};

pub const Request = struct {
    invocation: attempt.Invocation,
    owner: runs.OwnerId,
    generation: u53,
    action_kind: []const u8,
    idempotency_key: ?[]const u8 = null,
    action_context: action_context.Attempt = .{},
};

/// The trusted dispatcher pins the action key and workspace. Quiescence is
/// checked against the actual persisted admitter under the current run fence.
/// Scope lasts across recovery, physical operations, execution and diff.
pub const Permit = struct {
    context: ?*anyopaque,
    acquire: *const fn (?*anyopaque, Io, Request) Error!bool,
    release: *const fn (?*anyopaque, Io, Request) void,
    quiescent: *const fn (?*anyopaque, *Tx, Request, runs.OwnerId) Error!bool,
};

/// Callbacks act only on the already-authorized workspace. Snapshot and
/// handle results are borrowed through the drive or allocated in its arena.
/// The diff callback is a read-only finalizer on the fresh per-drive handle.
pub const Host = struct {
    context: ?*anyopaque,
    restore_boundary: *const fn (?*anyopaque, Io, Request, Handle) Error!void,
    snapshot_boundary: *const fn (?*anyopaque, Allocator, Io, Request) Error!Handle,
    restore_commit: *const fn (?*anyopaque, Io, Request, []const u8) Error!void,
    snapshot_commit: *const fn (?*anyopaque, Allocator, Io, Request, []const u8) Error!Snapshot,
    diff: *const fn (?*anyopaque, Io, Request, Handle) void,
};

pub const Body = struct {
    context: ?*anyopaque,
    run: *const fn (?*anyopaque, Allocator, Io, Request, bool) Error!attempt.Settlement,
};

pub const Result = union(enum) {
    succeeded: ?[]const u8,
    failed: []const u8,
    suspended,
};
pub const Outcome = union(enum) {
    replayed: Result,
    settled: Result,
    preserved: attempt.Disposition,
};

/// The caller holds its per-key admission permit. This lookup can converge a
/// finished attempt or seal a durable crossing without a workspace host.
/// A null result means executing or adopting the attempt would be necessary.
pub fn replay(attempts: attempt.Store, allocator: Allocator, request: ReplayRequest) Error!Owned(?Result) {
    const address = try attemptAddress(attempts, request);
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    var op: Operation = .{ .attempts = attempts, .request = request, .address = address };
    try op.transaction(arena.allocator(), .replay);
    const result: ?Result = if (op.opened) |opened| switch (opened) {
        .replayed => |recorded| recorded,
        .ready => return error.InvalidTransaction,
    } else null;
    return .{ .arena = arena, .value = result };
}

pub const Store = struct {
    attempts: attempt.Store,
    permit: Permit,
    host: ?Host,

    pub fn drive(store: Store, allocator: Allocator, request: Request, body: Body) Error!Owned(Outcome) {
        const writer = store.attempts.history.store.writer;
        if (!owner_lock.validAddressPart(request.action_kind, 1024)) return error.InvalidAttempt;
        if (request.idempotency_key) |key| if (!owner_lock.validAddressPart(key, 16 * 1024)) return error.InvalidAttempt;
        const observed: ReplayRequest = .{ .invocation = request.invocation, .owner = request.owner, .generation = request.generation };
        const address = try attemptAddress(store.attempts, observed);
        const io = writer.io;
        if (!try store.permit.acquire(store.permit.context, io, request)) return error.AttemptAdmissionRejected;
        defer {
            const protection = io.swapCancelProtection(.blocked);
            defer _ = io.swapCancelProtection(protection);
            store.permit.release(store.permit.context, io, request);
        }

        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const scratch = arena.allocator();
        var op: Operation = .{
            .attempts = store.attempts,
            .request = observed,
            .address = address,
            .execution = if (store.host != null) .{ .permit = store.permit, .request = request } else null,
        };
        try op.transaction(scratch, .open);
        switch (op.opened orelse return error.InvalidTransaction) {
            .replayed => |recorded| return .{ .arena = arena, .value = .{ .replayed = recorded } },
            .ready => |ready| {
                const host = store.host orelse return error.SnapshotBoundaryRequired;
                if (ready.earliest_handle) |original| {
                    try host.restore_boundary(host.context, io, request, original);
                    try op.transaction(scratch, .check);
                }
                const fresh_handle = try host.snapshot_boundary(host.context, scratch, io, request);
                defer {
                    const protection = io.swapCancelProtection(.blocked);
                    defer _ = io.swapCancelProtection(protection);
                    host.diff(host.context, io, request, fresh_handle);
                }
                try op.transaction(scratch, .check);
                const snapshot = if (ready.saved) |saved| saved else blk: {
                    if (ready.previous) |previous| {
                        try host.restore_commit(host.context, io, request, previous.commit_id);
                        try op.transaction(scratch, .check);
                    }
                    const description = try std.fmt.allocPrint(scratch, "smithers action {s} attempt {d}", .{ &address.digest, address.number });
                    break :blk try host.snapshot_commit(host.context, scratch, io, request, description);
                };
                if (ready.saved != null) try host.restore_commit(host.context, io, request, snapshot.commit_id);
                try op.transaction(scratch, .{ .anchor = .{ .snapshot = snapshot, .handle = fresh_handle } });
                try op.transaction(scratch, .intended);
                var admitted = request;
                admitted.action_context = .{
                    .fence = .{
                        .run_id = address.run,
                        .step_key_digest = address.digest,
                        .attempt = address.number,
                        .owner = request.owner,
                    },
                    .redispatch = ready.adopted,
                };
                const settlement = runBody(body, scratch, io, admitted, ready.adopted) catch |err| switch (err) {
                    error.Canceled => return op.closeCancelled(scratch),
                    else => return err,
                };
                const protection = io.swapCancelProtection(.blocked);
                defer _ = io.swapCancelProtection(protection);
                const result = try admitResult(scratch, settlement);
                switch (result) {
                    .succeeded => |v| {
                        try op.transaction(scratch, .{ .crossed = v });
                        try op.transaction(scratch, .seal_crossing);
                    },
                    .failed => |v| try op.transaction(scratch, .{ .fail = v }),
                    .preserved => |disposition| {
                        try op.transaction(scratch, .{ .preserve = disposition });
                        return .{ .arena = arena, .value = .{ .preserved = disposition } };
                    },
                }
                const settled: Result = switch (result) {
                    .succeeded => |v| .{ .succeeded = v },
                    .failed => |v| .{ .failed = v },
                    .preserved => unreachable,
                };
                return .{ .arena = arena, .value = .{ .settled = settled } };
            },
        }
    }
};

const Retained = struct { adopted: bool, earliest_handle: ?Handle = null, previous: ?Snapshot = null, saved: ?Snapshot = null };
const Opened = union(enum) { replayed: Result, ready: Retained };
const Phase = union(enum) {
    open,
    replay,
    check,
    anchor: struct { snapshot: Snapshot, handle: Handle },
    intended,
    crossed: ?[]const u8,
    seal_crossing,
    fail: []const u8,
    preserve: attempt.Disposition,
};

const Operation = struct {
    attempts: attempt.Store,
    request: ReplayRequest,
    address: history.Address,
    execution: ?struct { permit: Permit, request: Request } = null,
    opened: ?Opened = null,

    fn transaction(op: *Operation, allocator: Allocator, phase: Phase) Error!void {
        var transaction_body: TransactionBody = .{ .op = op, .allocator = allocator, .phase = phase };
        op.attempts.history.store.writer.write(.{ .context = &transaction_body, .run = TransactionBody.apply }) catch |err| {
            if (err == error.InvalidStatement) if (transaction_body.refusal) |reason| return reason;
            return err;
        };
    }

    fn closeCancelled(op: *Operation, allocator: Allocator) Error {
        const io = op.attempts.history.store.writer.io;
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        op.transaction(allocator, .{ .preserve = .released }) catch |reason| return reason;
        return error.Canceled;
    }

    fn fence(op: *const Operation, tx: *Tx) Error!void {
        const scope: owner_lock.Scope = .{ .execution = op.address.run, .flow = op.request.invocation.flow, .owner = op.request.owner };
        const consensus = op.attempts.consensus;
        if (!try scope.matches(tx) or !try consensus.vtable.guard(consensus.context, tx, op.address.run, scope.owner)) return error.FenceLost;
        if (tx.writer.client.dialect == .postgres)
            _ = try tx.execute("LOCK TABLE flows_journal_events, flows_journal_checkpoints, flows_journal_generations IN SHARE ROW EXCLUSIVE MODE", &.{}, null);
        if (try generation(tx, op.address.run) != op.request.generation) return error.GenerationChanged;
    }

    fn apply(op: *Operation, tx: *Tx, allocator: Allocator, phase: Phase, output: Allocator) Error!void {
        try op.fence(tx);
        const held = try rows.get(tx, allocator, op.address, true) orelse {
            if (phase == .replay) return;
            if (phase != .open) return error.FenceLost;
            if (op.execution == null) return error.SnapshotBoundaryRequired;
            const meta = try op.declaration(allocator);
            if (!try rows.insert(tx, op.address, try op.now(tx), try wire.encode(allocator, meta))) return error.AttemptAdmissionRejected;
            try op.announce(tx, allocator, .started);
            op.opened = .{ .ready = try op.retained(tx, output, false, null) };
            return;
        };
        var document = try attempt.cause.parseJson(allocator, held.meta, true);
        defer document.deinit();
        var meta = document.value;
        try op.validateMeta(meta);
        const crossing: ?wire.Crossing = if (meta.object.get("effectCrossing")) |value|
            std.meta.stringToEnum(wire.Crossing, wire.string(value) orelse return error.DecodeFailed) orelse return error.DecodeFailed
        else
            null;
        if (phase == .open or phase == .replay) return op.resumeAttempt(tx, allocator, output, held, &meta, crossing, phase == .open);
        if (!equal(held.state, "running") or held.finished != null) return error.AttemptConflict;
        const owner = try wire.decodeOwner(meta.object.get("admittedBy") orelse return error.FenceLost);
        if (!owner.eql(op.request.owner)) return error.FenceLost;
        if (phase == .check) return;
        const saved = try wire.decodeSnapshot(meta);
        const snapshot = if (phase == .anchor) phase.anchor.snapshot else saved orelse return error.SnapshotUnavailable;
        switch (phase) {
            .open, .replay, .check => unreachable,
            .anchor => |anchor| {
                if (crossing == .succeeded) return error.AttemptConflict;
                if (saved) |old| {
                    if (!equal(old.commit_id, snapshot.commit_id) or !optionalEqual(old.operation_id, snapshot.operation_id)) return error.AttemptConflict;
                } else try wire.setSnapshot(&meta, allocator, snapshot);
                if (!meta.object.contains("boundarySnapshot")) {
                    const raw: ?[]const u8 = switch (anchor.handle) {
                        .undefined => null,
                        .json => |value| value,
                    };
                    if (raw) |json| if (json.len > max_handle_bytes) return error.SnapshotLimitExceeded;
                    const handle = if (raw) |value| try attempt.cause.parseJson(allocator, value, true) else null;
                    defer if (handle) |parsed| parsed.deinit();
                    try wire.setHandle(&meta, allocator, if (handle) |parsed| parsed.value else null);
                    try patch(tx, allocator, op.address, meta);
                } else if (saved == null) try patch(tx, allocator, op.address, meta);
                try wire.snapshotEvent(op.attempts.history, tx, allocator, op.request.owner, op.address, snapshot);
            },
            .intended => {
                if (crossing == .succeeded or held.success != null) return error.AttemptConflict;
                try op.effect(tx, allocator, snapshot, .intended, null);
                try setCrossing(tx, allocator, op.address, &meta, .intended);
            },
            .crossed => |value| {
                if (crossing != .intended or held.success != null) return error.AttemptConflict;
                const document_value = if (value) |raw| try attempt.cause.parseJson(allocator, raw, true) else null;
                defer if (document_value) |parsed| parsed.deinit();
                try op.effect(tx, allocator, snapshot, .succeeded, if (document_value) |parsed| parsed.value else null);
                try meta.object.put(allocator, "effectCrossing", .{ .string = "succeeded" });
                try patchCrossed(tx, op.address, try wire.encode(allocator, meta), value);
            },
            .seal_crossing => {
                if (crossing != .succeeded) return error.AttemptConflict;
                try op.finish(tx, allocator, .succeeded, null, try terminalMeta(allocator, &meta));
            },
            .fail => |failure| {
                if (crossing != .intended or held.success != null) return error.AttemptConflict;
                try op.effect(tx, allocator, snapshot, .unknown, null);
                try op.finish(tx, allocator, .failed, failure, try terminalMeta(allocator, &meta));
            },
            .preserve => |disposition| {
                if (crossing != .intended or held.success != null) return error.AttemptConflict;
                if (disposition == .parked) {
                    try setCrossing(tx, allocator, op.address, &meta, .parked);
                } else try op.effect(tx, allocator, snapshot, .unknown, null);
            },
        }
    }

    fn resumeAttempt(op: *Operation, tx: *Tx, allocator: Allocator, output: Allocator, held: rows.Row, meta: *Json, crossing: ?wire.Crossing, execute: bool) Error!void {
        const saved = try wire.decodeSnapshot(meta.*);
        if (held.success) |result| (try attempt.cause.parseJson(allocator, result, false)).deinit();
        if (held.failure) |cause| (try attempt.cause.parseJson(allocator, cause, false)).deinit();
        if (equal(held.state, "running")) {
            if (held.finished != null or held.failure != null) return error.DecodeFailed;
            if (crossing == .succeeded) {
                if (saved == null) return error.SnapshotUnavailable;
                try op.finish(tx, allocator, .succeeded, null, null);
                op.opened = .{ .replayed = .{ .succeeded = try copyOptional(output, held.success) } };
                return;
            }
            if (held.success != null or (crossing != null and saved == null)) return error.DecodeFailed;
            if (!execute) return;
            const execution = op.execution orelse return error.SnapshotBoundaryRequired;
            const old_owner = try wire.decodeOwner(meta.object.get("admittedBy") orelse return error.AttemptAdmissionRejected);
            const permit = execution.permit;
            if (!try permit.quiescent(permit.context, tx, execution.request, old_owner)) return error.AttemptAdmissionRejected;
            const store_runs: runs.Store = .{
                .writer = tx.writer,
                .clock = op.attempts.clock,
                .consensus = op.attempts.consensus,
                .transitions = .none,
            };
            const heartbeat = store_runs.applyInTransaction(tx, op.address.run, .{ .heartbeat = .{ .owner = op.request.owner, .now_ms = try op.now(tx) } }) catch |err| return switch (err) {
                error.InvalidRun => error.InvalidAttempt,
                else => |specific| specific,
            };
            if (heartbeat.heartbeat != .updated) return error.FenceLost;
            try wire.setOwner(meta, allocator, op.request.owner);
            try patch(tx, allocator, op.address, meta.*);
            try op.announce(tx, allocator, .started);
            op.opened = .{ .ready = try op.retained(tx, output, true, saved) };
            return;
        }
        if (equal(held.state, "suspended")) {
            op.opened = .{ .replayed = .suspended };
            return;
        }
        if (held.finished == null) return error.DecodeFailed;
        op.opened = .{ .replayed = if (equal(held.state, "succeeded")) blk: {
            if (held.failure != null) return error.DecodeFailed;
            try op.announce(tx, allocator, .{ .finished = .succeeded });
            break :blk .{ .succeeded = try copyOptional(output, held.success) };
        } else if (equal(held.state, "failed")) blk: {
            if (held.success != null) return error.DecodeFailed;
            const cause = held.failure orelse return error.DecodeFailed;
            try op.announce(tx, allocator, .{ .finished = .failed });
            break :blk .{ .failed = try output.dupe(u8, cause) };
        } else return error.DecodeFailed };
    }

    fn declaration(op: *const Operation, allocator: Allocator) Error!Json {
        var meta = try provenance.object(allocator, &.{
            .{ "tier", .{ .string = "compensable" } }, .{ "keyed", .{ .bool = true } },
        });
        if (op.request.invocation.nondeterministic) try meta.object.put(allocator, "nondeterministic", .{ .bool = true });
        try wire.setOwner(&meta, allocator, op.request.owner);
        return meta;
    }

    fn validateMeta(op: *const Operation, meta: Json) Error!void {
        if (meta != .object) return error.DecodeFailed;
        const tier = wire.string(meta.object.get("tier")) orelse return error.DecodeFailed;
        if (!equal(tier, "compensable") or meta.object.contains("boundary") or
            meta.object.contains(attempt.boundary.preparation_member)) return error.AttemptConflict;
        if (meta.object.get("keyed")) |keyed| if (keyed != .bool or !keyed.bool) return error.DecodeFailed;
        if (meta.object.get("nondeterministic")) |flag| if (flag != .bool or !flag.bool) return error.DecodeFailed;
        if (op.request.invocation.nondeterministic != meta.object.contains("nondeterministic")) return error.AttemptConflict;
    }

    fn retained(op: *const Operation, tx: *Tx, output: Allocator, adopted: bool, saved: ?Snapshot) Error!Retained {
        var result: Retained = .{ .adopted = adopted, .saved = if (saved) |value| try copySnapshot(output, value) else null };
        var page_arena: std.heap.ArenaAllocator = .init(tx.writer.allocator);
        defer page_arena.deinit();
        var index: u53 = 1;
        while (index <= op.address.number) : (index += 1) {
            const need_previous = saved == null and index + 1 == op.address.number;
            if (result.earliest_handle != null and !need_previous) continue;
            _ = page_arena.reset(.free_all);
            const scratch = page_arena.allocator();
            var address = op.address;
            address.number = index;
            const row = try rows.get(tx, scratch, address, false) orelse continue;
            var document = try attempt.cause.parseJson(scratch, row.meta, true);
            defer document.deinit();
            try op.validateMeta(document.value);
            if (result.earliest_handle == null) if (document.value.object.get("boundarySnapshot")) |raw| {
                const handle = try wire.decodeHandle(raw, output);
                if (handle == .json and handle.json.len > max_handle_bytes) return error.SnapshotLimitExceeded;
                result.earliest_handle = handle;
            };
            if (need_previous) if (try wire.decodeSnapshot(document.value)) |old| {
                result.previous = try copySnapshot(output, old);
            };
        }
        return result;
    }

    fn announce(op: *const Operation, tx: *Tx, allocator: Allocator, phase: history.Phase) Error!void {
        try op.attempts.history.append(tx, allocator, op.request.owner, op.address, .compensable, null, phase);
    }

    fn effect(op: *const Operation, tx: *Tx, allocator: Allocator, snapshot: Snapshot, status: wire.Status, value: ?Json) Error!void {
        const request = (op.execution orelse return error.SnapshotBoundaryRequired).request;
        return wire.effectEvent(op.attempts.history, tx, allocator, op.request.owner, op.address, snapshot, request.action_kind, request.idempotency_key, status, value);
    }

    fn finish(op: *const Operation, tx: *Tx, allocator: Allocator, status: history.Final, failure: ?[]const u8, meta: ?[]const u8) Error!void {
        if (!try rows.finish(tx, op.address, status, try op.now(tx), null, failure, meta)) return error.FenceLost;
        try op.announce(tx, allocator, .{ .finished = status });
    }

    fn now(op: *const Operation, tx: *Tx) Error!i64 {
        const clock = op.attempts.clock;
        const stamp = clock.now_ms(clock.context, tx.writer.io) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |problem| return problem,
            else => return error.InvalidAttempt,
        };
        if (!run_model.validTime(stamp)) return error.InvalidAttempt;
        return stamp;
    }
};

const TransactionBody = struct {
    op: *Operation,
    allocator: Allocator,
    phase: Phase,
    refusal: ?Error = null,

    fn apply(context: ?*anyopaque, tx: *Tx) db.DatabaseError!void {
        const body: *TransactionBody = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        body.refusal = null;
        if (body.phase == .open or body.phase == .replay) body.op.opened = null;
        var scratch: std.heap.ArenaAllocator = .init(body.allocator);
        defer scratch.deinit();
        body.op.apply(tx, scratch.allocator(), body.phase, body.allocator) catch |err| switch (err) {
            error.OutOfMemory,
            error.Canceled,
            error.Busy,
            error.Constraint,
            error.DatabaseIo,
            error.Schema,
            error.UnsupportedBackend,
            error.UnknownDatabaseFailure,
            error.RollbackFailed,
            error.PublicationFailed,
            error.InvalidStatement,
            error.InvalidTransaction,
            => |specific| return specific,
            else => |refusal| {
                body.refusal = refusal;
                return error.InvalidStatement;
            },
        };
    }
};

const Admission = union(enum) { succeeded: ?[]const u8, failed: []const u8, preserved: attempt.Disposition };

fn runBody(body: Body, allocator: Allocator, io: Io, request: Request, redispatch: bool) Error!attempt.Settlement {
    try io.checkCancel();
    return body.run(body.context, allocator, io, request, redispatch);
}

fn admitResult(allocator: Allocator, result: attempt.Settlement) Error!Admission {
    switch (result) {
        .succeeded => |value| {
            if (value) |raw| (try attempt.cause.parseJson(allocator, raw, true)).deinit();
            return .{ .succeeded = try copyOptional(allocator, value) };
        },
        .failed => |raw| {
            var decoded = try attempt.cause.Owned.parse(allocator, raw, .submission);
            defer decoded.deinit();
            if (decoded.interruptsOnly()) return error.InvalidAttempt;
            return .{ .failed = try allocator.dupe(u8, raw) };
        },
        .interrupted => |value| {
            var decoded = try attempt.cause.Owned.parse(allocator, value.cause_json, .submission);
            defer decoded.deinit();
            if (!decoded.interruptsOnly()) return error.InvalidAttempt;
            return if (value.disposition == .cancelled) .{ .failed = try allocator.dupe(u8, value.cause_json) } else .{ .preserved = value.disposition };
        },
    }
}

fn terminalMeta(allocator: Allocator, meta: *Json) Error![]const u8 {
    _ = meta.object.orderedRemove("effectCrossing");
    _ = meta.object.orderedRemove("admittedBy");
    return wire.encode(allocator, meta.*);
}

fn setCrossing(tx: *Tx, allocator: Allocator, address: history.Address, meta: *Json, crossing: wire.Crossing) Error!void {
    try meta.object.put(allocator, "effectCrossing", .{ .string = @tagName(crossing) });
    return patch(tx, allocator, address, meta.*);
}

fn patch(tx: *Tx, allocator: Allocator, address: history.Address, meta: Json) Error!void {
    if (!try rows.patchMeta(tx, address, try wire.encode(allocator, meta))) return error.FenceLost;
}

fn patchCrossed(tx: *Tx, address: history.Address, meta: []const u8, value: ?[]const u8) Error!void {
    const sql = switch (tx.writer.client.dialect) {
        .sqlite => "UPDATE flows_attempts SET meta_json=?4,outcome_json=?5 WHERE run_id=?1 AND step_key_digest=?2 AND attempt=?3 AND state='running' AND outcome_json IS NULL",
        .postgres => "UPDATE flows_attempts SET meta_json=$4,outcome_json=$5 WHERE run_id=$1 AND step_key_digest=$2 AND attempt=$3 AND state='running' AND outcome_json IS NULL",
    };
    if (try tx.execute(sql, &.{
        .{ .text = address.run },                         .{ .text = &address.digest }, .{ .integer = address.number }, .{ .text = meta },
        if (value) |bytes| .{ .text = bytes } else .null,
    }, null) != 1) return error.FenceLost;
}

fn attemptAddress(attempts: attempt.Store, request: ReplayRequest) Error!history.Address {
    if (attempts.history.store.writer.client.read_only) return error.InvalidTransaction;
    const invocation = request.invocation;
    if (invocation.tier != .compensable or invocation.cache_key != null or invocation.number == 0 or
        !run_model.identifier(invocation.run) or journal.isCompanionRunId(invocation.run) or
        !owner_lock.validAddressPart(invocation.flow, 16 * 1024) or !run_model.validOwner(request.owner)) return error.InvalidAttempt;
    if (invocation.number > max_retry_attempts) return error.SnapshotLimitExceeded;
    const key = invocation.key.encode() catch return error.InvalidAttempt;
    return .{ .run = invocation.run, .digest = try attempts.history.services.digest.digest(&key), .number = invocation.number };
}

fn copySnapshot(allocator: Allocator, value: Snapshot) Allocator.Error!Snapshot {
    const commit = try allocator.dupe(u8, value.commit_id);
    errdefer allocator.free(commit);
    return .{ .commit_id = commit, .operation_id = try copyOptional(allocator, value.operation_id) };
}

fn copyOptional(allocator: Allocator, value: ?[]const u8) Allocator.Error!?[]const u8 {
    return if (value) |bytes| try allocator.dupe(u8, bytes) else null;
}

fn equal(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}

fn optionalEqual(left: ?[]const u8, right: ?[]const u8) bool {
    return if (left) |bytes| if (right) |other| equal(bytes, other) else false else right == null;
}
