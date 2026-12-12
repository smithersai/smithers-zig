//! Delivery to a concrete root wait in the same SQLite transaction as its inbox.
const std = @import("std");
const authority = @import("approval_authority.zig");
const canonical = @import("../canonical.zig");
const claimed = @import("../claimed_runtime.zig");
const database = @import("../database.zig");
const deferred = @import("../durable_deferred.zig");
const engine = @import("../engine.zig");
const engine_store = @import("../engine_store_sql.zig");
const json = @import("../rpc/json.zig");
const offset = @import("offset.zig");
const protocol = @import("protocol.zig");
const runs = @import("../run_store.zig");
const signal = @import("signal.zig");
const sql = @import("mutation_sql.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const SqlError = database.DatabaseError;

pub const Outcome = signal.DeliveryOutcome;
pub const Error = signal.DeliveryError;

pub const Observation = union(enum) { outcome: Outcome, failed };
pub const Observer = struct {
    context: ?*anyopaque,
    record: *const fn (?*anyopaque, u64, Observation) void,
};
pub const Sweep = struct { after: u64 = 0, observed: usize = 0 };
pub const WaitGuard = struct {
    context: ?*anyopaque,
    /// Applies host-specific limits before committing a wake and delivery.
    check: *const fn (?*anyopaque, Allocator, Io, *const runs.RunRow, signal.Signal) Error!Admission,

    pub const Admission = enum { accepted, pending, refused };
};

pub const Driver = struct {
    writer: *database.DurableWriter,
    runtime: claimed.ClaimedRuntime,
    approval: ?authority.Service = null,
    waits: ?WaitGuard = null,

    /// Visits a bounded page and wraps when it reaches the end. Retrying the
    /// next page gives newer commands a chance even while an older wait is open.
    pub fn sweep(driver: Driver, allocator: Allocator, io: Io, claim: claimed.Claim, after: u64, limit: usize, observer: Observer) Error!Sweep {
        try io.checkCancel();
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        const inbox: signal.Inbox = .{ .writer = driver.writer };
        var page = inbox.pendingKeys(arena, after, limit) catch |err| return driverError(err);
        if (page.len == 0 and after != 0)
            page = inbox.pendingKeys(arena, 0, limit) catch |err| return driverError(err);
        for (page) |key| {
            const outcome = driver.deliver(allocator, io, key.id, claim) catch |err| switch (err) {
                error.Canceled, error.OutOfMemory => |host| return host,
                error.SignalDeliveryFailed => {
                    observer.record(observer.context, key.sequence, .failed);
                    continue;
                },
            };
            observer.record(observer.context, key.sequence, .{ .outcome = outcome });
        }
        return if (page.len == 0) .{} else .{ .after = page[page.len - 1].sequence, .observed = page.len };
    }

    /// The driving host supplies its current claim identity and evidence.
    /// No action body runs inside the transaction.
    pub fn deliver(driver: Driver, allocator: Allocator, io: Io, id: []const u8, claim: claimed.Claim) Error!Outcome {
        try io.checkCancel();
        const writer = driver.writer;
        if (writer.client.dialect != .sqlite or writer.client.read_only) return error.SignalDeliveryFailed;
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        var op: Operation = .{ .driver = driver, .arena = scratch.allocator(), .io = io, .id = id, .claim = claim };
        writer.write(.{ .context = &op, .run = Operation.run }) catch |err| switch (err) {
            error.Canceled, error.OutOfMemory => |host| return host,
            error.Constraint => if (op.retry) return .pending else return error.SignalDeliveryFailed,
            else => return error.SignalDeliveryFailed,
        };
        return op.outcome orelse error.SignalDeliveryFailed;
    }
};

pub const Binding = struct {
    driver: Driver,
    claim: claimed.Claim,

    pub fn service(binding: *const Binding) signal.Delivery {
        return .{ .context = binding, .deliver = deliver };
    }

    fn deliver(context: *const anyopaque, allocator: Allocator, io: Io, id: []const u8) Error!Outcome {
        const binding: *const Binding = @ptrCast(@alignCast(context));
        return binding.driver.deliver(allocator, io, id, binding.claim);
    }
};

/// Proves that the supplied value came from the command durably bound to the
/// exact event wait. A wake from another runtime path cannot supply this proof.
pub fn verifiesDelivery(writer: *database.DurableWriter, arena: Allocator, io: Io, run_id: []const u8, token: []const u8, expected: signal.Signal) Error!bool {
    try io.checkCancel();
    if (writer.client.dialect != .sqlite) return error.SignalDeliveryFailed;
    var result: DeliveryPayload = .{ .arena = arena };
    writer.query(
        "SELECT payload_json FROM control_signal_commands WHERE wait_token=?1 AND run_id=?2 AND state='delivered'",
        &.{ .{ .text = token }, .{ .text = run_id } },
        .{ .context = &result, .row = DeliveryPayload.read },
    ) catch |err| return driverError(err);
    const saved = result.bytes orelse return false;
    const received = sql.decode(arena, saved) catch |err| return driverError(err);
    const fields = json.object(received) catch return error.SignalDeliveryFailed;
    const name = json.field(fields, "name") catch return error.SignalDeliveryFailed;
    if (!std.mem.eql(u8, expected.name, name)) return false;
    const value = json.require(fields, "payload") catch return error.SignalDeliveryFailed;
    const actual = canonical.serialize(arena, value) catch |err| return driverError(sql.sqlError(err));
    const wanted = canonical.serialize(arena, expected.payload) catch |err| return driverError(sql.sqlError(err));
    return std.mem.eql(u8, actual, wanted);
}

const DeliveryPayload = struct {
    arena: Allocator,
    bytes: ?[]const u8 = null,

    fn read(context: ?*anyopaque, fields: []const database.Field) SqlError!void {
        const result: *DeliveryPayload = @ptrCast(@alignCast(context orelse return error.Schema));
        if (result.bytes != null or fields.len != 1 or fields[0].value != .text or fields[0].value.text.len > sql.max_bytes)
            return error.Schema;
        result.bytes = try result.arena.dupe(u8, fields[0].value.text);
    }
};

const Operation = struct {
    driver: Driver,
    arena: Allocator,
    io: Io,
    id: []const u8,
    claim: claimed.Claim,
    retry: bool = false,
    outcome: ?Outcome = null,

    fn run(context: ?*anyopaque, tx: *database.Transaction) SqlError!void {
        const op: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        op.retry = false;
        op.outcome = null;
        const command = switch (try signal.pickCommand(tx, op.arena, op.id)) {
            .missing => {
                op.outcome = .missing;
                return;
            },
            .malformed => {
                const changed = try signal.settleWait(tx, op.id, .no_match);
                op.outcome = if (changed) .malformed else .missing;
                return;
            },
            .command => |value| value,
        };
        switch (command.state) {
            .pending => {},
            .delivered => {
                op.outcome = .delivered;
                return;
            },
            .terminal => {
                op.outcome = .terminal;
                return;
            },
            .rejected => {
                op.outcome = if (command.rejection != null) .unauthorized else .no_match;
                return;
            },
        }
        if (refusedNotification(command.signal)) {
            try op.finish(tx, .unauthorized);
            return;
        }
        const backing: engine_store.TransactionStore = .{ .transaction = tx };
        var runtime = op.driver.runtime;
        runtime.run_store.allocator = op.arena;
        runtime.run_store.io = op.io;
        runtime.run_store.backend = backing.service();
        runtime.observer = .{ .context = null, .transition = duringDelivery };
        var current = runtime.run_store.get(command.run_id) catch |err| switch (err) {
            error.NotFoundRow => {
                op.outcome = .pending;
                return;
            },
            else => return sql.sqlError(err),
        };
        defer current.deinit();
        const row = current.row();
        if (runs.terminal(row.snapshot.status)) {
            try op.finish(tx, .terminal);
            return;
        }
        if (row.cancelRequestedAtMs != null or row.rewindAuditId != null or row.snapshot.status != .suspended) {
            op.outcome = .pending;
            return;
        }
        if (op.driver.waits) |guard| switch (guard.check(guard.context, op.arena, op.io, row, command.signal) catch |err| return sql.sqlError(err)) {
            .accepted => {},
            .pending => {
                op.outcome = .pending;
                return;
            },
            .refused => {
                try op.finish(tx, .no_match);
                return;
            },
        };
        try op.complete(tx, command, row.waiting, runtime);
    }

    fn complete(op: *Operation, tx: *database.Transaction, command: signal.Command, waiting: ?runs.Waiting, runtime: claimed.ClaimedRuntime) SqlError!void {
        const parked = waiting orelse {
            op.outcome = .pending;
            return;
        };
        const token = parked.token orelse {
            op.outcome = .pending;
            return;
        };
        const is_human = std.mem.eql(u8, parked.reason, "approval");
        if ((!is_human and !std.mem.eql(u8, parked.reason, "event")) or
            (command.token != null and !std.mem.eql(u8, command.token.?, token)))
        {
            try op.finish(tx, .no_match);
            return;
        }

        var address = deferred.TokenParsed.parse(op.arena, token) catch |err| return sql.sqlError(err);
        defer address.deinit();
        if (!std.mem.eql(u8, address.address.execution_id, command.run_id) or
            !namesWait(address.address.deferred_name, command.signal.name))
        {
            try op.finish(tx, .no_match);
            return;
        }
        var execution = runtime.poll(command.run_id) catch |err| return sql.sqlError(err);
        defer execution.deinit();
        if (!std.mem.eql(u8, address.address.flow_name, execution.state.flowName)) return error.Schema;
        if (is_human and !try op.approves(command, token, execution.state.flowName)) {
            try op.finish(tx, .unauthorized);
            return;
        }
        const bound = (try signal.bindWait(tx, op.arena, command.id, token)) orelse {
            try op.finish(tx, .no_match);
            return;
        };
        if (!std.mem.eql(u8, bound, token)) return error.Schema;
        runtime.wake(command.run_id, token, command.signal.payload, op.claim) catch |err| switch (err) {
            error.FenceLost, error.Busy, error.EvidenceRequired, error.Quarantined, error.StaleWait, error.CancellationRequested => {
                op.retry = true;
                return error.Constraint;
            },
            else => return sql.sqlError(err),
        };
        try op.finish(tx, .{ .delivered = token });
    }

    fn approves(op: *const Operation, command: signal.Command, token: []const u8, flow: []const u8) SqlError!bool {
        const policy = op.driver.approval orelse return false;
        const principal = command.principal orelse return false;
        var lookup: Flow = .{ .name = flow };
        const body = protocol.objectFrom(op.arena, .{
            .capabilities = [_][]const u8{},
            .flows = [_][]const u8{},
            .budget = @as(json.Json, .{ .object = .empty }),
        }) catch |err| return sql.sqlError(err);
        policy.authorize(policy.context, op.arena, op.io, .{
            .principal = principal,
            .target = .{ .Node = .{ .run_id = command.run_id, .request_id = command.signal.name, .digest = token, .envelope = body } },
            .decision = .approved,
            .scope = .once,
        }, .{ .context = &lookup, .flow = Flow.find }) catch |err| switch (err) {
            error.Unauthorized => return false,
            else => return sql.sqlError(err),
        };
        return true;
    }

    fn finish(op: *Operation, tx: *database.Transaction, change: signal.Inbox.Settlement) SqlError!void {
        if (!try signal.settleWait(tx, op.id, change)) return error.Constraint;
        op.outcome = switch (change) {
            .delivered => .delivered,
            .no_match => .no_match,
            .unauthorized => .unauthorized,
            .terminal => .terminal,
        };
    }
};

const Flow = struct {
    name: []const u8,

    fn find(context: ?*anyopaque, _: Allocator, io: Io) authority.Error!?[]const u8 {
        try io.checkCancel();
        const lookup: *const Flow = @ptrCast(@alignCast(context orelse return error.PersistenceError));
        return lookup.name;
    }
};

fn refusedNotification(request: signal.Signal) bool {
    if (std.mem.eql(u8, request.name, "outside_change") or std.mem.eql(u8, request.name, "bring_in")) return true;
    if (request.payload != .object) return false;
    const kind = json.field(request.payload.object, "kind") catch return false;
    return std.mem.eql(u8, kind, "outside_change");
}

fn namesWait(name: []const u8, target: []const u8) bool {
    if (!std.mem.startsWith(u8, name, "WaitFor/")) return false;
    const point = name["WaitFor/".len..];
    if (std.mem.eql(u8, point, target)) return true;
    if (!std.mem.startsWith(u8, point, target) or point.len <= target.len + 1 or point[target.len] != '#') return false;
    const attempt: offset.Request = .{ .cursor = point[target.len + 1 ..] };
    const n = attempt.start() catch return false;
    return n != 0;
}

fn duringDelivery(_: ?*anyopaque, _: []const u8, _: u64, _: engine.Status, _: usize) void {}

fn driverError(err: SqlError) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => error.SignalDeliveryFailed,
    };
}
