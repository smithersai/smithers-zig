//! Durable confirmation of an exact parked Markdown cell.
const std = @import("std");
const approval = @import("plan_approval.zig");
const authority = @import("approval_authority.zig");
const claimed = @import("../claimed_runtime.zig");
const crypto = @import("../crypto.zig");
const database = @import("../database.zig");
const deferred = @import("../durable_deferred.zig");
const engine = @import("../engine.zig");
const engine_store = @import("../engine_store_sql.zig");
const json = @import("../rpc/json.zig");
const resume_run = @import("resume.zig");
const runs = @import("../run_store.zig");
const protocol = @import("protocol.zig");
const sql = @import("mutation_sql.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const SqlError = database.DatabaseError;
const prefix = "WaitFor/cell-approval#";
const label = "cell-approval";
const question = "Continue this Markdown run?";

pub const Address = struct {
    flow: []const u8,
    target: authority.NodeTarget,
};

pub const Targeting = struct {
    digest: crypto.Digest,

    pub fn address(host: Targeting, arena: Allocator, token: []const u8) authority.Error!?Address {
        var parsed = deferred.TokenParsed.parse(arena, token) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => null,
        };
        defer parsed.deinit();
        const value = parsed.address;
        if (!std.mem.startsWith(u8, value.deferred_name, prefix)) return null;
        const suffix = value.deferred_name[prefix.len..];
        if (suffix.len == 0 or suffix[0] == '0') return null;
        for (suffix) |digit| if (!std.ascii.isDigit(digit)) return null;
        const revision = std.fmt.parseInt(u64, suffix, 10) catch return null;
        if (revision > protocol.max_safe_integer) return null;
        const fingerprint = host.digest.digest(token) catch return error.PersistenceError;
        return .{
            .flow = try arena.dupe(u8, value.flow_name),
            .target = .{
                .run_id = try arena.dupe(u8, value.execution_id),
                .request_id = try arena.dupe(u8, value.deferred_name["WaitFor/".len..]),
                .digest = try arena.dupe(u8, &fingerprint),
                .envelope = protocol.objectFrom(arena, .{
                    .capabilities = [_][]const u8{},
                    .flows = [_][]const u8{},
                    .budget = json.Json{ .object = .empty },
                }) catch |err| return fail(err),
            },
        };
    }

    pub fn matches(context: ?*anyopaque, arena: Allocator, io: Io, wait: runs.Waiting, target: authority.NodeTarget) authority.Error!bool {
        const host: *const Targeting = @ptrCast(@alignCast(context orelse return error.PersistenceError));
        try io.checkCancel();
        if (!same(wait.reason, "approval") or !same(wait.request orelse return false, label)) return false;
        const expected = (try host.address(arena, wait.token orelse return false)) orelse return false;
        return same(expected.target.run_id, target.run_id) and same(expected.target.request_id, target.request_id) and same(expected.target.digest, target.digest);
    }
};

pub const Driver = struct {
    approvals: *const approval.SqliteService,
    targeting: Targeting,
    runtime: claimed.ClaimedRuntime,
    claim: claimed.Claim,

    pub fn maintain(driver: *const Driver, allocator: Allocator, io: Io, id: []const u8, sequence: ?u64) authority.Error!bool {
        try io.checkCancel();
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        var operation: Operation = .{ .driver = driver, .arena = arena.allocator(), .io = io, .id = id, .sequence = sequence };
        driver.approvals.history.writer.write(.{ .context = &operation, .run = Operation.maintain }) catch |err| return fail(err);
        return operation.resumed;
    }

    pub fn executor(driver: *Driver) resume_run.Executor {
        return .{ .context = driver, .take = take };
    }

    fn take(context: ?*anyopaque, allocator: Allocator, io: Io, id: []const u8, sequence: u64) (resume_run.Error || error{PersistenceError})!resume_run.Uptake {
        const driver: *const Driver = @ptrCast(@alignCast(context orelse return error.PersistenceError));
        const resumed = driver.maintain(allocator, io, id, sequence) catch |err| switch (err) {
            error.Unauthorized, error.PersistenceError => return error.PersistenceError,
            else => |host| return host,
        };
        return if (resumed) .resuming else .unknown;
    }
};

const Operation = struct {
    driver: *const Driver,
    arena: Allocator,
    io: Io,
    id: []const u8,
    sequence: ?u64,
    resumed: bool = false,

    fn maintain(context: ?*anyopaque, tx: *database.Transaction) SqlError!void {
        const op: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        op.resumed = false;
        const service = op.driver.approvals;
        const node = service.node orelse return error.InvalidTransaction;
        var saved = (try sql.runInTransaction(tx, op.arena, op.io, op.driver.runtime.run_store, op.id)) orelse return;
        defer saved.deinit();
        const row = saved.row();
        if (row.snapshot.status != .suspended or row.controlPaused or row.rewindAuditId != null or row.cancelRequestedAtMs != null) return;
        const wait = row.waiting orelse return;
        if (!same(wait.reason, "approval") or !same(wait.request orelse return, label)) return;
        const token = wait.token orelse return;
        const picked = (op.driver.targeting.address(op.arena, token) catch |err| return sql.sqlError(err)) orelse return;
        const launch = row.launch orelse return;
        const review = launch.review orelse return;
        const recorded = review.executionDigest orelse return;
        if (!same(picked.target.run_id, op.id) or !same(try sql.flowName(op.arena, row), picked.flow)) return error.Schema;
        const pin = node.pins.current(node.pins.context, op.arena, op.io, picked.flow) catch |err| return sql.sqlError(err);
        if (!same(pin orelse return, recorded)) return;

        const registered = try service.registerNodeRequest(tx, op.arena, op.io, picked.target, question);
        switch (registered) {
            .pending => return,
            .resolved => {},
            .fail => return error.Constraint,
        }
        const decision = (try service.nodeDecision(tx, op.arena, picked.target)) orelse return error.Schema;
        var requested: Sequence = .{};
        _ = try tx.execute("SELECT requested_seq FROM control_run_resumes WHERE run_id=?1", &.{.{ .text = op.id }}, .{
            .context = &requested,
            .row = Sequence.read,
        });
        const sequence = requested.value orelse return;
        if (op.sequence) |exact| if (exact != sequence) return;
        const backing: engine_store.TransactionStore = .{ .transaction = tx };
        var native = op.driver.runtime;
        native.run_store.allocator = op.arena;
        native.run_store.io = op.io;
        native.run_store.backend = backing.service();
        native.observer = .{ .context = null, .transition = duringAdmission };
        native.wake(op.id, token, .{ .bool = decision == .approved }, op.driver.claim) catch |err| return sql.sqlError(err);
        if (!try resume_run.Inbox.clearInTransaction(tx, op.id, sequence)) return error.Constraint;
        op.resumed = true;
    }
};

const Sequence = struct {
    value: ?u64 = null,

    fn read(context: ?*anyopaque, fields: []const database.Field) SqlError!void {
        const requested: *Sequence = @ptrCast(@alignCast(context orelse return error.Schema));
        if (requested.value != null or fields.len != 1 or fields[0].value != .integer) return error.Schema;
        const value = fields[0].value.integer;
        if (value <= 0 or value > protocol.max_safe_integer) return error.Schema;
        requested.value = @intCast(value);
    }
};

pub fn verifiesDecision(service: *const approval.SqliteService, targeting: Targeting, arena: Allocator, io: Io, id: []const u8, token: []const u8, accepted: bool) authority.Error!bool {
    try io.checkCancel();
    const selected = (try targeting.address(arena, token)) orelse return false;
    if (!same(id, selected.target.run_id)) return false;
    var proof: Witness = .{ .approval = service, .arena = arena, .target = selected.target, .approved = accepted };
    service.history.writer.write(.{ .context = &proof, .run = Witness.check }) catch |err| return fail(err);
    return proof.verified;
}

const Witness = struct {
    approval: *const approval.SqliteService,
    arena: Allocator,
    target: authority.NodeTarget,
    approved: bool,
    verified: bool = false,

    fn check(context: ?*anyopaque, tx: *database.Transaction) SqlError!void {
        const proof: *Witness = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        proof.verified = false;
        const decision = (try proof.approval.nodeDecision(tx, proof.arena, proof.target)) orelse return;
        proof.verified = (decision == .approved) == proof.approved;
    }
};

fn same(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

fn duringAdmission(_: ?*anyopaque, _: []const u8, _: u64, _: engine.Status, _: usize) void {}

fn fail(err: anyerror) authority.Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => error.PersistenceError,
    };
}
