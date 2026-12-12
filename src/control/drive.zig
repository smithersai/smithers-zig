//! Drives a native run from its immutable reviewed graph and authorization.
const std = @import("std");
const claimed = @import("../claimed_runtime.zig");
const database = @import("../database.zig");
const engine = @import("../engine.zig");
const json = @import("../rpc/json.zig");
const runs = @import("../run_store.zig");
const launch = @import("launch.zig");
const plans = @import("plan_list.zig");
const protocol = @import("protocol.zig");
const resume_run = @import("resume.zig");
const sql = @import("mutation_sql.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Error = Allocator.Error || Io.Cancelable;
pub const Result = union(enum) { status: engine.Status, fail: protocol.ControlError };
const archive = "SELECT card_json, decoded_input_json, decision FROM control_plans WHERE plan_id=?1";

pub const Driver = struct {
    review_store: *database.DurableWriter,
    runtime: claimed.ClaimedRuntime,
    pins: resume_run.Pins,

    /// Runs at most one archived graph step under the host's ownership evidence.
    /// No external work runs while a database write permit is held.
    /// Failure details borrow the caller's output arena.
    pub fn advance(driver: Driver, allocator: Allocator, output: Allocator, io: Io, id: []const u8, claim: claimed.Claim) Error!Result {
        try io.checkCancel();
        var runtime = driver.runtime;
        runtime.run_store.allocator = allocator;
        runtime.run_store.io = io;
        var run = runtime.run_store.get(id) catch |err| switch (err) {
            error.NotFoundRow => return .{ .fail = .{ .RunNotFound = id } },
            else => return failed(err, id),
        };
        defer run.deinit();
        const row = run.row();
        switch (row.snapshot.status) {
            .completed => return .{ .status = .completed },
            .failed => return .{ .status = .failed },
            .cancelled => return .{ .status = .cancelled },
            else => {},
        }
        const launched = row.launch orelse return .{ .fail = .{ .ClaimLost = id } };
        const pinned = launched.review orelse return .{ .fail = .{ .ClaimLost = id } };
        if (row.cancelRequestedAtMs != null) {
            return .{ .status = runtime.cancel(id, claim) catch |err| return failed(err, id) };
        }
        if (row.controlPaused) return .{ .status = .suspended };
        if (row.rewindAuditId != null) return .{ .fail = .{ .ClaimLost = id } };
        if (driver.review_store.client.dialect != .sqlite) return .{ .fail = .{ .Unavailable = "native run driver" } };

        var work: std.heap.ArenaAllocator = .init(allocator);
        defer work.deinit();
        const arena = work.allocator();
        var selected: Archive = .{ .arena = arena };
        driver.review_store.query(archive, &.{.{ .text = pinned.planId }}, .{
            .context = &selected,
            .row = Archive.read,
        }) catch |err| return failed(err, id);
        const saved = selected.values orelse return .{ .fail = .{ .PlanNotFound = try output.dupe(u8, pinned.planId) } };
        if (!std.mem.eql(u8, saved[2], "approved")) return .{ .fail = .{ .LaunchFailed = id } };
        const review = selected.decode(pinned, saved) catch |err| return failed(err, id);
        const actual = sql.flowName(arena, row) catch |err| return failed(err, id);
        if (!std.mem.eql(u8, actual, review.flow)) return .{ .fail = .{ .LaunchFailed = id } };
        var graph = launch.verifiedPlan(arena, runtime.run_store.digest, review) catch |err| return failed(err, id);
        defer graph.deinit();
        var ceiling = launch.enforceEnvelope(arena, review.envelope, runtime.authority) catch |err| return failed(err, id);
        defer ceiling.deinit();
        runtime.authority = &ceiling;

        const recorded = review.execution_digest orelse return .{ .fail = .{ .ClaimLost = id } };
        const current = driver.pins.current(driver.pins.context, arena, io, review.flow) catch |err| return failed(err, id);
        if (current == null or !std.mem.eql(u8, current.?, recorded)) {
            return .{ .fail = .{ .CodeDrift = .{
                .runId = id,
                .flowId = try output.dupe(u8, review.flow),
                .recorded = try output.dupe(u8, recorded),
                .current = if (current) |value| try output.dupe(u8, value) else null,
            } } };
        }
        return .{ .status = runtime.advance(id, graph, claim) catch |err| return failed(err, id) };
    }
};

const Archive = struct {
    arena: Allocator,
    values: ?[3][]const u8 = null,

    fn read(context: ?*anyopaque, fields: []const database.Field) database.DatabaseError!void {
        const state: *Archive = @ptrCast(@alignCast(context orelse return error.Schema));
        if (fields.len != 3 or state.values != null) return error.Schema;
        var result: [3][]const u8 = undefined;
        for (fields, &result) |field, *out| {
            if (field.value != .text or field.value.text.len > sql.max_bytes) return error.Schema;
            out.* = try state.arena.dupe(u8, field.value.text);
        }
        state.values = result;
    }

    fn decode(state: Archive, pinned: runs.LaunchReview, values: [3][]const u8) database.DatabaseError!launch.Review {
        const arena = state.arena;
        const card = plans.cardProjection(arena, try sql.decode(arena, values[0]), pinned.planId) catch |err| return sql.sqlError(err);
        const digest = json.field(card, "digest") catch return error.Schema;
        const code = json.optional(card, "executionDigest") catch return error.Schema;
        if (!std.mem.eql(u8, digest, pinned.planDigest)) return error.Schema;
        if (pinned.executionDigest) |expected| {
            if (!std.mem.eql(u8, expected, code orelse return error.Schema)) return error.Schema;
        } else if (code != null) return error.Schema;
        return .{
            .plan_id = pinned.planId,
            .flow = json.field(card, "flowId") catch return error.Schema,
            .digest = digest,
            .deploy_class = (card.get("deployClass") orelse return error.Schema).bool,
            .execution_digest = code,
            .envelope = card.get("envelope") orelse return error.Schema,
            .payload = try sql.decode(arena, values[1]),
            .compiled = card.get("plan"),
        };
    }
};

fn failed(err: anyerror, id: []const u8) Error!Result {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.NotFoundRow, error.FlowExecutionNotFound => .{ .fail = .{ .RunNotFound = id } },
        error.Busy, error.EvidenceRequired, error.FenceLost, error.Quarantined, error.RevisionConflict => .{ .fail = .{ .ClaimLost = id } },
        error.LaunchFailed, error.ExecutionIdentityConflict, error.CapabilityOutsideGrant => .{ .fail = .{ .LaunchFailed = id } },
        else => .{ .fail = .{ .PersistenceError = "drive the approved run" } },
    };
}
