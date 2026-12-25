//! Authority-scoped, cursor-ordered projections of native durable runs.
const std = @import("std");
const protocol = @import("protocol.zig");
const run_store = @import("../run_store.zig");

const Allocator = std.mem.Allocator;
pub const CatalogError = Allocator.Error || std.Io.Cancelable || error{PersistenceFailed};

pub const Entry = struct {
    key: protocol.Key,
    launched_by: ?protocol.Actor = null,
    parent_run_id: ?[]const u8 = null,
    lineage_id: ?[]const u8 = null,
    trigger_id: ?[]const u8 = null,
};
pub const Query = struct {
    after: ?protocol.Key,
    order: ?protocol.Order,
    launcher: ?protocol.Launcher,
    since: ?f64,
    until: ?f64,
    limit: usize,
};
pub const Page = struct { entries: []const Entry, has_more: bool };

/// A trusted index of durable run identities and control launch metadata. It
/// returns strictly ordered keys after the supplied cursor. Results are owned
/// by the supplied scratch arena and remain valid until that arena ends.
pub const Catalog = struct {
    context: *const anyopaque,
    find: *const fn (*const anyopaque, Allocator, std.Io, []const u8, ?protocol.Launcher) CatalogError!?Entry,
    scan: *const fn (*const anyopaque, Allocator, std.Io, Query) CatalogError!Page,
};

pub const Result = union(enum) { ok: protocol.ListResponse, fail: protocol.ControlError };

/// Presentation-only liveness evidence. The durable run record stays untouched.
pub const ExecutorObserver = struct {
    local: ?struct {
        claimant: run_store.OwnerId,
        liveness: run_store.ownership.LivenessCheck,
    } = null,
};

pub const ReadService = struct {
    store: run_store.RunStore,
    catalog: Catalog,
    executor_observer: ?ExecutorObserver = null,

    /// Returned summary text and cursors borrow the caller's result arena.
    pub fn list(service: ReadService, arena: Allocator, io: std.Io, access: protocol.Access, request: protocol.List) (Allocator.Error || std.Io.Cancelable)!Result {
        if (request.limit == 0 or request.limit > protocol.max_limit)
            return failure(.{ .InvalidInput = "limit: expected a page size from 1 to 500" });
        const filters = request.filters;
        const actor = access.principal.actor;
        const launcher: ?protocol.Launcher = if (access.sees_all_runs)
            if (filters.principalId) |id| .{ .id = id } else null
        else launch: {
            if (filters.principalId) |id| {
                if (!std.mem.eql(u8, id, actor.id)) return empty();
            }
            break :launch .{ .id = actor.id, .kind = actor.kind };
        };
        const fingerprint = request.fingerprint(arena, launcher) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return failure(.{ .InvalidInput = "filters: expected JSON run filters" }),
        };
        defer arena.free(fingerprint);
        var cursor = if (request.cursor) |input| protocol.Cursor.decode(arena, input) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return failure(.{ .InvalidInput = "cursor: expected a run listing cursor" }),
        } else null;
        defer if (cursor) |*parsed| parsed.deinit();
        if (cursor) |parsed| {
            if (!std.mem.eql(u8, fingerprint, parsed.value.filters))
                return failure(.{ .InvalidInput = "cursor: belongs to different run filters" });
        }

        if (filters.runId) |id| {
            var exact: std.heap.ArenaAllocator = .init(arena);
            defer exact.deinit();
            const entry = (service.catalog.find(service.catalog.context, exact.allocator(), io, id, launcher) catch |err| switch (err) {
                error.PersistenceFailed => return persistence("getRun"),
                else => |host| return host,
            }) orelse return empty();
            if (!entry.key.valid() or !std.mem.eql(u8, id, entry.key.runId)) return persistence("getRun");
            const summary = (service.observe(arena, entry, launcher, filters) catch |err| switch (err) {
                error.PersistenceFailed => return persistence("getRun"),
                else => |host| return host,
            }) orelse return empty();
            return .{ .ok = .{ .items = try arena.dupe(protocol.Summary, &.{summary}) } };
        }

        var after: ?protocol.Key = if (cursor) |parsed| parsed.value.key() else null;
        var after_id: ?[]u8 = null;
        defer if (after_id) |id| arena.free(id);
        var matches: std.ArrayList(protocol.Summary) = .empty;
        errdefer matches.deinit(arena);
        // Later scans only follow rejected rows. Widen them so a selective
        // filter does not repeat the catalog scan for every few candidates.
        var batch_limit = request.limit;
        while (true) : (batch_limit = protocol.max_limit) {
            try io.checkCancel();
            var batch: std.heap.ArenaAllocator = .init(service.store.allocator);
            defer batch.deinit();
            const result = service.catalog.scan(service.catalog.context, batch.allocator(), io, .{
                .after = after,
                .order = request.order,
                .launcher = launcher,
                .since = filters.since,
                .until = filters.until,
                .limit = batch_limit,
            }) catch |err| switch (err) {
                error.PersistenceFailed => return persistence("queryRuns"),
                else => |host| return host,
            };
            if (result.entries.len > batch_limit or (result.entries.len == 0 and result.has_more)) return persistence("queryRuns");
            var previous = after;
            for (result.entries, 1..) |entry, consumed| {
                if (!entry.key.valid()) return persistence("queryRuns");
                if (previous) |key| {
                    if (key.compare(entry.key, request.order) != .lt) return persistence("queryRuns");
                }
                previous = entry.key;
                const summary = service.observe(arena, entry, launcher, filters) catch |err| switch (err) {
                    error.PersistenceFailed => return persistence("queryRuns"),
                    else => |host| return host,
                };
                try matches.append(arena, summary orelse continue);
                if (matches.items.len < request.limit) continue;
                const more = consumed < result.entries.len or result.has_more;
                return .{ .ok = .{
                    .nextCursor = if (more) try protocol.Cursor.encode(arena, entry.key, fingerprint) else null,
                    .items = try matches.toOwnedSlice(arena),
                } };
            }
            if (!result.has_more) return .{ .ok = .{ .items = try matches.toOwnedSlice(arena) } };
            const last = previous orelse return persistence("queryRuns");
            const saved = try arena.dupe(u8, last.runId);
            if (after_id) |id| arena.free(id);
            after_id = saved;
            after = last;
            after.?.runId = saved;
        }
    }

    fn observe(service: ReadService, arena: Allocator, entry: Entry, launcher: ?protocol.Launcher, filters: protocol.Filters) CatalogError!?protocol.Summary {
        if (launcher) |scope| {
            if (!scope.admits(entry.launched_by)) return null;
        }
        if (!matchesText(filters.parentRunId, entry.parent_run_id) or !matchesText(filters.lineageId, entry.lineage_id) or
            !matchesText(filters.triggerId, entry.trigger_id)) return null;
        const created: f64 = @floatFromInt(entry.key.createdAt);
        if (filters.since) |limit| if (created < limit) return null;
        if (filters.until) |limit| if (created >= limit) return null;
        var read = service.store.get(entry.key.runId) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Canceled => return error.Canceled,
            error.NotFoundRow => return null,
            else => return error.PersistenceFailed,
        };
        defer read.deinit();
        const row = read.row();
        if (row.createdAtMs < 0 or row.createdAtMs != entry.key.createdAt) return error.PersistenceFailed;
        const wait = if (row.snapshot.status == .suspended) row.waiting else null;
        const status: protocol.Status = switch (row.snapshot.status) {
            .pending => .accepted,
            .running => .running,
            .suspended => if (wait != null and std.mem.eql(u8, wait.?.reason, "approval")) .@"waiting-approval" else .parked,
            .completed => .completed,
            .failed => .failed,
            .cancelled => .cancelled,
        };
        if (filters.status) |expected| if (status != expected) return null;
        if (filters.terminal) |terminal| if (status.terminal() != terminal) return null;

        // Parse only the projection fields. Payload, settled results, owners
        // and approval request/token fields are never returned.
        const State = struct {
            flowId: ?[]const u8 = null,
            flowName: ?[]const u8 = null,
            planId: ?[]const u8 = null,
            planDigest: ?[]const u8 = null,
            executionDigest: ?[]const u8 = null,
            engineVersion: ?[]const u8 = null,
        };
        const state = std.json.parseFromSlice(State, service.store.allocator, row.stateJson, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.PersistenceFailed,
        };
        defer state.deinit();
        const flow = state.value.flowId orelse state.value.flowName orelse return error.PersistenceFailed;
        if (!matchesText(filters.flowId, flow)) return null;
        const updated = @max(row.createdAtMs, row.startedAtMs orelse 0, row.finishedAtMs orelse 0, row.snapshot.heartbeatAtMs orelse 0, row.cancelRequestedAtMs orelse 0, row.cancelAcknowledgedAtMs orelse 0, row.controlChangedAtMs orelse 0);
        if (updated > protocol.max_safe_integer) return error.PersistenceFailed;
        const reason = if (wait) |value| value.reason else try service.executorReason(row, status, updated);
        const review = if (row.launch) |launch| launch.review else null;
        return .{
            .runId = try arena.dupe(u8, row.runId),
            .flowId = try arena.dupe(u8, flow),
            .status = status,
            .createdAt = entry.key.createdAt,
            .updatedAt = @intCast(updated),
            .planId = try duplicate(arena, if (review) |verified| verified.planId else state.value.planId),
            .planDigest = try duplicate(arena, if (review) |verified| verified.planDigest else state.value.planDigest),
            .executionDigest = try duplicate(arena, if (review) |verified| verified.executionDigest else state.value.executionDigest),
            .engineVersion = try duplicate(arena, state.value.engineVersion),
            .launchedBy = if (entry.launched_by) |by| .{ .id = try arena.dupe(u8, by.id), .kind = try arena.dupe(u8, by.kind) } else null,
            .parentRunId = try duplicate(arena, entry.parent_run_id),
            .lineageId = try duplicate(arena, entry.lineage_id),
            .waitingReason = try duplicate(arena, reason),
        };
    }

    fn executorReason(service: ReadService, row: *const run_store.RunRow, status: protocol.Status, updated: i64) std.Io.Cancelable!?[]const u8 {
        const observer = service.executor_observer orelse return null;
        if (status != .accepted or row.waiting != null) return null;
        const io = service.store.io;
        const clock = service.store.clock;
        const now = clock.now_ms(clock.context, io);
        if (now -| updated < 5_000) return null;
        const owner = row.snapshot.owner orelse row.claim orelse return "executor";
        const local = observer.local orelse return null;
        if (!run_store.ownership.sameHostIncarnation(owner, local.claimant)) return null;
        if (try local.liveness.probe(local.liveness.context, io, owner, .{
            .claimant = local.claimant,
            .heartbeat_at_ms = null,
            .now_ms = now,
        })) return null;
        return "executor";
    }
};

fn duplicate(allocator: Allocator, value: ?[]const u8) Allocator.Error!?[]const u8 {
    return if (value) |text| try allocator.dupe(u8, text) else null;
}
fn matchesText(expected: ?[]const u8, actual: ?[]const u8) bool {
    return std.mem.eql(u8, expected orelse return true, actual orelse return false);
}
fn empty() Result {
    return .{ .ok = .{} };
}
fn failure(fault: protocol.ControlError) Result {
    return .{ .fail = fault };
}
fn persistence(operation: []const u8) Result {
    return failure(.{ .PersistenceError = operation });
}
