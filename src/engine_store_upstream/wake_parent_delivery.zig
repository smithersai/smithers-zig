//! Durable, first-writer-wins wakes owed by settled children to linked parents.
const std = @import("std");
const db = @import("../database.zig");
const physical = @import("../journal_upstream_store.zig");
const runs = @import("../run_store_upstream.zig");
const run_model = @import("../run_store_upstream/model.zig");
const edges = @import("edges.zig");
const delivery = @import("wake_delivery.zig");
const provenance = @import("provenance.zig");
const waiting = @import("wake_parked_sql.zig");
const waits = @import("waits.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const parent_prefix = "@smthrs/engine/parent-settled/";
pub const Error = waiting.Error || runs.RunStoreError || waits.Error || edges.Error ||
    physical.TransactionError || delivery.Error;
pub const Mode = enum { settlement, repair };
pub const Outcome = enum { idle, recorded, redelivered };

pub const Journal = struct {
    store: physical.Store,
    services: physical.AppendServices,
    source_id: []const u8,

    fn parentWake(journal: Journal, allocator: Allocator, tx: *db.Transaction, completion: waits.Completion) Error!void {
        const row = completion.row;
        const address = row.address;
        const source = try std.fmt.allocPrint(allocator, "{s}:parent-completed:{s}", .{ journal.source_id, address.deferred_name });
        const lineage = try provenance.journalLineage(allocator, address.execution_id);
        const meta = try provenance.object(allocator, &.{.{ "lineageId", .{ .string = lineage } }});
        _ = try journal.store.appendInTransaction(tx, allocator, .{
            .run_id = address.execution_id,
            .source_id = source,
            .source_seq = 0,
            .event_type = "flows.engine.deferred-completed",
            .meta = meta,
            .payload = try provenance.object(allocator, &.{
                .{ "flowName", .{ .string = address.flow_name } },
                .{ "executionId", .{ .string = address.execution_id } },
                .{ "deferredName", .{ .string = address.deferred_name } },
                .{ "completedAtMs", .{ .integer = row.completed_at_ms } },
                .{ "exitDigest", .{ .string = &completion.digest.exit } },
                .{ "metadataDigest", if (completion.digest.metadata) |*digest| .{ .string = digest } else .null },
            }),
        }, .unfenced, journal.services);
        _ = try journal.store.appendInTransaction(tx, allocator, .{
            .run_id = address.execution_id,
            .source_id = journal.source_id,
            .event_type = provenance.run_decision,
            .meta = meta,
            .payload = try provenance.object(allocator, &.{
                .{ "decision", .{ .string = "wake-scheduled" } },
                .{ "reason", .{ .string = "parent" } },
            }),
        }, .unfenced, journal.services);
    }
};

pub const Service = struct {
    edges: edges.Store,
    runs: runs.Store,
    waits: waits.Store,
    journal: Journal,
    publisher: delivery.Publisher,

    /// The linked ID names an existing child edge. Its terminal lineage tip
    /// supplies the completion address. Commit that address and both journal
    /// records before notifying this process or the host.
    pub fn deliver(service: Service, allocator: Allocator, io: Io, parent: []const u8, linked_child: []const u8, mode: Mode) Error!Outcome {
        try io.checkCancel();
        if (service.edges.writer != service.runs.writer or service.waits.writer != service.runs.writer or
            service.journal.store.writer != service.runs.writer or service.waits.scope != null) return error.InvalidTransaction;
        if (!run_model.identifier(parent) or !run_model.identifier(linked_child) or !run_model.identifier(service.journal.source_id))
            return error.InvalidRun;
        var request: Request = .{ .service = service, .allocator = allocator, .parent = parent, .linked_child = linked_child, .mode = mode };
        service.runs.writer.write(.{ .context = &request, .run = Request.apply }) catch |err| {
            if (err == error.InvalidStatement) if (request.refusal) |cause| return cause;
            return err;
        };
        if (request.outcome == .idle) return .idle;
        var publication = service.publisher;
        if (request.outcome == .redelivered) publication.host = null;
        try publication.committed(io, parent, .{ .engine = .parent }, request.parked);
        return request.outcome;
    }

    pub const Report = struct {
        linked: usize = 0,
        malformed: usize = 0,
        recorded: usize = 0,
        redelivered: usize = 0,
    };

    /// Repair one parent's bounded edge snapshot. The caller supplies its
    /// separately paginated set of parked parents.
    pub fn repairParent(service: Service, allocator: Allocator, io: Io, parent: []const u8) Error!Report {
        try io.checkCancel();
        var linked = try service.edges.runChildren(allocator, parent);
        defer linked.deinit();
        var report: Report = .{ .linked = linked.edges.len, .malformed = linked.skipped };
        for (linked.edges) |edge| {
            switch (try service.deliver(allocator, io, parent, edge.child_id, .repair)) {
                .idle => {},
                .recorded => report.recorded += 1,
                .redelivered => report.redelivered += 1,
            }
        }
        return report;
    }
};

pub const Sweeper = struct {
    allocator: Allocator,
    service: Service,
    observer: Observer = .{},
    limit: usize = waiting.default_limit,
    next: ?[]u8 = null,

    pub const Observer = struct {
        context: ?*anyopaque = null,
        parent_failed: *const fn (?*anyopaque, []const u8, Error) void = ignore,

        fn ignore(_: ?*anyopaque, _: []const u8, _: Error) void {}
    };

    pub const Turn = struct { parents: usize = 0, malformed: usize = 0, failures: usize = 0 };

    pub fn deinit(sweeper: *Sweeper) void {
        if (sweeper.next) |cursor| sweeper.allocator.free(cursor);
        sweeper.next = null;
    }

    /// Visit one keyset page. A failing parent stays eligible next cycle,
    /// while the other parents on the page still get their own repair turn.
    pub fn turn(sweeper: *Sweeper, io: Io) Error!Turn {
        try io.checkCancel();
        const store: waiting.Store = .{ .writer = sweeper.service.runs.writer };
        var page = try store.page(sweeper.allocator, .{ .has_children = true }, .{
            .limit = sweeper.limit,
            .after_run_id = sweeper.next,
            .include_request = false,
        });
        defer page.deinit();
        var result: Turn = .{ .parents = page.rows.len, .malformed = page.skipped };
        for (page.rows) |row| {
            _ = sweeper.service.repairParent(sweeper.allocator, io, row.run_id) catch |err| {
                if (err == error.Canceled) return err;
                result.failures += 1;
                sweeper.observer.parent_failed(sweeper.observer.context, row.run_id, err);
            };
        }
        const next = if (page.next_after_run_id) |cursor| try sweeper.allocator.dupe(u8, cursor) else null;
        sweeper.deinit();
        sweeper.next = next;
        return result;
    }
};

const Request = struct {
    service: Service,
    allocator: Allocator,
    parent: []const u8,
    linked_child: []const u8,
    mode: Mode,
    outcome: Outcome = .idle,
    parked: bool = false,
    refusal: ?Error = null,

    fn apply(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const request: *Request = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        request.parked = false;
        request.outcome = .idle;
        request.refusal = null;
        request.outcome = request.record(tx) catch |err| switch (err) {
            error.Canceled, error.OutOfMemory, error.Busy, error.RollbackFailed, error.PublicationFailed => |specific| return specific,
            else => {
                request.refusal = err;
                return error.InvalidStatement;
            },
        };
    }

    fn record(request: *Request, tx: *db.Transaction) Error!Outcome {
        const service = request.service;
        const allocator = request.allocator;
        const sqlite = tx.writer.client.dialect == .sqlite;
        const edge_sql = "SELECT 1 FROM flows_run_parents WHERE parent_id=";
        const exists_sql = if (sqlite) edge_sql ++ "?1 AND child_id=?2" else edge_sql ++ "$1 AND child_id=$2";
        var linked = false;
        _ = try tx.execute(exists_sql, &.{ .{ .text = request.parent }, .{ .text = request.linked_child } }, .{ .context = &linked, .row = captureEdge });
        if (!linked) return .idle;

        var child = service.runs.latestRoundInTransaction(tx, allocator, request.linked_child) catch |err| switch (err) {
            error.NotFoundRow => return .idle,
            else => return err,
        };
        defer child.deinit();
        if (!run_model.terminal(child.row.snapshot.status)) return .idle;

        var parent = service.runs.getInTransaction(tx, allocator, request.parent) catch |err| switch (err) {
            error.NotFoundRow => return .idle,
            else => return err,
        };
        defer parent.deinit();
        if (run_model.terminal(parent.row.snapshot.status)) return .idle;
        const wait_sql = "SELECT CASE WHEN waiting_reason='quarantine' THEN 2 WHEN waiting_reason IS NOT NULL THEN 1 ELSE 0 END FROM flows_runs WHERE run_id=";
        const park_sql = if (sqlite) wait_sql ++ "?1" else wait_sql ++ "$1 FOR UPDATE";
        var park: Park = .none;
        _ = try tx.execute(park_sql, &.{.{ .text = request.parent }}, .{ .context = &park, .row = capturePark });
        if (park == .quarantine) return .idle;
        request.parked = park == .waiting and parent.row.snapshot.status == .suspended;

        const Flow = struct { flowName: []const u8 };
        const parsed = std.json.parseFromSlice(Flow, allocator, parent.row.state_json, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.DecodeFailed,
        };
        defer parsed.deinit();
        const flow = parsed.value.flowName;
        if (!run_model.identifier(flow)) return error.DecodeFailed;
        const deferred = try std.mem.concat(allocator, u8, &.{ parent_prefix, child.row.run_id });
        defer allocator.free(deferred);
        const now = try service.waits.clock.now_ms(service.waits.clock.context, tx.writer.io);
        if (!run_model.validTime(now)) return error.InvalidRun;
        var store = try service.waits.inTransaction(tx);
        // This producer supplies its own address and decision in the same
        // transaction, using the parent's exact pinned journal envelope.
        store.events = null;
        var finished = try store.apply(allocator, .{ .complete_deferred = .{
            .address = .{ .execution_id = request.parent, .flow_name = flow, .deferred_name = deferred },
            .exit_json = "{\"_tag\":\"Success\",\"value\":null}",
            .completed_at_ms = now,
        } });
        defer finished.deinit();
        return switch (finished.value.complete_deferred) {
            .not_found => .idle,
            .existing => |entry| if (request.mode == .repair and request.parked and entry.row.consumed_at_ms == null) .redelivered else .idle,
            .completed => |entry| new: {
                var temporary: std.heap.ArenaAllocator = .init(allocator);
                defer temporary.deinit();
                try service.journal.parentWake(temporary.allocator(), tx, entry);
                break :new .recorded;
            },
        };
    }
};

const Park = enum { none, waiting, quarantine };

fn capturePark(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
    const park: *Park = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (fields.len != 1 or fields[0].value != .integer) return error.Schema;
    park.* = switch (fields[0].value.integer) {
        0 => .none,
        1 => .waiting,
        2 => .quarantine,
        else => return error.Schema,
    };
}

fn captureEdge(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
    const linked: *bool = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (linked.* or fields.len != 1 or fields[0].value != .integer or fields[0].value.integer != 1) return error.Schema;
    linked.* = true;
}

pub const testing = @import("wake_parent_delivery_conformance.zig");
