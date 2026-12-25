//! Rewind and its crash recovery with the runs in the real run store.
const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const journal_sql = @import("../journal_upstream_sql.zig");
const run_sql = @import("../run_store_upstream_sql.zig");
const run_store = @import("../run_store_upstream.zig");
const travel = @import("../time_travel.zig");
const doubles = @import("orchestration_doubles.zig");
const run_port = @import("runs.zig");

const testing = std.testing;
const Operation = travel.Operation;
const frame: travel.Position = .{ .run_id = "run", .frame = .{ .lineage_id = "run/root", .seq = 2 } };
const child = "child";

/// Connects the store to the host that a test kills.
const Rig = struct {
    connection: sqlite.Connection,
    writer: db.DurableWriter,
    store: run_store.Store,
    world: doubles.World,

    /// The rig must stay in place because its ports point at it.
    fn init(rig: *Rig, arena: std.mem.Allocator, library: *sqlite.Library, status: run_store.RunStatus) !void {
        const io = testing.io;
        var input = try doubles.baseInput(arena);
        input.edges = &.{.{ .parent_run_id = "run", .parent_seq = 3, .child_run_id = child, .kind = .child, .attached = true }};
        try rig.world.init(arena, input);
        rig.connection = try .open(library, io, ":memory:", .{});
        errdefer rig.connection.close() catch {};
        rig.writer = .{ .client = rig.connection.service(), .io = io, .allocator = testing.allocator, .observer = .{ .context = null, .event = ignore } };
        var ladder = try run_sql.run(testing.allocator, &rig.writer, journal_sql.set);
        ladder.deinit();
        rig.store = .{ .writer = &rig.writer, .clock = .{ .context = &rig.world.input.now, .now_ms = now }, .consensus = .sql, .transitions = .none };
        rig.world.store.runs = rig.runs();
        for ([_][]const u8{ "run", child }) |id| {
            _ = try rig.store.apply(id, .{ .create = input.runs[0].state_json });
            if (status == .pending) continue;
            _ = try rig.store.apply(id, .{ .claim_and_own = .{ .claim = .{ .expected = .{}, .claimant = input.owner, .now_ms = input.now } } });
            _ = try rig.store.apply(id, .{ .transition_owned = .{ .owner = input.owner, .to = status } });
        }
    }

    fn deinit(rig: *Rig) void {
        rig.connection.close() catch |err| std.log.err("closing the run store test connection: {t}", .{err});
    }

    fn runs(rig: *Rig) run_port.Runs {
        return .{ .context = rig, .get_fn = get, .apply_fn = apply };
    }

    fn get(context: *const anyopaque, io: std.Io, allocator: std.mem.Allocator, id: []const u8) run_store.RunStoreError!run_store.Read {
        const rig: *Rig = @ptrCast(@alignCast(@constCast(context)));
        rig.world.host.read() catch return error.PersistenceFailed;
        const port: run_port.Runs = .fromStore(&rig.store);
        return port.get_fn(port.context, io, allocator, id);
    }

    fn apply(context: *const anyopaque, io: std.Io, id: []const u8, command: run_port.Command) run_store.RunStoreError!run_port.Outcome {
        const rig: *Rig = @ptrCast(@alignCast(@constCast(context)));
        const host = &rig.world.host;
        host.begin() catch return error.PersistenceFailed;
        const port: run_port.Runs = .fromStore(&rig.store);
        const outcome = try port.apply_fn(port.context, io, id, command);
        host.finish() catch return error.PersistenceFailed;
        return outcome;
    }

    fn open(rig: *Rig, op: *Operation, handlers: []const travel.compensation_handlers.Handler) !travel.TimeTravel {
        var services = try rig.world.services(op);
        services.runs = rig.runs();
        services.registry = .{};
        return (try travel.TimeTravel.open(op, testing.allocator, services, .{ .handlers = handlers })).service;
    }

    fn expectRow(rig: *Rig, id: []const u8, status: run_store.RunStatus, state_json: []const u8) !void {
        var read = try rig.store.get(testing.allocator, id);
        defer read.deinit();
        try testing.expectEqualDeep(run_store.Snapshot{ .status = status }, read.row.snapshot);
        try testing.expectEqual(null, read.row.claim);
        try testing.expectEqualStrings(state_json, read.row.state_json);
    }
};

pub fn run(allocator: std.mem.Allocator, _: std.Io, library: *sqlite.Library) !void {
    const level = testing.log_level;
    testing.log_level = .err;
    defer testing.log_level = level;
    for ([_]run_store.RunStatus{ .pending, .suspended }) |status| try refused(allocator, library, status);
    for ([_]bool{ false, true }) |replies_lost| {
        var dies_at: usize = 1;
        while (try killed(allocator, library, replies_lost, dies_at)) dies_at += 1;
        try testing.expect(dies_at > 20);
    }
}

/// Without a handler the frame's effects cannot be undone.
fn refused(allocator: std.mem.Allocator, library: *sqlite.Library, status: run_store.RunStatus) !void {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    var rig: Rig = undefined;
    try rig.init(arena.allocator(), library, status);
    defer rig.deinit();
    var op: Operation = .{ .io = testing.io, .arena = arena.allocator() };
    var service = try rig.open(&op, &.{});
    defer service.close();
    try testing.expectError(error.LiveChild, service.rewind(&op, frame, .{}));
    try testing.expectError(error.Irreversible, service.rewind(&op, frame, .{ .detached_children = .cancel }));
    const state_json = rig.world.input.runs[0].state_json;
    for ([_][]const u8{ "run", child }) |id| try rig.expectRow(id, status, state_json);
}

/// Reports whether the host reached the write it dies at.
fn killed(allocator: std.mem.Allocator, library: *sqlite.Library, replies_lost: bool, dies_at: usize) !bool {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    var rig: Rig = undefined;
    try rig.init(arena.allocator(), library, .suspended);
    defer rig.deinit();
    var op: Operation = .{ .io = testing.io, .arena = arena.allocator() };
    const host = &rig.world.host;
    {
        var service = try rig.open(&op, rig.world.handlers);
        defer service.close();
        host.* = .{ .dies_at = dies_at, .replies_lost = replies_lost };
        const result = service.rewind(&op, frame, .{ .detached_children = .cancel });
        if (!host.dead) _ = try result;
    }
    const died = host.dead;
    if (died) {
        host.* = .{};
        rig.world.input.now += 60_000;
        var service = try rig.open(&op, rig.world.handlers);
        service.close();
    }
    const state = rig.world.store.state;
    const committed = state.archived.len != 0;
    try testing.expect(committed or died);
    if (state.audits.len == 0) {
        // The pinned package claims the run before it writes the audit. Until
        // then only the run store's own recovery can free the run.
        try testing.expect(!committed);
        return died;
    }
    try rig.expectRow("run", .suspended, if (committed) "{\"step\":2}" else rig.world.input.runs[0].state_json);
    try rig.expectRow(child, if (committed) .cancelled else .suspended, rig.world.input.runs[0].state_json);
    for (state.audits) |audit| try testing.expect(audit.status != .in_progress);
    return died;
}

fn now(context: ?*anyopaque, _: std.Io) run_store.RunStoreError!i64 {
    const milliseconds: *const i64 = @ptrCast(@alignCast(context.?));
    return milliseconds.*;
}

fn ignore(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}
