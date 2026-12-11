//! Projects the cross-object work left by one execution drive.
const std = @import("std");
const json = @import("../rpc/json.zig");
const runs = @import("../run_store.zig");
const execution = @import("execution_object.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const max_routes = 4096;
const max_rows = max_routes * 4;
pub const Error = Allocator.Error || Io.Cancelable || error{
    RouteFailed,
    ExecutionNotFound,
    InvalidRouteState,
    RouteLimit,
};

pub const Round = struct { id: []const u8, status: runs.RunStatus, state_json: []const u8 };
pub const Links = enum { children, parents };
pub const Position = struct { source: [32]u8, revision: u64 };

/// All read methods share one held database snapshot. Returned data stays
/// live for that snapshot or its supplied arena, whichever ends first.
pub const Snapshot = struct {
    context: ?*anyopaque,
    position: ?Position = null,
    lineage: *const fn (?*anyopaque, Allocator, Io, []const u8) Error![]const Round,
    links: *const fn (?*anyopaque, Allocator, Io, []const u8, Links) Error![]const []const u8,
    latest: *const fn (?*anyopaque, Allocator, Io, []const u8) Error!?Round,
    next_wake: *const fn (?*anyopaque, Io, []const u8) Error!?i64,
    close: *const fn (?*anyopaque, Io) void,
};

pub const Store = struct {
    context: ?*anyopaque,
    open: *const fn (?*anyopaque, Allocator, Io) Error!Snapshot,
};

pub const Routes = struct {
    arena: std.heap.ArenaAllocator,
    starts: []const execution.Intent,
    wakes: []const []const u8,

    pub fn deinit(routes: *Routes) void {
        routes.arena.deinit();
        routes.* = undefined;
    }
};

pub const Service = struct {
    store: Store,
    clock: execution.Clock,

    pub fn routes(service: Service, allocator: Allocator, io: Io, execution_id: []const u8) Error!Routes {
        if (!identifier(execution_id)) return error.InvalidRouteState;
        var owned: std.heap.ArenaAllocator = .init(allocator);
        errdefer owned.deinit();
        var working: std.heap.ArenaAllocator = .init(allocator);
        defer working.deinit();
        const scratch = working.allocator();
        const tx = try service.store.open(service.store.context, scratch, io);
        defer {
            const previous = io.swapCancelProtection(.blocked);
            defer _ = io.swapCancelProtection(previous);
            tx.close(tx.context, io);
        }

        const lineage = try tx.lineage(tx.context, scratch, io, execution_id);
        if (lineage.len > max_rows) return error.RouteLimit;
        const index = try selfIndex(scratch, lineage, execution_id);
        const self = lineage[index];
        const successor = if (index + 1 == lineage.len) null else lineage[index + 1];
        const settled = successor == null and runs.terminal(self.status);
        const family = if (settled) lineage else lineage[index .. index + 1];
        const result = owned.allocator();
        var output: Builder = .{ .allocator = result, .snapshot = tx, .clock = service.clock, .self_id = execution_id };
        if (successor) |round| try output.route(io, round);

        var children: std.StringArrayHashMapUnmanaged(void) = .empty;
        try addLinks(scratch, io, tx, family, .children, &children);
        for (children.keys()) |child| {
            try io.checkCancel();
            if (try tx.latest(tx.context, scratch, io, child)) |round| try output.route(io, round);
        }

        if (settled) {
            const document = try decodeState(scratch, self.state_json);
            if (field(document, "cancellation")) |cancelled| {
                if (try optionalId(cancelled, "run")) |id| {
                    if (try tx.latest(tx.context, scratch, io, id)) |round| try output.route(io, round);
                }
            }
            var parents: std.StringArrayHashMapUnmanaged(void) = .empty;
            if (try optionalId(document, "parentExecutionId")) |parent| try parents.put(scratch, parent, {});
            try addLinks(scratch, io, tx, lineage, .parents, &parents);
            for (parents.keys()) |parent| {
                try io.checkCancel();
                if (try output.due(io, parent)) try output.wake(parent);
            }
        }
        return .{ .arena = owned, .starts = output.starts.items, .wakes = output.wakes.items };
    }
};

const Builder = struct {
    allocator: Allocator,
    snapshot: Snapshot,
    clock: execution.Clock,
    self_id: []const u8,
    starts: std.ArrayList(execution.Intent) = .empty,
    wakes: std.ArrayList([]const u8) = .empty,
    routed: std.StringHashMapUnmanaged(void) = .empty,

    fn route(builder: *Builder, io: Io, round: Round) Error!void {
        if (!try builder.due(io, round.id)) return;
        if (round.status != .pending) return builder.wake(round.id);
        if (builder.routed.contains(round.id)) return;
        try builder.checkBound();
        const document = try decodeState(builder.allocator, round.state_json);
        const flow = (try optionalId(document, "flowName")) orelse return error.InvalidRouteState;
        const payload = field(document, "payload") orelse return error.InvalidRouteState;
        const id = try builder.allocator.dupe(u8, round.id);
        try builder.routed.put(builder.allocator, id, {});
        try builder.starts.append(builder.allocator, .{ .flow = flow, .executionId = id, .payload = payload });
    }

    fn wake(builder: *Builder, related: []const u8) Error!void {
        if (builder.routed.contains(related)) return;
        try builder.checkBound();
        const saved = try builder.allocator.dupe(u8, related);
        try builder.routed.put(builder.allocator, saved, {});
        try builder.wakes.append(builder.allocator, saved);
    }

    fn checkBound(builder: *const Builder) Error!void {
        if (builder.starts.items.len + builder.wakes.items.len >= max_routes) return error.RouteLimit;
    }

    fn due(builder: *const Builder, io: Io, id: []const u8) Error!bool {
        if (!identifier(id) or std.mem.eql(u8, id, builder.self_id)) return error.InvalidRouteState;
        const wake_at = (try builder.snapshot.next_wake(builder.snapshot.context, io, id)) orelse return false;
        // The schedule read may itself consult time. Observe time afterwards.
        return wake_at <= builder.clock.now_ms(builder.clock.context, io);
    }
};

fn selfIndex(allocator: Allocator, lineage: []const Round, execution_id: []const u8) Error!usize {
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    defer seen.deinit(allocator);
    var index: ?usize = null;
    for (lineage, 0..) |round, position| {
        if (!identifier(round.id) or (try seen.getOrPut(allocator, round.id)).found_existing) return error.InvalidRouteState;
        if (std.mem.eql(u8, round.id, execution_id)) index = position;
    }
    return index orelse error.ExecutionNotFound;
}

fn addLinks(allocator: Allocator, io: Io, tx: Snapshot, family: []const Round, kind: Links, seen: *std.StringArrayHashMapUnmanaged(void)) Error!void {
    var visited: usize = 0;
    for (family) |round| {
        try io.checkCancel();
        const links = try tx.links(tx.context, allocator, io, round.id, kind);
        if (links.len > max_rows - visited) return error.RouteLimit;
        for (links) |id| {
            if (!identifier(id)) return error.InvalidRouteState;
            try seen.put(allocator, id, {});
        }
        visited += links.len;
    }
}

pub fn identifier(value: []const u8) bool {
    const count = json.utf16Length(value) orelse return false;
    return count > 0 and count <= 1024 and std.mem.findScalar(u8, value, 0) == null;
}

pub fn decodeState(allocator: Allocator, data: []const u8) Error!json.Json {
    json.preflight(allocator, data, .{ .max_frame = 8 * 1024 * 1024 }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidRouteState,
    };
    const wire = std.json.parseFromSliceLeaky(json.Json, allocator, data, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidRouteState,
    };
    if (wire != .object) return error.InvalidRouteState;
    return wire;
}

pub fn field(value: json.Json, name: []const u8) ?json.Json {
    return if (value == .object) value.object.get(name) else null;
}

pub fn optionalId(value: json.Json, name: []const u8) Error!?[]const u8 {
    if (value == .null) return null;
    if (value != .object) return error.InvalidRouteState;
    const id = field(value, name) orelse return null;
    if (id == .null) return null;
    if (id != .string or !identifier(id.string)) return error.InvalidRouteState;
    return id.string;
}
