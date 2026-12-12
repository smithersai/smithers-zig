//! Opt-in catch-up over a committed, authorized native execution graph.
const std = @import("std");
const crypto = @import("../crypto.zig");
const journal = @import("model.zig");
const bridge = @import("engine_projection.zig");
const runs = @import("../run_store.zig");
const topology = @import("engine_projection_graph_topology.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Error = bridge.Error;
pub const Limits = topology.Limits;
pub const Member = topology.Member;
pub const Edge = topology.Edge;
pub const Snapshot = topology.Snapshot;
pub const testing = @import("engine_projection_graph_conformance.zig");
pub const sql = @import("engine_projection_graph_sql.zig");

/// A trusted host gives this catalog an already authorized root. Its capture
/// authenticates the whole reachable topology against one native snapshot.
pub const Catalog = struct {
    context: ?*const anyopaque,
    snapshot: *const fn (?*const anyopaque, Allocator, Io, []const u8, Limits) Error!Snapshot,
};

pub const Options = struct {
    scope: bridge.Binding,
    authority: bridge.RootAuthority,
    catalog: Catalog,
    source: bridge.Source,
    destination: bridge.Destination,
    digest: crypto.Digest,
    on_record: ?bridge.OnRecord = null,
    limits: Limits = .{},
    page_size: usize = bridge.page_size,
};

pub const Result = struct {
    status: enum { pending, changed, drained },
    root_ready: ?bridge.Cutoff = null,
    all_terminal: bool = false,
};

pub const Projector = struct {
    allocator: Allocator,
    options: Options,
    positions: std.StringHashMapUnmanaged(?bridge.Position) = .empty,
    mutex: Io.Mutex = .init,

    pub fn init(allocator: Allocator, options: Options) Error!Projector {
        try options.limits.validate();
        _ = try journal.identifierLength(options.scope.control_run_id);
        _ = try journal.identifierLength(options.scope.execution_id);
        if (options.page_size == 0 or options.page_size > bridge.page_size) return error.InvalidEvent;
        const control = try allocator.dupe(u8, options.scope.control_run_id);
        errdefer allocator.free(control);
        const root = try allocator.dupe(u8, options.scope.execution_id);
        var owned = options;
        owned.scope = .{ .control_run_id = control, .execution_id = root };
        return .{ .allocator = allocator, .options = owned };
    }

    pub fn deinit(projector: *Projector) void {
        var keys = projector.positions.keyIterator();
        while (keys.next()) |key| projector.allocator.free(key.*);
        projector.positions.deinit(projector.allocator);
        projector.allocator.free(projector.options.scope.control_run_id);
        projector.allocator.free(projector.options.scope.execution_id);
        projector.* = undefined;
    }

    /// Each member gets the specified page budget in this pass. A terminal
    /// root may be ready while a detached member remains active.
    pub fn catchUp(projector: *Projector, io: Io, pages_per_member: usize) Error!Result {
        if (pages_per_member == 0 or pages_per_member > bridge.max_pages_per_pass) return error.InvalidEvent;
        try projector.mutex.lock(io);
        defer projector.mutex.unlock(io);

        var initial = try projector.snapshot(io);
        defer initial.deinit();
        try projector.prune(initial);
        const first = try projector.drain(io, initial, pages_per_member);
        if (first != .drained) return .{ .status = first };

        var terminal = try projector.snapshot(io);
        defer terminal.deinit();
        if (!initial.sameAuthority(terminal)) return .{ .status = .changed };
        const root = terminal.members[0];
        if (!runs.terminal(root.status)) return .{ .status = .drained };
        // Status and journal head were read together before this second drain.
        const confirmed = try projector.drain(io, terminal, pages_per_member);
        if (confirmed != .drained) return .{ .status = confirmed };
        var final = try projector.snapshot(io);
        defer final.deinit();
        if (!terminal.sameAuthority(final) or root.status != final.members[0].status or root.tail != final.members[0].tail)
            return .{ .status = .changed };

        const complete = terminal.sameState(final);
        var all_terminal = complete;
        for (final.members) |member| all_terminal = all_terminal and runs.terminal(member.status);
        return .{
            .status = if (complete) .drained else .changed,
            .root_ready = .{ .generation = root.generation, .through = root.tail },
            .all_terminal = all_terminal,
        };
    }

    fn snapshot(projector: *Projector, io: Io) Error!Snapshot {
        var arena: std.heap.ArenaAllocator = .init(projector.allocator);
        defer arena.deinit();
        const options = projector.options;
        if (!try options.authority.verify(options.authority.context, arena.allocator(), io, options.scope))
            return error.FenceLost;
        var graph = try options.catalog.snapshot(options.catalog.context, projector.allocator, io, options.scope.execution_id, options.limits);
        errdefer graph.deinit();
        if (graph.members.len == 0 or graph.members.len > options.limits.members or graph.edges.len > options.limits.edges or
            !same(graph.members[0].id, options.scope.execution_id)) return error.DecodeFailed;
        return graph;
    }

    fn drain(projector: *Projector, io: Io, graph: Snapshot, budget: usize) Error!@FieldType(Result, "status") {
        const options = projector.options;
        for (graph.members, 0..) |member, index| {
            try io.checkCancel();
            const cursor = try projector.progress(member.id);
            if (cursor.*) |position| {
                if (position.generation.eql(member.generation) and position.sequence == member.tail) continue;
            }
            var grant: MemberGrant = .{ .projector = projector, .snapshot = graph, .id = member.id };
            var reader = try bridge.Projector.init(projector.allocator, .{
                .scope = .{ .control_run_id = options.scope.control_run_id, .execution_id = member.id },
                .authority = .{ .context = &grant, .verify = MemberGrant.verify },
                .source = options.source,
                .destination = options.destination,
                .digest = options.digest,
                .on_record = options.on_record,
                .limit = options.page_size,
                .binding_mode = if (index == 0) .root else .inherited,
            });
            defer reader.deinit();
            reader.position = cursor.*;
            defer cursor.* = reader.position;
            const pass = reader.catchUpThrough(io, budget, .{ .generation = member.generation, .through = member.tail }) catch |err| {
                if (err == error.FenceLost and grant.changed) return .changed;
                return err;
            };
            if (pass.status != .drained) {
                var current = try projector.snapshot(io);
                defer current.deinit();
                return if (graph.sameAuthority(current)) .pending else .changed;
            }
        }
        return .drained;
    }

    fn progress(projector: *Projector, id: []const u8) Error!*?bridge.Position {
        const slot = try projector.positions.getOrPut(projector.allocator, id);
        if (!slot.found_existing) {
            errdefer _ = projector.positions.remove(id);
            slot.key_ptr.* = try projector.allocator.dupe(u8, id);
            slot.value_ptr.* = null;
        }
        return slot.value_ptr;
    }

    fn prune(projector: *Projector, graph: Snapshot) Error!void {
        var arena: std.heap.ArenaAllocator = .init(projector.allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        var member_ids: std.StringHashMapUnmanaged(void) = .empty;
        for (graph.members) |member| try member_ids.put(scratch, member.id, {});
        var removed: std.ArrayList([]const u8) = .empty;
        var keys = projector.positions.keyIterator();
        while (keys.next()) |key| {
            if (!member_ids.contains(key.*)) try removed.append(scratch, key.*);
        }
        for (removed.items) |id| {
            _ = projector.positions.remove(id);
            projector.allocator.free(id);
        }
    }
};

const MemberGrant = struct {
    projector: *Projector,
    snapshot: Snapshot,
    id: []const u8,
    changed: bool = false,

    fn verify(context: ?*const anyopaque, _: Allocator, io: Io, scope: bridge.Binding) Error!bool {
        const grant: *MemberGrant = @ptrCast(@alignCast(@constCast(context orelse return false)));
        if (!same(scope.control_run_id, grant.projector.options.scope.control_run_id) or !same(scope.execution_id, grant.id))
            return false;
        var latest = try grant.projector.snapshot(io);
        defer latest.deinit();
        grant.changed = !grant.snapshot.sameAuthority(latest);
        if (grant.changed) return false;
        for (grant.snapshot.members, latest.members) |expected, current| {
            if (expected.tail) |tail| {
                if (current.tail == null or current.tail.? < tail) {
                    grant.changed = true;
                    return false;
                }
            }
        }
        return true;
    }
};

fn same(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
