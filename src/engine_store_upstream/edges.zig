//! Linked-child ancestry over the pinned flows_run_parents edge table.
const std = @import("std");
const db = @import("../database.zig");
const journal = @import("../journal.zig");
const journal_model = @import("../journal/model.zig");

const Allocator = std.mem.Allocator;
const Tx = db.Transaction;
const Value = db.Value;
const DbError = db.DatabaseError;
const max_sequence = (1 << 53) - 1;

pub const Refusal = error{ InvalidRun, DecodeFailed, AncestryLimitExceeded, RunParentCycleError, RunParentSequenceExhausted };
pub const Error = Refusal || DbError;

pub const Limits = struct {
    max_vertices: usize = 4096,
    max_edges: usize = 16_384,
    max_edges_per_read: usize = 4096,

    pub fn validate(limits: Limits) Refusal!void {
        if (limits.max_vertices == 0 or limits.max_vertices > std.math.maxInt(i32) or
            limits.max_edges == 0 or limits.max_edges >= std.math.maxInt(i32) or
            limits.max_edges_per_read == 0 or limits.max_edges_per_read > limits.max_edges) return error.InvalidRun;
    }
};

pub const RunParentEdge = struct {
    child_id: []const u8,
    parent_id: []const u8,
    seq: i64,
};

pub const RecordRunParentOutcome = union(enum) { recorded: RunParentEdge, existing: RunParentEdge };

pub const OwnedEdges = struct {
    arena: std.heap.ArenaAllocator,
    edges: []const RunParentEdge,
    /// Malformed records were counted and skipped by this bounded enumeration.
    skipped: usize,

    pub fn deinit(value: *OwnedEdges) void {
        value.arena.deinit();
        value.* = undefined;
    }
};

pub const OwnedPath = struct {
    arena: std.heap.ArenaAllocator,
    ids: []const []const u8,

    pub fn deinit(value: *OwnedPath) void {
        value.arena.deinit();
        value.* = undefined;
    }
};

pub const Store = struct {
    writer: *db.DurableWriter,
    limits: Limits = .{},

    /// The receipt borrows the request IDs. A cycle path, when requested,
    /// is owned by the caller even though the attempted edge was rolled back.
    pub fn recordRunParent(store: Store, allocator: Allocator, child: []const u8, parent: []const u8, cycle: ?*?OwnedPath) Error!RecordRunParentOutcome {
        if (cycle) |out| out.* = null;
        try store.validatePair(child, parent);
        if (try exact(store.writer, null, child, parent)) |edge| return .{ .existing = edge };
        return store.record(null, allocator, child, parent, cycle);
    }

    pub fn recordRunParentInTransaction(store: Store, tx: *Tx, allocator: Allocator, child: []const u8, parent: []const u8, cycle: ?*?OwnedPath) Error!RecordRunParentOutcome {
        if (cycle) |out| out.* = null;
        try store.validatePair(child, parent);
        try store.validateScope(tx);
        return store.record(tx, allocator, child, parent, cycle);
    }

    fn record(store: Store, scope: ?*Tx, allocator: Allocator, child: []const u8, parent: []const u8, cycle: ?*?OwnedPath) Error!RecordRunParentOutcome {
        var request: Bind = .{ .child = child, .parent = parent, .allocator = allocator, .limits = store.limits, .include_cycle = cycle != null };
        const body: db.Body = .{ .context = &request, .run = Bind.apply };
        defer if (request.cycle) |*path| path.deinit();
        const result = if (scope) |tx| tx.savepoint(body) else store.writer.write(body);
        result catch |err| {
            if (err == error.InvalidStatement) if (request.refusal) |cause| {
                if (cycle) |out| {
                    out.* = request.cycle;
                    request.cycle = null;
                }
                return cause;
            };
            return err;
        };
        return request.outcome orelse error.InvalidTransaction;
    }

    pub fn runParents(store: Store, allocator: Allocator, child: []const u8) Error!OwnedEdges {
        return store.list(null, allocator, child, .parents, store.limits.max_edges_per_read);
    }

    pub fn runParentsInTransaction(store: Store, tx: *Tx, allocator: Allocator, child: []const u8) Error!OwnedEdges {
        return store.list(tx, allocator, child, .parents, store.limits.max_edges_per_read);
    }

    pub fn runChildren(store: Store, allocator: Allocator, parent: []const u8) Error!OwnedEdges {
        return store.list(null, allocator, parent, .children, store.limits.max_edges_per_read);
    }

    pub fn runChildrenInTransaction(store: Store, tx: *Tx, allocator: Allocator, parent: []const u8) Error!OwnedEdges {
        return store.list(tx, allocator, parent, .children, store.limits.max_edges_per_read);
    }

    pub fn childrenForWalk(store: Store, tx: *Tx, allocator: Allocator, parent: []const u8, remaining: usize) Error!OwnedEdges {
        return store.list(tx, allocator, parent, .children, @min(store.limits.max_edges_per_read, remaining));
    }

    pub fn removeRunParentsForRun(store: Store, run: []const u8) Error!void {
        try validateRun(run);
        var request: Remove = .{ .run = run };
        try store.writer.write(.{ .context = &request, .run = Remove.apply });
    }

    pub fn removeRunParentsForRunInTransaction(store: Store, tx: *Tx, run: []const u8) Error!void {
        try validateRun(run);
        try store.validateScope(tx);
        var request: Remove = .{ .run = run };
        try tx.savepoint(.{ .context = &request, .run = Remove.apply });
    }

    pub fn validateScope(store: Store, tx: *const Tx) DbError!void {
        if (tx.writer != store.writer or tx.poisoned) return error.InvalidTransaction;
    }

    fn validatePair(store: Store, child: []const u8, parent: []const u8) Refusal!void {
        try store.limits.validate();
        try validateRun(child);
        try validateRun(parent);
    }

    fn list(store: Store, tx: ?*Tx, allocator: Allocator, id: []const u8, direction: Direction, cap: usize) Error!OwnedEdges {
        try store.limits.validate();
        try validateRun(id);
        if (tx) |scope| try store.validateScope(scope);
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const result = try enumerate(store.writer, tx, arena.allocator(), id, direction, cap, false);
        return .{ .arena = arena, .edges = result.edges.items, .skipped = result.skipped };
    }
};

pub fn validateRun(id: []const u8) Refusal!void {
    _ = journal_model.identifierLength(id) catch return error.InvalidRun;
    if (journal.isCompanionRunId(id)) return error.InvalidRun;
}

const Bind = struct {
    child: []const u8,
    parent: []const u8,
    allocator: Allocator,
    limits: Limits,
    include_cycle: bool,
    refusal: ?Refusal = null,
    cycle: ?OwnedPath = null,
    outcome: ?RecordRunParentOutcome = null,

    fn apply(context: ?*anyopaque, tx: *Tx) DbError!void {
        const bind: *Bind = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        bind.refusal = null;
        bind.outcome = bind.write(tx) catch |err| switch (err) {
            error.InvalidRun, error.DecodeFailed, error.AncestryLimitExceeded, error.RunParentCycleError, error.RunParentSequenceExhausted => |cause| {
                bind.refusal = cause;
                return error.InvalidStatement;
            },
            else => |cause| return cause,
        };
    }

    fn write(bind: *Bind, tx: *Tx) Error!RecordRunParentOutcome {
        if (try exact(tx.writer, tx, bind.child, bind.parent)) |edge| return .{ .existing = edge };
        const sql = queries(tx.writer.client.dialect);
        const args = [_]Value{ .{ .text = bind.child }, .{ .text = bind.parent } };
        var inserted: Point = .{ .child = bind.child, .parent = bind.parent };
        try point(tx.writer, tx, sql.insert, &args, &inserted);
        const edge = inserted.edge orelse return error.RunParentSequenceExhausted;
        if (std.mem.eql(u8, bind.child, bind.parent)) {
            if (bind.include_cycle) bind.cycle = try copyPath(bind.allocator, &.{bind.child}, null);
            return error.RunParentCycleError;
        }
        // No path can lead back to a child without outgoing edges. The
        // native writer lock covers both this probe and the complete walk.
        var present = false;
        _ = try tx.execute(sql.has_children, args[0..1], .{ .context = &present, .row = presentRow });
        if (present) try bind.checkCycle(tx);
        return .{ .recorded = edge };
    }

    fn checkCycle(bind: *Bind, tx: *Tx) Error!void {
        var arena: std.heap.ArenaAllocator = .init(bind.allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        var seen: std.StringHashMapUnmanaged(void) = .empty;
        var frames: std.ArrayList(Frame) = .empty;
        var edges: usize = 0;
        try seen.put(scratch, bind.parent, {});
        try bind.push(tx, scratch, &frames, &edges, bind.parent);
        while (frames.items.len != 0) {
            const top = &frames.items[frames.items.len - 1];
            if (top.next == top.parents.len) {
                _ = frames.pop();
                continue;
            }
            const parent = top.parents[top.next].parent_id;
            top.next += 1;
            if (std.mem.eql(u8, parent, bind.child)) {
                if (bind.include_cycle) bind.cycle = try copyPath(bind.allocator, &.{bind.child}, frames.items);
                return error.RunParentCycleError;
            }
            if (seen.contains(parent)) continue;
            if (seen.count() == bind.limits.max_vertices) return error.AncestryLimitExceeded;
            try seen.put(scratch, parent, {});
            try bind.push(tx, scratch, &frames, &edges, parent);
        }
    }

    fn push(bind: *const Bind, tx: *Tx, scratch: Allocator, frames: *std.ArrayList(Frame), walked: *usize, id: []const u8) Error!void {
        const cap = @min(bind.limits.max_edges_per_read, bind.limits.max_edges - walked.*);
        const result = try enumerate(tx.writer, tx, scratch, id, .parents, cap, true);
        walked.* += result.count;
        try frames.append(scratch, .{ .id = id, .parents = result.edges.items });
    }
};

const Frame = struct { id: []const u8, parents: []const RunParentEdge, next: usize = 0 };

fn copyPath(allocator: Allocator, start: []const []const u8, frames: ?[]const Frame) DbError!OwnedPath {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const scratch = arena.allocator();
    const chain = frames orelse &.{};
    const ids = try scratch.alloc([]const u8, start.len + chain.len);
    for (start, 0..) |id, index| ids[index] = try scratch.dupe(u8, id);
    for (0..chain.len) |index| ids[start.len + index] = try scratch.dupe(u8, chain[chain.len - index - 1].id);
    return .{ .arena = arena, .ids = ids };
}

const Remove = struct {
    run: []const u8,

    fn apply(context: ?*anyopaque, tx: *Tx) DbError!void {
        const remove: *Remove = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        _ = try tx.execute(queries(tx.writer.client.dialect).remove, &.{.{ .text = remove.run }}, null);
    }
};

fn exact(writer: *db.DurableWriter, tx: ?*Tx, child: []const u8, parent: []const u8) Error!?RunParentEdge {
    var capture: Point = .{ .child = child, .parent = parent };
    try point(writer, tx, queries(writer.client.dialect).exact, &.{ .{ .text = child }, .{ .text = parent } }, &capture);
    return capture.edge;
}

fn point(writer: *db.DurableWriter, tx: ?*Tx, sql: []const u8, args: []const Value, capture: *Point) Error!void {
    read(writer, tx, sql, args, .{ .context = capture, .row = Point.capture }) catch |err| {
        if (err == error.InvalidStatement and capture.invalid) return error.DecodeFailed;
        return err;
    };
}

const Point = struct {
    child: []const u8,
    parent: []const u8,
    edge: ?RunParentEdge = null,
    invalid: bool = false,

    fn capture(context: ?*anyopaque, fields: []const db.Field) DbError!void {
        const item: *Point = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const decoded = decode(fields);
        if (item.edge != null or decoded == null or !std.mem.eql(u8, decoded.?.child_id, item.child) or
            !std.mem.eql(u8, decoded.?.parent_id, item.parent))
        {
            item.invalid = true;
            return error.InvalidStatement;
        }
        item.edge = .{ .child_id = item.child, .parent_id = item.parent, .seq = decoded.?.seq };
    }
};

const Direction = enum { parents, children };

fn enumerate(writer: *db.DurableWriter, tx: ?*Tx, arena: Allocator, id: []const u8, direction: Direction, cap: usize, strict: bool) Error!Enumeration {
    var capture: Enumeration = .{ .arena = arena, .limit = cap, .strict = strict };
    const sql = queries(writer.client.dialect);
    read(writer, tx, if (direction == .parents) sql.parents else sql.children, &.{
        .{ .text = id }, .{ .integer = @intCast(cap + 1) },
    }, .{ .context = &capture, .row = Enumeration.capture }) catch |err| {
        if (err == error.InvalidStatement) if (capture.refusal) |cause| return cause;
        return err;
    };
    return capture;
}

const Enumeration = struct {
    arena: Allocator,
    limit: usize,
    strict: bool,
    count: usize = 0,
    skipped: usize = 0,
    refusal: ?Refusal = null,
    edges: std.ArrayList(RunParentEdge) = .empty,

    fn capture(context: ?*anyopaque, fields: []const db.Field) DbError!void {
        const list: *Enumeration = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (list.count == list.limit) {
            list.refusal = error.AncestryLimitExceeded;
            return error.InvalidStatement;
        }
        list.count += 1;
        var edge = decode(fields) orelse {
            if (list.strict) {
                list.refusal = error.DecodeFailed;
                return error.InvalidStatement;
            }
            list.skipped += 1;
            return;
        };
        edge.child_id = try list.arena.dupe(u8, edge.child_id);
        edge.parent_id = try list.arena.dupe(u8, edge.parent_id);
        try list.edges.append(list.arena, edge);
    }
};

fn decode(fields: []const db.Field) ?RunParentEdge {
    if (fields.len != 3 or fields[0].value != .text or fields[1].value != .text or fields[2].value != .integer) return null;
    const child = fields[0].value.text;
    const parent = fields[1].value.text;
    validateRun(child) catch return null;
    validateRun(parent) catch return null;
    const seq = fields[2].value.integer;
    if (seq < 0 or seq > max_sequence) return null;
    return .{ .child_id = child, .parent_id = parent, .seq = seq };
}

fn presentRow(context: ?*anyopaque, fields: []const db.Field) DbError!void {
    const present: *bool = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (present.* or fields.len != 1 or fields[0].value != .integer or fields[0].value.integer != 1) return error.InvalidStatement;
    present.* = true;
}

fn read(writer: *db.DurableWriter, tx: ?*Tx, sql: []const u8, args: []const Value, sink: db.RowSink) DbError!void {
    if (tx) |scope| {
        _ = try scope.execute(sql, args, sink);
        return;
    }
    return writer.query(sql, args, sink);
}

const Queries = struct { exact: []const u8, insert: []const u8, remove: []const u8, parents: []const u8, children: []const u8, has_children: []const u8 };
const sqlite = build("?");
const postgres = build("$");

fn queries(driver: db.Dialect) Queries {
    return if (driver == .postgres) postgres else sqlite;
}

fn build(comptime p: []const u8) Queries {
    const select = "SELECT child_id,parent_id,seq FROM flows_run_parents";
    return .{
        .exact = select ++ " WHERE child_id=" ++ p ++ "1 AND parent_id=" ++ p ++ "2",
        .insert = "INSERT INTO flows_run_parents (child_id,parent_id,seq) SELECT " ++ p ++ "1," ++ p ++ "2,COALESCE(MAX(seq),0)+1" ++
            " FROM flows_run_parents WHERE TRUE HAVING COALESCE(MAX(seq),0) < 9007199254740991" ++
            " ON CONFLICT(child_id,parent_id) DO NOTHING RETURNING child_id,parent_id,seq",
        .remove = "DELETE FROM flows_run_parents WHERE child_id=" ++ p ++ "1 OR parent_id=" ++ p ++ "1",
        .parents = select ++ " WHERE child_id=" ++ p ++ "1 ORDER BY seq,parent_id LIMIT " ++ p ++ "2",
        .children = select ++ " WHERE parent_id=" ++ p ++ "1 ORDER BY seq,child_id LIMIT " ++ p ++ "2",
        .has_children = "SELECT 1 FROM flows_run_parents WHERE parent_id=" ++ p ++ "1 LIMIT 1",
    };
}
