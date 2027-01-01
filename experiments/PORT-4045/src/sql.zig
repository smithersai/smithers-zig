//! The best answer on the current stack: every filter and aggregate in SQL.
//! The same statements run with or without the optional expression indexes.
const std = @import("std");
const smithers = @import("smithers");
const cause = @import("cause.zig");
const filter = @import("filter.zig");
const State = @import("state.zig").State;
const database = smithers.database;
const protocol = smithers.control.protocol;
const read = smithers.control.read;
const Allocator = std.mem.Allocator;
const Filter = filter.Filter;
const Board = filter.Board;

const doc = "CAST(payload AS TEXT)";
const body = "json_extract(" ++ doc ++ ",'$.stateJson')";
const created = "json_extract(" ++ doc ++ ",'$.createdAtMs')";
const launch = "COALESCE(json_type(" ++ doc ++ ",'$.launch'),'null')";
const source = "(" ++ launch ++ "='null')";
const sequence = "COALESCE(json_extract(" ++ doc ++ ",'$.launch.sequence'),0)";
/// Source then admission sequence as one integer. Sequences stay below 2^53.
const rank = "((" ++ source ++ "<<53)|" ++ sequence ++ ")";
const run_id = "json_extract(" ++ doc ++ ",'$.runId')";
const stored = "json_extract(" ++ doc ++ ",'$.snapshot.status')";
/// An unknown status has no branch, so a damaged row evaluates to NULL.
const status = "CASE " ++ stored ++ " WHEN 'pending' THEN 'accepted' WHEN 'suspended' THEN " ++
    "CASE WHEN json_extract(" ++ doc ++ ",'$.waiting.reason')='approval' THEN 'waiting-approval' ELSE 'parked' END " ++
    "WHEN 'running' THEN 'running' WHEN 'completed' THEN 'completed' WHEN 'failed' THEN 'failed' WHEN 'cancelled' THEN 'cancelled' END";
const flow = "COALESCE(json_extract(" ++ body ++ ",'$.flowId'),json_extract(" ++ body ++ ",'$.flowName'))";
const failure = "(" ++ body ++ "->'$.failure')";
const rows = "id >= 'run-store/' AND id < 'run-store0'";
const tail = " WHERE " ++ rows;
const key = created ++ "," ++ rank ++ "," ++ run_id;

pub const install = [_][]const u8{
    "CREATE INDEX IF NOT EXISTS experiment_runs_by_status ON smithers_native_state(" ++ status ++ "," ++ key ++ "," ++ flow ++ "," ++ failure ++ ") WHERE " ++ rows,
    "CREATE INDEX IF NOT EXISTS experiment_runs_by_time ON smithers_native_state(" ++ key ++ ") WHERE " ++ rows,
    "CREATE INDEX IF NOT EXISTS experiment_runs_by_flow ON smithers_native_state(" ++ flow ++ "," ++ status ++ "," ++ key ++ ") WHERE " ++ rows,
    "CREATE INDEX IF NOT EXISTS experiment_runs_by_admission ON smithers_native_state(" ++ rank ++ "," ++ created ++ "," ++ run_id ++ ") WHERE " ++ rows,
};

/// Left alone, the planner prefers the id range on the primary key, so each
/// query names its index. Without the indexes one table pass is cheapest.
const Path = enum { by_status, by_time, by_flow, by_admission };

const Statement = struct {
    arena: Allocator,
    indexed: bool,
    text: std.ArrayList(u8) = .empty,
    args: std.ArrayList(database.Value) = .empty,

    fn add(statement: *Statement, text: []const u8) Allocator.Error!void {
        try statement.text.appendSlice(statement.arena, text);
    }

    fn from(statement: *Statement, path: Path) Allocator.Error!void {
        if (statement.indexed)
            try statement.text.print(statement.arena, " FROM smithers_native_state INDEXED BY experiment_runs_{t}", .{path})
        else
            try statement.add(" FROM smithers_native_state NOT INDEXED");
        try statement.add(tail);
    }

    fn bind(statement: *Statement, value: database.Value) Allocator.Error!void {
        try statement.args.append(statement.arena, value);
        try statement.text.print(statement.arena, "?{d}", .{statement.args.items.len});
    }

    fn window(statement: *Statement, wanted: Filter) Allocator.Error!void {
        if (wanted.since) |limit| {
            try statement.add(" AND " ++ created ++ ">=");
            try statement.bind(.{ .real = limit });
        }
        if (wanted.until) |limit| {
            try statement.add(" AND " ++ created ++ "<");
            try statement.bind(.{ .real = limit });
        }
    }

    fn matching(statement: *Statement, wanted: Filter) Allocator.Error!void {
        if (wanted.status) |value| {
            try statement.add(" AND " ++ status ++ "=");
            try statement.bind(.{ .text = @tagName(value) });
        }
        if (wanted.flow) |value| {
            try statement.add(" AND " ++ flow ++ "=");
            try statement.bind(.{ .text = value });
        }
    }

    /// The row comparison is exact but SQLite does not seek an expression
    /// index with it. The bound on the leading expression supplies the seek.
    fn after(statement: *Statement, position: protocol.Key, order: ?protocol.Order) Allocator.Error!void {
        const at: database.Value = .{ .integer = @intCast(position.createdAt) };
        const place: database.Value = .{ .integer = @as(i64, position.source) << 53 | @as(i64, @intCast(position.sequence)) };
        const text: database.Value = .{ .text = position.runId };
        if (order) |direction| {
            const newest = direction == .newest;
            try statement.add(" AND " ++ created);
            try statement.add(if (newest) "<=" else ">=");
            try statement.bind(at);
            try statement.add(" AND (" ++ created ++ "," ++ rank ++ "," ++ run_id ++ ")");
            try statement.add(if (newest) "<" else ">");
            try statement.tuple(.{ at, place, text });
        } else {
            try statement.add(" AND " ++ rank ++ ">=");
            try statement.bind(place);
            try statement.add(" AND (" ++ rank ++ "," ++ created ++ "," ++ run_id ++ ")>");
            try statement.tuple(.{ place, at, text });
        }
    }

    fn tuple(statement: *Statement, values: [3]database.Value) Allocator.Error!void {
        for (values, [_][]const u8{ "(", ",", "," }) |value, separator| {
            try statement.add(separator);
            try statement.bind(value);
        }
        try statement.add(")");
    }

    fn run(statement: *Statement, state: *State, sink: database.RowSink) filter.CatalogError!void {
        state.writer.query(statement.text.items, statement.args.items, sink) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.Canceled => error.Canceled,
            else => error.PersistenceFailed,
        };
    }
};

pub const Pushdown = struct {
    state: *State,
    indexed: bool,

    pub fn detect(state: *State) !Pushdown {
        return .{ .state = state, .indexed = try state.integer("SELECT count(*) FROM sqlite_schema WHERE type = 'index' AND name GLOB 'experiment_runs_by_*'") == 4 };
    }

    fn begin(engine: Pushdown, arena: Allocator) Statement {
        return .{ .arena = arena, .indexed = engine.indexed };
    }

    fn ordered(order: ?protocol.Order) Path {
        return if (order == null) .by_admission else .by_time;
    }

    fn path(wanted: Filter, otherwise: Path) Path {
        if (wanted.flow != null) return .by_flow;
        return if (wanted.status != null) .by_status else otherwise;
    }

    /// SQL answers a filter or a count without the original reader seeing every
    /// row, so refuse when any row lacks a readable status or flow.
    fn requireReadable(engine: Pushdown, arena: Allocator) filter.CatalogError!void {
        var damaged = engine.begin(arena);
        try damaged.add("SELECT EXISTS(SELECT 1");
        if (engine.indexed) {
            try damaged.from(.by_status);
            try damaged.add(" AND " ++ status ++ " IS NULL) OR EXISTS(SELECT 1");
            try damaged.from(.by_flow);
            try damaged.add(" AND " ++ flow ++ " IS NULL)");
        } else {
            try damaged.from(.by_status);
            try damaged.add(" AND (" ++ status ++ " IS NULL OR " ++ flow ++ " IS NULL))");
        }
        var found: Number = .{};
        try damaged.run(engine.state, .{ .context = &found, .row = Number.collect });
        if (found.value != 0) return error.PersistenceFailed;
    }

    pub fn count(engine: Pushdown, arena: Allocator, wanted: Filter) filter.CatalogError!u64 {
        if (wanted.impossible) return 0;
        try engine.requireReadable(arena);
        var statement = engine.begin(arena);
        try statement.add("SELECT count(*)");
        try statement.from(path(wanted, .by_time));
        try statement.window(wanted);
        try statement.matching(wanted);
        var total: Number = .{};
        try statement.run(engine.state, .{ .context = &total, .row = Number.collect });
        return @intCast(total.value);
    }

    pub fn page(engine: Pushdown, arena: Allocator, wanted: Filter, query: read.Query) filter.CatalogError!read.Page {
        if (wanted.impossible) return .{ .entries = &.{}, .has_more = false };
        if (wanted.status != null or wanted.flow != null) try engine.requireReadable(arena);
        var statement = engine.begin(arena);
        try statement.add("SELECT " ++ created ++ "," ++ source ++ "," ++ sequence ++ "," ++ run_id ++ ",json_extract(" ++ doc ++ ",'$.launch.actor.id'),json_extract(" ++ doc ++ ",'$.launch.actor.kind')");
        try statement.from(path(wanted, ordered(query.order)));
        try statement.window(wanted);
        try statement.matching(wanted);
        if (query.after) |position| try statement.after(position, query.order);
        try statement.add(if (query.order) |order| switch (order) {
            .newest => " ORDER BY " ++ created ++ " DESC," ++ rank ++ " DESC," ++ run_id ++ " DESC",
            .oldest => " ORDER BY " ++ key,
        } else " ORDER BY " ++ rank ++ "," ++ created ++ "," ++ run_id);
        try statement.add(" LIMIT ");
        try statement.bind(.{ .integer = @intCast(query.limit) });
        var found: Entries = .{ .arena = arena };
        try statement.run(engine.state, .{ .context = &found, .row = Entries.collect });
        const entries = found.list.items;
        if (entries.len < query.limit) return .{ .entries = entries, .has_more = false };
        var rest = engine.begin(arena);
        try rest.add("SELECT EXISTS(SELECT 1");
        try rest.from(ordered(query.order));
        try rest.window(wanted);
        try rest.after(entries[entries.len - 1].key, query.order);
        try rest.add(")");
        var more: Number = .{};
        try rest.run(engine.state, .{ .context = &more, .row = Number.collect });
        return .{ .entries = entries, .has_more = more.value != 0 };
    }

    pub fn board(engine: Pushdown, arena: Allocator) filter.CatalogError!Board {
        var fold: Fold = .{ .arena = arena };
        var totals = engine.begin(arena);
        try totals.add("SELECT " ++ flow ++ "," ++ status ++ ",count(*)");
        try totals.from(.by_flow);
        try totals.add(" GROUP BY 1,2");
        try totals.run(engine.state, .{ .context = &fold, .row = Fold.total });
        var failed = engine.begin(arena);
        try failed.add("SELECT " ++ run_id ++ "," ++ flow ++ "," ++ failure);
        try failed.from(.by_status);
        try failed.add(" AND " ++ status ++ "='failed' ORDER BY " ++ key);
        try failed.run(engine.state, .{ .context = &fold, .row = Fold.failed });
        var waiting = engine.begin(arena);
        try waiting.add("SELECT " ++ run_id ++ "," ++ flow ++ "," ++ created);
        try waiting.from(.by_status);
        try waiting.add(" AND " ++ status ++ "='waiting-approval' ORDER BY " ++ key ++ " LIMIT ");
        try waiting.bind(.{ .integer = Board.top_waits });
        try waiting.run(engine.state, .{ .context = &fold, .row = Fold.wait });
        return fold.finish();
    }
};

const Number = struct {
    value: i64 = 0,

    fn collect(context: ?*anyopaque, fields: []const database.Field) database.DatabaseError!void {
        const number: *Number = @ptrCast(@alignCast(context.?));
        number.value = fields[0].value.integer;
    }
};

const Entries = struct {
    arena: Allocator,
    list: std.ArrayList(read.Entry) = .empty,

    fn collect(context: ?*anyopaque, fields: []const database.Field) database.DatabaseError!void {
        const entries: *Entries = @ptrCast(@alignCast(context.?));
        for (fields[0..3]) |field| if (field.value != .integer or field.value.integer < 0) return error.Schema;
        if (fields[3].value != .text) return error.Schema;
        const arena = entries.arena;
        try entries.list.append(arena, .{
            .key = .{
                .createdAt = @intCast(fields[0].value.integer),
                .source = @intCast(fields[1].value.integer),
                .sequence = @intCast(fields[2].value.integer),
                .runId = try arena.dupe(u8, fields[3].value.text),
            },
            .launched_by = if (fields[4].value == .text and fields[5].value == .text)
                .{ .id = try arena.dupe(u8, fields[4].value.text), .kind = try arena.dupe(u8, fields[5].value.text) }
            else
                null,
        });
    }
};

const Fold = struct {
    arena: Allocator,
    board: Board = .{},
    flows: std.StringArrayHashMapUnmanaged(filter.Counts) = .empty,
    causes: std.StringArrayHashMapUnmanaged(Group) = .empty,
    waits: std.ArrayList(Board.Wait) = .empty,

    const Group = struct { runs: u64 = 0, latest: []const u8 = "", flows: std.StringHashMapUnmanaged(void) = .empty };

    fn of(context: ?*anyopaque) *Fold {
        return @ptrCast(@alignCast(context.?));
    }

    fn total(context: ?*anyopaque, fields: []const database.Field) database.DatabaseError!void {
        const fold = of(context);
        const runs: u64 = @intCast(fields[2].value.integer);
        fold.board.runs += runs;
        const known = if (fields[1].value == .text) std.meta.stringToEnum(filter.Status, fields[1].value.text) else null;
        if (fields[0].value != .text or known == null) {
            fold.board.unreadable += runs;
            return;
        }
        fold.board.statuses[@backingInt(known.?)] += runs;
        const entry = try fold.flows.getOrPut(fold.arena, fields[0].value.text);
        if (!entry.found_existing) {
            entry.key_ptr.* = try fold.arena.dupe(u8, fields[0].value.text);
            entry.value_ptr.* = @splat(0);
        }
        entry.value_ptr[@backingInt(known.?)] += runs;
    }

    fn failed(context: ?*anyopaque, fields: []const database.Field) database.DatabaseError!void {
        const fold = of(context);
        if (fields[0].value != .text or fields[1].value != .text) return;
        var scratch: std.heap.ArenaAllocator = .init(fold.arena);
        defer scratch.deinit();
        const value: std.json.Value = if (fields[2].value == .text)
            std.json.parseFromSliceLeaky(std.json.Value, scratch.allocator(), fields[2].value.text, .{}) catch .null
        else
            .null;
        const text = try cause.label(scratch.allocator(), value);
        const entry = try fold.causes.getOrPut(fold.arena, text);
        if (!entry.found_existing) {
            entry.key_ptr.* = try fold.arena.dupe(u8, text);
            entry.value_ptr.* = .{};
        }
        const group = entry.value_ptr;
        group.runs += 1;
        group.latest = try fold.arena.dupe(u8, fields[0].value.text);
        const spread = try group.flows.getOrPut(fold.arena, fields[1].value.text);
        if (!spread.found_existing) spread.key_ptr.* = try fold.arena.dupe(u8, fields[1].value.text);
    }

    fn wait(context: ?*anyopaque, fields: []const database.Field) database.DatabaseError!void {
        const fold = of(context);
        if (fields[0].value != .text or fields[1].value != .text or fields[2].value != .integer) return;
        try fold.waits.append(fold.arena, .{
            .runId = try fold.arena.dupe(u8, fields[0].value.text),
            .flowId = try fold.arena.dupe(u8, fields[1].value.text),
            .createdAt = @intCast(fields[2].value.integer),
        });
    }

    fn finish(fold: *Fold) Allocator.Error!Board {
        const flows = try fold.arena.alloc(Board.FlowLine, fold.flows.count());
        for (flows, fold.flows.keys(), fold.flows.values()) |*line, name, counts| line.* = .{ .flowId = name, .counts = counts };
        std.mem.sort(Board.FlowLine, flows, {}, Board.flowBefore);
        const causes = try fold.arena.alloc(Board.CauseLine, fold.causes.count());
        for (causes, fold.causes.keys(), fold.causes.values()) |*line, name, group|
            line.* = .{ .cause = name, .runs = group.runs, .flows = group.flows.count(), .latestRunId = group.latest };
        std.mem.sort(Board.CauseLine, causes, {}, Board.causeBefore);
        fold.board.flows = flows;
        fold.board.causes = causes[0..@min(causes.len, Board.top_causes)];
        fold.board.waiting = fold.waits.items;
        return fold.board;
    }
};
