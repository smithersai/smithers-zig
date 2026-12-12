const std = @import("std");
const database = @import("../database.zig");
const model = @import("../journal/model.zig");

const Allocator = std.mem.Allocator;
const Error = model.JournalError;
const DbError = database.DatabaseError;
const Value = database.Value;
const fields = [_][]const u8{ "run_id", "source_id", "event_id", "event_type" };

pub fn read(writer: *database.DurableWriter, allocator: Allocator, options: model.EntriesOptions, max_entry_bytes: usize, max_page_bytes: usize, detail: ?*model.ErrorDetail) Error!model.EntriesPage {
    return readScope(writer, null, allocator, options, max_entry_bytes, max_page_bytes, detail);
}

pub fn readInTransaction(tx: *database.Transaction, allocator: Allocator, options: model.EntriesOptions, max_entry_bytes: usize, max_page_bytes: usize, detail: ?*model.ErrorDetail) Error!model.EntriesPage {
    return readScope(tx.writer, tx, allocator, options, max_entry_bytes, max_page_bytes, detail);
}

fn readScope(writer: *database.DurableWriter, transaction: ?*database.Transaction, allocator: Allocator, options: model.EntriesOptions, max_entry_bytes: usize, max_page_bytes: usize, detail: ?*model.ErrorDetail) Error!model.EntriesPage {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const scratch = arena.allocator();
    var statement: std.Io.Writer.Allocating = .init(allocator);
    defer statement.deinit();
    const types = options.event_types orelse &.{};
    emitQuery(&statement.writer, writer.client.dialect, options.order, types.len) catch return error.OutOfMemory;
    var args: [70]Value = undefined;
    args[0..6].* = .{
        .{ .text = options.run_id },
        .{ .integer = if (options.after) |seq| @intCast(seq) else -1 },
        .{ .integer = @intCast(options.limit + 1) },
        .{ .integer = @intCast(options.limit) },
        .{ .integer = @intCast(max_entry_bytes) },
        .{ .integer = @intCast(max_page_bytes) },
    };
    for (types, args[6 .. 6 + types.len]) |event_type, *argument| argument.* = .{ .text = event_type };

    var projection: Projection = .{ .allocator = scratch, .options = options };
    const sink: database.RowSink = .{ .context = &projection, .row = Projection.accept };
    const parameters = args[0 .. 6 + types.len];
    const query: DbError!void = if (transaction) |tx| scoped: {
        _ = tx.execute(statement.written(), parameters, sink) catch |err| break :scoped err;
    } else writer.query(statement.written(), parameters, sink);
    query catch |err| return switch (err) {
        error.OutOfMemory, error.Canceled => |cause| cause,
        else => error.ReadFailed,
    };
    if (!projection.seen_floor) return error.ReadFailed;
    const more = projection.count > options.limit;
    if (projection.floor) |floor| {
        const next = if (options.after) |after| after + 1 else 0;
        if (next < floor and (options.order == .asc or !more)) {
            if (detail) |out| out.checkpoint_seq = floor;
            return error.Compacted;
        }
    }
    if (projection.issue) |issue| return issue;
    return .{ .arena = arena, .entries = projection.entries.items, .has_more = more };
}

fn emitQuery(output: *std.Io.Writer, dialect: database.Dialect, order: model.EntriesOrder, type_count: usize) std.Io.Writer.Error!void {
    const p = if (dialect == .postgres) "$" else "?";
    const direction = if (order == .asc) "ASC" else "DESC";
    try output.writeAll("WITH page AS (SELECT seq, ");
    try emitWidth(output, dialect, "payload_json");
    try output.writeAll(" + ");
    try emitWidth(output, dialect, "meta_json");
    try output.writeAll(" AS content_bytes, ");
    for (fields, 0..) |field, index| {
        if (index != 0) try output.writeAll(" + ");
        try emitWidth(output, dialect, field);
    }
    try output.writeAll(" AS id_bytes FROM flows_journal_events");
    if (dialect == .sqlite and type_count != 0) try output.writeAll(" INDEXED BY flows_journal_events_run_event_type_idx");
    try output.print(" WHERE run_id = {s}1 AND seq > {s}2", .{ p, p });
    if (type_count != 0) {
        try output.writeAll(" AND event_type IN (");
        for (0..type_count) |index| {
            if (index != 0) try output.writeAll(", ");
            try output.print("{s}{d}", .{ p, index + 7 });
        }
        try output.writeByte(')');
    }
    try output.print(" ORDER BY seq {s} LIMIT {s}3), " ++
        "ranked AS (SELECT seq, content_bytes, ROW_NUMBER() OVER (ORDER BY seq {s}) AS position, " ++
        "SUM(content_bytes + id_bytes) OVER (ORDER BY seq {s} ROWS UNBOUNDED PRECEDING) AS total_bytes FROM page) " ++
        "SELECT floor.boundary, ranked.position, ranked.seq, event.run_id, event.event_id, event.source_id, event.source_seq, " ++
        "event.emitted_at_ms, event.event_type, event.payload_json, event.meta_json " ++
        "FROM (SELECT MAX(seq) AS boundary FROM flows_journal_checkpoints WHERE run_id = {s}1 AND compacted_at_ms IS NOT NULL) AS floor " ++
        "LEFT JOIN ranked ON TRUE LEFT JOIN flows_journal_events AS event ON " ++
        "ranked.position <= {s}4 AND ranked.content_bytes <= {s}5 AND ranked.total_bytes <= {s}6 AND event.run_id = {s}1 AND event.seq = ranked.seq " ++
        "ORDER BY ranked.position ASC", .{ direction, p, direction, direction, p, p, p, p, p });
}

fn emitWidth(output: *std.Io.Writer, dialect: database.Dialect, field: []const u8) std.Io.Writer.Error!void {
    if (dialect == .postgres) return output.print("CAST(octet_length({s}) AS BIGINT)", .{field});
    return output.print("length(CAST({s} AS BLOB))", .{field});
}

const Projection = struct {
    allocator: Allocator,
    options: model.EntriesOptions,
    entries: std.ArrayList(model.Entry) = .empty,
    floor: ?u64 = null,
    count: usize = 0,
    seen_floor: bool = false,
    last: ?u64 = null,
    issue: ?error{ ReadFailed, DecodeFailed } = null,

    fn accept(context: ?*anyopaque, row: []const database.Field) DbError!void {
        const state: *Projection = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (row.len != 11) return error.InvalidStatement;
        const floor = if (row[0].value == .null) null else uint(row[0].value, model.max_sequence) orelse return error.InvalidStatement;
        if (state.seen_floor and floor != state.floor) return error.InvalidStatement;
        state.floor = floor;
        state.seen_floor = true;
        if (row[1].value == .null) {
            if (state.count != 0 or row[2].value != .null) return error.InvalidStatement;
            return;
        }
        state.count += 1;
        if (state.count > state.options.limit + 1 or uint(row[1].value, model.max_entries_limit + 1) != state.count) return error.InvalidStatement;
        // The extra row proves has_more. Its payload is deliberately excluded.
        if (state.count > state.options.limit or state.issue != null) return;
        if (row[3].value == .null) {
            state.issue = error.ReadFailed;
            return;
        }
        const entry = state.decode(row) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.DecodeFailed => {
                state.issue = error.DecodeFailed;
                return;
            },
        };
        try state.entries.append(state.allocator, try entry.clone(state.allocator));
        state.last = entry.seq;
    }

    fn decode(state: *const Projection, row: []const database.Field) (Allocator.Error || error{DecodeFailed})!model.Entry {
        const entry: model.Entry = .{
            .seq = uint(row[2].value, model.max_sequence) orelse return error.DecodeFailed,
            .run_id = identifier(row[3].value) orelse return error.DecodeFailed,
            .event_id = text(row[4].value) orelse return error.DecodeFailed,
            .source_id = identifier(row[5].value) orelse return error.DecodeFailed,
            .source_seq = uint(row[6].value, model.max_sequence) orelse return error.DecodeFailed,
            .emitted_at_ms = uint(row[7].value, model.max_timestamp) orelse return error.DecodeFailed,
            .event_type = identifier(row[8].value) orelse return error.DecodeFailed,
            .payload_json = text(row[9].value) orelse return error.DecodeFailed,
            .meta_json = text(row[10].value) orelse return error.DecodeFailed,
        };
        if (!std.mem.eql(u8, state.options.run_id, entry.run_id) or !state.options.matches(entry) or
            std.mem.indexOfScalar(u8, entry.event_id, 0) != null) return error.DecodeFailed;
        if (state.last) |prior| {
            if (state.options.order == .asc and entry.seq <= prior) return error.DecodeFailed;
            if (state.options.order == .desc and entry.seq >= prior) return error.DecodeFailed;
        }
        if (!try std.json.validate(state.allocator, entry.payload_json) or !try std.json.validate(state.allocator, entry.meta_json)) return error.DecodeFailed;
        return entry;
    }
};

fn uint(value: Value, limit: u64) ?u64 {
    if (value != .integer or value.integer < 0 or value.integer > limit) return null;
    return @intCast(value.integer);
}

fn text(value: Value) ?[]const u8 {
    if (value != .text or !std.unicode.utf8ValidateSlice(value.text)) return null;
    return value.text;
}

fn identifier(value: Value) ?[]const u8 {
    const bytes = text(value) orelse return null;
    _ = model.identifierLength(bytes) catch return null;
    return bytes;
}
