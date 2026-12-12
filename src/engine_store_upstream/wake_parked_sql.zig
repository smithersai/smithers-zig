//! Bounded WaitingRunStatements pages over the existing parked-run index.
const std = @import("std");
const db = @import("../database.zig");
const wake = @import("wake_bus.zig");
const runs = @import("../run_store_upstream/model.zig");

const Allocator = std.mem.Allocator;
pub const Error = db.DatabaseError || error{InvalidWaitingPage};
pub const default_limit = 64;
pub const maximum_limit = 1024;
pub const max_request_bytes = 1024 * 1024;
pub const Filter = struct {
    reason: ?[]const u8 = null,
    due_before_ms: ?i64 = null,
    cancel_requested: bool = false,
    has_children: bool = false,
};
pub const Options = struct {
    limit: usize = default_limit,
    after_run_id: ?[]const u8 = null,
    include_request: bool = true,
};
pub const Row = struct {
    run_id: []const u8,
    reason: []const u8,
    wake_at_ms: ?i64,
    token: ?[]const u8,
    request: ?std.json.Value,
};
pub const Page = struct {
    arena: std.heap.ArenaAllocator,
    rows: []const Row,
    next_after_run_id: ?[]const u8,
    skipped: usize,

    pub fn deinit(page: *Page) void {
        page.arena.deinit();
        page.* = undefined;
    }
};

pub const Store = struct {
    writer: *db.DurableWriter,

    pub fn page(store: Store, allocator: Allocator, filter: Filter, options: Options) Error!Page {
        if (options.limit == 0 or options.limit > maximum_limit) return error.InvalidWaitingPage;
        if (options.after_run_id) |after| if (!cursorText(after)) return error.InvalidWaitingPage;
        if (filter.reason) |reason| if (!wake.validId(reason)) return error.InvalidWaitingPage;
        if (filter.due_before_ms) |due| if (!runs.validTime(due)) return error.InvalidWaitingPage;

        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        var statement: Statement = .{ .allocator = arena.allocator(), .dialect = store.writer.client.dialect };
        const bytes = try statement.build(filter, options);
        var captured: Capture = .{ .allocator = arena.allocator(), .limit = options.limit };
        try store.writer.query(bytes, statement.args[0..statement.len], .{ .context = &captured, .row = Capture.row });
        return .{
            .arena = arena,
            .rows = captured.rows.items,
            .next_after_run_id = if (captured.visited == options.limit) captured.last else null,
            .skipped = captured.visited - captured.rows.items.len,
        };
    }
};

const Statement = struct {
    allocator: Allocator,
    dialect: db.Dialect,
    sql: std.ArrayList(u8) = .empty,
    args: [4]db.Value = undefined,
    len: usize = 0,

    fn add(statement: *Statement, text: []const u8) Allocator.Error!void {
        try statement.sql.appendSlice(statement.allocator, text);
    }

    fn bind(statement: *Statement, clause: []const u8, value: db.Value) Allocator.Error!void {
        try statement.add(clause);
        statement.args[statement.len] = value;
        statement.len += 1;
        const marker: u8 = if (statement.dialect == .sqlite) '?' else '$';
        const index: u8 = @intCast(statement.len);
        try statement.add(&.{ marker, '0' + index });
    }

    fn build(statement: *Statement, filter: Filter, options: Options) Allocator.Error![]const u8 {
        try statement.add("SELECT run_id, waiting_reason, waiting_wake_at_ms, waiting_token, ");
        if (options.include_request) {
            const size = if (statement.dialect == .sqlite)
                "length(CAST(waiting_request AS BLOB))"
            else
                "octet_length(waiting_request)";
            try statement.add("CASE WHEN ");
            try statement.add(size);
            try statement.add(" <= " ++ std.fmt.comptimePrint("{d}", .{max_request_bytes}) ++ " THEN waiting_request END");
        } else try statement.add("NULL");
        try statement.add(" FROM flows_runs WHERE waiting_reason IS NOT NULL AND status NOT IN ('completed','failed','cancelled')");
        if (filter.reason) |reason| try statement.bind(" AND waiting_reason = ", .{ .text = reason });
        if (filter.due_before_ms) |due| try statement.bind(" AND waiting_wake_at_ms IS NOT NULL AND waiting_wake_at_ms <= ", .{ .integer = due });
        if (filter.cancel_requested) try statement.add(" AND cancel_requested_at_ms IS NOT NULL");
        if (filter.has_children) try statement.add(" AND EXISTS (SELECT 1 FROM flows_run_parents WHERE flows_run_parents.parent_id = flows_runs.run_id)");
        if (options.after_run_id) |after| try statement.bind(" AND run_id > ", .{ .text = after });
        try statement.bind(" ORDER BY run_id LIMIT ", .{ .integer = @intCast(options.limit) });
        return statement.sql.items;
    }
};

const Capture = struct {
    allocator: Allocator,
    limit: usize,
    visited: usize = 0,
    last: ?[]const u8 = null,
    rows: std.ArrayList(Row) = .empty,

    fn row(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const capture: *Capture = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fields.len != 5 or capture.visited >= capture.limit or fields[0].value != .text or
            !cursorText(fields[0].value.text)) return error.Schema;
        const id = fields[0].value.text;
        capture.visited += 1;
        // The raw cursor includes refused result rows. An all-malformed
        // page can still advance to the next parked run.
        if (capture.visited == capture.limit) capture.last = try capture.allocator.dupe(u8, id);
        if (!wake.validId(id) or fields[1].value != .text or !wake.validId(fields[1].value.text)) return;
        const due: ?i64 = switch (fields[2].value) {
            .null => null,
            .integer => |time| if (runs.validTime(time)) time else return,
            else => return,
        };
        const token: ?[]const u8 = switch (fields[3].value) {
            .null => null,
            .text => |value| if (wake.validId(value)) try capture.allocator.dupe(u8, value) else return,
            else => return,
        };
        const question: ?std.json.Value = switch (fields[4].value) {
            .null => null,
            .text => |json| try decodeRequest(capture.allocator, json),
            else => return,
        };
        try capture.rows.append(capture.allocator, .{
            .run_id = try capture.allocator.dupe(u8, id),
            .reason = try capture.allocator.dupe(u8, fields[1].value.text),
            .wake_at_ms = due,
            .token = token,
            .request = question,
        });
    }
};

fn decodeRequest(allocator: Allocator, bytes: []const u8) Allocator.Error!?std.json.Value {
    if (bytes.len > max_request_bytes) return null;
    return std.json.parseFromSliceLeaky(std.json.Value, allocator, bytes, .{
        .allocate = .alloc_always,
        .duplicate_field_behavior = .use_last,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
}

fn cursorText(id: []const u8) bool {
    return id.len == 0 or wake.validId(id);
}
