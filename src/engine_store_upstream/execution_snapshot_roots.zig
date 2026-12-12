//! Cross-store execution liveness and verified snapshot roots for retention.
const std = @import("std");
const crypto = @import("../crypto.zig");
const db = @import("../database.zig");
const scan = @import("retention_scan.zig");

const Allocator = std.mem.Allocator;
const DbError = db.DatabaseError;
pub const error_tag = "@smthrs/cli/SnapshotRootError";
pub const Error = DbError || error{ InvalidLiveExecutionSnapshotState, InvalidLiveExecutionSnapshotIdentity };
pub const testing = @import("execution_snapshot_roots_conformance.zig");

pub const Result = struct {
    arena: std.heap.ArenaAllocator,
    run_ids: []const []const u8,
    digests: []const []const u8,

    pub fn deinit(result: *Result) void {
        result.arena.deinit();
        result.* = undefined;
    }
};

const Row = struct { id: []const u8, status: []const u8, state_json: ?[]const u8 };
const Parents = std.StringArrayHashMapUnmanaged(void);
const Json = std.json.Value;

pub fn live(allocator: Allocator, stores: []const *db.DurableWriter) Error!Result {
    var memory: std.heap.ArenaAllocator = .init(allocator);
    errdefer memory.deinit();
    const arena = memory.allocator();
    var read: Reader = .{ .arena = arena };
    for (stores) |writer| {
        var pass: Pass = .{ .scope = .init(allocator) };
        defer pass.scope.deinit();
        const body: db.Body = .{ .context = &pass, .run = Pass.run };
        if (writer.client.read_only) try writer.readSnapshot(body) else try writer.write(body);
        try read.join(pass.result);
    }

    var reachable: Parents = .empty;
    var pending: std.ArrayList([]const u8) = .empty;
    for (read.rows.items) |row| if (!terminal(row.status)) try pending.append(arena, row.id);
    while (pending.pop()) |id| {
        if ((try reachable.getOrPut(arena, id)).found_existing) continue;
        if (read.parents.get(id)) |parents| try pending.appendSlice(arena, parents.keys());
    }

    var digests: std.StringArrayHashMapUnmanaged(void) = .empty;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    for (read.rows.items) |row| {
        if (!reachable.contains(row.id)) continue;
        const serialized = row.state_json orelse continue;
        _ = scratch.reset(.retain_capacity);
        const state = std.json.parseFromSliceLeaky(Json, scratch.allocator(), serialized, .{ .duplicate_field_behavior = .use_last }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidLiveExecutionSnapshotState,
        };
        if (state != .object) return error.InvalidLiveExecutionSnapshotState;
        const entry = state.object.get("executionDigest") orelse continue;
        if (entry != .string) return error.InvalidLiveExecutionSnapshotIdentity;
        _ = crypto.parseDigest(entry.string) catch return error.InvalidLiveExecutionSnapshotIdentity;
        const slot = try digests.getOrPut(arena, entry.string);
        if (!slot.found_existing) slot.key_ptr.* = try arena.dupe(u8, entry.string);
    }
    return .{ .arena = memory, .run_ids = reachable.keys(), .digests = digests.keys() };
}

const Pass = struct {
    scope: std.heap.ArenaAllocator,
    result: Reader = undefined,

    fn run(context: ?*anyopaque, tx: *db.Transaction) DbError!void {
        const pass: *Pass = @ptrCast(@alignCast(context orelse return error.Schema));
        _ = pass.scope.reset(.retain_capacity);
        pass.result = .{ .arena = pass.scope.allocator() };
        try pass.result.read(tx);
    }
};

const Reader = struct {
    arena: Allocator,
    rows: std.ArrayList(Row) = .empty,
    parents: std.StringHashMapUnmanaged(Parents) = .empty,

    fn join(reader: *Reader, source: Reader) Allocator.Error!void {
        for (source.rows.items) |row| {
            try reader.rows.append(reader.arena, .{
                .id = try reader.arena.dupe(u8, row.id),
                .status = try reader.arena.dupe(u8, row.status),
                .state_json = if (row.state_json) |bytes| try reader.arena.dupe(u8, bytes) else null,
            });
        }
        var all = source.parents.iterator();
        while (all.next()) |entry| for (entry.value_ptr.keys()) |parent| try reader.edge(entry.key_ptr.*, parent);
    }

    fn read(state: *Reader, tx: *db.Transaction) DbError!void {
        var scratch: std.heap.ArenaAllocator = .init(state.arena);
        defer scratch.deinit();
        const catalog = try scan.catalog(scratch.allocator(), tx);
        if (!catalog.contains("flows_runs")) return;
        const column_sql = switch (tx.writer.client.dialect) {
            .sqlite => "SELECT 1 FROM pragma_table_info('flows_runs') WHERE name='state_json'",
            .postgres => "SELECT 1 FROM information_schema.columns WHERE table_schema=current_schema() " ++
                "AND table_name='flows_runs' AND column_name='state_json'",
        };
        var has_state = false;
        _ = try tx.execute(column_sql, &.{}, .{ .context = &has_state, .row = one });
        const rows_sql = if (has_state)
            "SELECT run_id,status,parent_run_id,state_json FROM flows_runs"
        else
            "SELECT run_id,status,parent_run_id,NULL FROM flows_runs";
        _ = try tx.execute(rows_sql, &.{}, .{ .context = state, .row = runRow });
        if (catalog.contains("flows_run_parents")) {
            _ = try tx.execute("SELECT child_id,parent_id FROM flows_run_parents", &.{}, .{ .context = state, .row = edgeRow });
        }
    }

    fn one(context: ?*anyopaque, fields: []const db.Field) DbError!void {
        const present: *bool = @ptrCast(@alignCast(context orelse return error.Schema));
        if (present.* or fields.len != 1 or fields[0].value != .integer or fields[0].value.integer != 1) return error.Schema;
        present.* = true;
    }

    fn runRow(context: ?*anyopaque, fields: []const db.Field) DbError!void {
        const reader: *Reader = @ptrCast(@alignCast(context orelse return error.Schema));
        if (fields.len != 4 or fields[0].value != .text or fields[1].value != .text) return error.Schema;
        const id = fields[0].value.text;
        const status = fields[1].value.text;
        switch (fields[2].value) {
            .text => |parent| try reader.edge(id, parent),
            .null => {},
            else => return error.Schema,
        }
        const serialized = switch (fields[3].value) {
            .text => |bytes| try reader.arena.dupe(u8, bytes),
            .null => null,
            else => return error.Schema,
        };
        try reader.rows.append(reader.arena, .{
            .id = try reader.arena.dupe(u8, id),
            .status = try reader.arena.dupe(u8, status),
            .state_json = serialized,
        });
    }

    fn edgeRow(context: ?*anyopaque, fields: []const db.Field) DbError!void {
        const reader: *Reader = @ptrCast(@alignCast(context orelse return error.Schema));
        if (fields.len != 2 or fields[0].value != .text or fields[1].value != .text) return error.Schema;
        try reader.edge(fields[0].value.text, fields[1].value.text);
    }

    fn edge(reader: *Reader, child: []const u8, parent: []const u8) Allocator.Error!void {
        const slot = try reader.parents.getOrPut(reader.arena, child);
        if (!slot.found_existing) {
            slot.key_ptr.* = try reader.arena.dupe(u8, child);
            slot.value_ptr.* = .empty;
        }
        const relation = try slot.value_ptr.getOrPut(reader.arena, parent);
        if (!relation.found_existing) relation.key_ptr.* = try reader.arena.dupe(u8, parent);
    }
};

fn terminal(status: []const u8) bool {
    return std.mem.eql(u8, "completed", status) or std.mem.eql(u8, "failed", status) or std.mem.eql(u8, "cancelled", status);
}
