//! SQLite composition for independently pinned Control and engine catalogs.
const std = @import("std");
const db = @import("../database.zig");
const bridge = @import("engine_projection.zig");
const projection = @import("engine_projection_graph.zig");
const supervisor = @import("engine_supervisor.zig");
const recovery = @import("engine_supervisor_recovery.zig");
const evidence = @import("engine_supervisor_evidence.zig");
const upstream = @import("../journal_upstream_store.zig");
const journal = @import("model.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = recovery.Error;

pub const Catalogs = struct {
    pair: recovery.CatalogPair,
    admission: recovery.Admission,
    control_catalog: evidence.ControlCatalog,
    inventory: Inventory,
    native: supervisor.sql.Engine,
    graph_reader: projection.sql.Reader,
    history: bridge.sql.Reader,
    destination: bridge.sql.Destination,

    /// The embedding host holds and attests the independent physical
    /// connections. All native reads share the supplied read-only engine
    /// connection. Inventory, history and publication share one Control store.
    pub fn init(
        pair: recovery.CatalogPair,
        admission: recovery.Admission,
        control_catalog: evidence.ControlCatalog,
        control: upstream.Store,
        engine: upstream.Store,
        services: upstream.AppendServices,
    ) Error!Catalogs {
        try pair.validate();
        if (control.writer.client.context == engine.writer.client.context) return error.CatalogAlias;
        if (engine.writer.client.dialect != .sqlite or !engine.writer.client.read_only or
            control.writer.client.dialect != .sqlite or control.writer.client.read_only) return error.ReadFailed;
        const archive: bridge.sql.Reader = .{ .engine = engine };
        return .{
            .pair = pair,
            .admission = admission,
            .control_catalog = control_catalog,
            .inventory = .{ .writer = control.writer },
            .native = .{ .reader = archive },
            .graph_reader = .{ .archive = archive },
            .history = .{ .engine = control, .generation_mode = .legacy_unrewindable },
            .destination = .{ .control = control, .services = services },
        };
    }

    pub fn options(catalogs: *const Catalogs) recovery.Options {
        return .{
            .pair = catalogs.pair,
            .admission = catalogs.admission,
            .inventory = catalogs.inventory.service(),
            .control = catalogs.control_catalog,
            .native = catalogs.native.catalog(),
            .topology = catalogs.graph_reader.catalog(),
            .source = catalogs.graph_reader.source(),
            .markers = .{
                .history = catalogs.history.service(),
                .destination = catalogs.destination.service(),
                .digest = catalogs.destination.services.digest,
            },
        };
    }
};

pub const Inventory = struct {
    writer: *db.DurableWriter,

    pub fn service(inventory: *const Inventory) recovery.Inventory {
        return .{ .context = inventory, .page = load };
    }

    fn load(context: ?*const anyopaque, arena: Allocator, io: Io, cursor: recovery.Cursor, limit: usize) bridge.Error!recovery.Page {
        const inventory: *const Inventory = @ptrCast(@alignCast(context orelse return error.ReadFailed));
        try io.checkCancel();
        if (inventory.writer.client.dialect != .sqlite) return error.ReadFailed;
        if (limit == 0 or limit > recovery.page_size) return error.InvalidEvent;
        if (cursor == .done) return .{ .entries = &.{}, .through = null, .has_more = false };
        const args: []const db.Value = &.{
            if (cursor == .next) .{ .integer = cursor.next.after } else .{ .integer = 0 },
            if (cursor == .next) .{ .integer = cursor.next.through } else .null,
            .{ .integer = @intCast(limit + 1) },
        };
        var rows: Rows = .{ .arena = arena, .cap = limit + 1 };
        const statement =
            "WITH boundary(mark) AS (SELECT COALESCE(?2,(SELECT MAX(rowid) FROM flows_runs)))," ++
            " batch(position, id) AS (SELECT r.rowid,r.run_id FROM flows_runs r WHERE r.rowid>?1" ++
            " AND r.rowid<=(SELECT mark FROM boundary) ORDER BY r.rowid LIMIT ?3)" ++
            " SELECT mark,position,id FROM boundary LEFT JOIN batch ON 1 ORDER BY position";
        inventory.writer.query(statement, args, .{ .context = &rows, .row = Rows.read }) catch |err| return switch (err) {
            error.Canceled, error.OutOfMemory => |host| host,
            error.InvalidStatement, error.Schema => error.DecodeFailed,
            else => error.ReadFailed,
        };
        if (!rows.seen) return error.DecodeFailed;
        return .{
            .entries = rows.entries.items[0..@min(limit, rows.entries.items.len)],
            .through = rows.through,
            .has_more = rows.entries.items.len > limit,
        };
    }
};

const Rows = struct {
    arena: Allocator,
    cap: usize,
    seen: bool = false,
    through: ?u53 = null,
    entries: std.ArrayList(recovery.Candidate) = .empty,

    fn read(context: ?*anyopaque, columns: []const db.Field) db.DatabaseError!void {
        const rows: *Rows = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (columns.len != 3 or rows.entries.items.len >= rows.cap) return error.InvalidStatement;
        const through = if (columns[0].value == .null) null else try key(columns[0].value);
        if (rows.seen and rows.through != through) return error.InvalidStatement;
        rows.seen = true;
        rows.through = through;
        if (columns[1].value == .null and columns[2].value == .null and rows.entries.items.len == 0) return;
        if (columns[2].value != .text) return error.InvalidStatement;
        const id = columns[2].value.text;
        _ = journal.identifierLength(id) catch return error.InvalidStatement;
        try rows.entries.append(rows.arena, .{ .key = try key(columns[1].value), .id = try rows.arena.dupe(u8, id) });
    }
};

fn key(value: db.Value) db.DatabaseError!u53 {
    if (value != .integer or value.integer <= 0 or value.integer > std.math.maxInt(u53)) return error.InvalidStatement;
    return @intCast(value.integer);
}
