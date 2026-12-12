//! Pinned SharedSqlite receipt tables and their SQLite cell representations.
const std = @import("std");
const db = @import("../database.zig");
const json = @import("../rpc/json.zig");
const wire = @import("sql_wire.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Json = wire.Json;
pub const Error = db.DatabaseError || error{ SqlFrameTooLarge, InvalidSqlProtocol };

pub const Receipt = struct { opened: u64, rows: ?Json };
pub const Store = struct {
    connection: db.SqlClient,
    allocator: Allocator,
    io: Io,

    pub fn initialize(store: Store) db.DatabaseError!void {
        _ = try store.exec("CREATE TABLE IF NOT EXISTS main.shared_sqlite_commits (client TEXT PRIMARY KEY, opened INTEGER NOT NULL, at INTEGER NOT NULL) WITHOUT ROWID", &.{}, null);
        _ = try store.exec("CREATE TABLE IF NOT EXISTS main.shared_sqlite_replies (client TEXT PRIMARY KEY, request INTEGER NOT NULL, rows TEXT NOT NULL) WITHOUT ROWID", &.{}, null);
    }

    /// Caller holds a trusted SQLite transaction on the same app connection.
    pub fn recordOpen(store: Store, client: []const u8, opened: u64, at: i64) db.DatabaseError!void {
        if (opened > wire.max_id or at < 0 or at > wire.max_id) return error.InvalidStatement;
        const changes = try store.exec(
            "INSERT OR REPLACE INTO main.shared_sqlite_commits(client,opened,at) VALUES (?,?,?)",
            &.{ .{ .text = client }, .{ .integer = @intCast(opened) }, .{ .integer = at } },
            null,
        );
        if (changes != 1) return error.InvalidStatement;
    }

    /// Caller records the reply before committing the app transaction.
    pub fn recordReply(store: Store, client: []const u8, request: u64, rows: []const u8) db.DatabaseError!void {
        if (request > wire.max_id) return error.InvalidStatement;
        const changes = try store.exec(
            "INSERT OR REPLACE INTO main.shared_sqlite_replies(client,request,rows) VALUES (?,?,?)",
            &.{ .{ .text = client }, .{ .integer = @intCast(request) }, .{ .text = rows } },
            null,
        );
        if (changes != 1) return error.InvalidStatement;
    }

    /// With the gate held and no transaction open, recover committed state.
    /// Result rows borrow the caller's arena allocator.
    pub fn lookup(store: Store, client: []const u8, request: u64, count: ?usize, limit: usize) db.DatabaseError!?Receipt {
        if (request > wire.max_id) return error.InvalidStatement;
        var result: Read = .{ .allocator = store.allocator, .limit = limit, .count = count };
        _ = try store.exec(
            \\SELECT opened, (SELECT rows FROM main.shared_sqlite_replies WHERE client=? AND request=?)
            \\FROM main.shared_sqlite_commits WHERE client=?
        , &.{ .{ .text = client }, .{ .integer = @intCast(request) }, .{ .text = client } }, .{ .context = &result, .row = Read.take });
        return result.value;
    }

    pub fn forget(store: Store, client: []const u8) db.DatabaseError!void {
        _ = try store.exec("DELETE FROM main.shared_sqlite_commits WHERE client=?", &.{.{ .text = client }}, null);
        _ = try store.exec("DELETE FROM main.shared_sqlite_replies WHERE client=?", &.{.{ .text = client }}, null);
    }

    /// The caller owns the next persisted client name.
    pub fn nextClient(store: Store, after: []const u8) db.DatabaseError!?[]u8 {
        var next: ClientRead = .{ .allocator = store.allocator };
        errdefer if (next.value) |value| store.allocator.free(value);
        _ = try store.exec("SELECT client FROM main.shared_sqlite_commits WHERE client > ? ORDER BY client LIMIT 1", &.{.{ .text = after }}, .{ .context = &next, .row = ClientRead.take });
        return next.value;
    }

    fn exec(store: Store, statement: []const u8, params: []const db.Value, sink: ?db.RowSink) db.DatabaseError!u64 {
        return store.connection.execute(store.allocator, store.io, statement, params, sink);
    }
};

const ClientRead = struct {
    allocator: Allocator,
    value: ?[]u8 = null,

    fn take(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const read: *ClientRead = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (read.value != null or fields.len != 1 or fields[0].value != .text) return error.InvalidStatement;
        const client = fields[0].value.text;
        if (!wire.validName(client) or std.mem.findScalar(u8, client, '/') != null) return error.InvalidStatement;
        read.value = try read.allocator.dupe(u8, client);
    }
};

const Read = struct {
    allocator: Allocator,
    limit: usize,
    count: ?usize,
    value: ?Receipt = null,

    fn take(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const read: *Read = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (read.value != null or fields.len != 2 or fields[0].value != .integer) return error.InvalidStatement;
        const opened = fields[0].value.integer;
        if (opened < 0 or opened > wire.max_id) return error.InvalidStatement;
        const rows: ?Json = switch (fields[1].value) {
            .null => null,
            .text => |bytes| try read.parse(bytes),
            else => return error.InvalidStatement,
        };
        read.value = .{ .opened = @intCast(opened), .rows = rows };
    }

    fn parse(read: *Read, bytes: []const u8) db.DatabaseError!Json {
        json.preflight(read.allocator, bytes, .{ .max_frame = read.limit, .max_depth = 12 }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidStatement,
        };
        const rows = std.json.parseFromSliceLeaky(Json, read.allocator, bytes, .{ .allocate = .alloc_always }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidStatement,
        };
        if (read.count) |count| {
            if (rows != .array or rows.array.items.len != count) return error.InvalidStatement;
            for (rows.array.items) |group| if (!wire.validRows(group)) return error.InvalidStatement;
        } else if (!wire.validRows(rows)) return error.InvalidStatement;
        return rows;
    }
};

/// Collects owned rows into a request arena under a shared byte budget.
pub const Collector = struct {
    allocator: Allocator,
    remaining: *usize,
    rows: std.json.Array,
    over_limit: bool = false,

    pub fn init(allocator: Allocator, remaining: *usize) Collector {
        return .{ .allocator = allocator, .remaining = remaining, .rows = .init(allocator) };
    }

    pub fn sink(collector: *Collector) db.RowSink {
        return .{ .context = collector, .row = receive };
    }

    fn receive(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const collector: *Collector = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        try collector.spend(1);
        var row: std.json.ObjectMap = .empty;
        for (fields) |field| {
            try collector.spend(field.name.len +| 3);
            if (!std.unicode.utf8ValidateSlice(field.name)) return error.InvalidStatement;
            const name = try collector.allocator.dupe(u8, field.name);
            try row.put(collector.allocator, name, try collector.value(field.value));
        }
        try collector.rows.append(.{ .object = row });
    }

    fn spend(collector: *Collector, amount: usize) db.DatabaseError!void {
        if (amount > collector.remaining.*) {
            collector.over_limit = true;
            return error.InvalidStatement;
        }
        collector.remaining.* -= amount;
    }

    fn value(collector: *Collector, field: db.Value) db.DatabaseError!Json {
        const allocator = collector.allocator;
        switch (field) {
            .null => {
                try collector.spend(4);
                return .null;
            },
            .integer => |integer| {
                try collector.spend(24);
                if (integer >= -wire.max_id and integer <= wire.max_id) return .{ .integer = integer };
                const value_text = try std.fmt.allocPrint(allocator, "{d}", .{integer});
                return tag(allocator, "integer", .{ .string = value_text });
            },
            .real => |number| {
                try collector.spend(28);
                if (std.math.isFinite(number)) return .{ .float = number };
                return tag(allocator, "real", .{ .string = if (std.math.isNan(number)) "NaN" else if (number < 0) "-Infinity" else "Infinity" });
            },
            .text => |text| {
                try collector.spend(text.len +| 2);
                if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidStatement;
                return .{ .string = try allocator.dupe(u8, text) };
            },
            .blob => |bytes| {
                try collector.spend((bytes.len *| 4) +| 12);
                var result = try std.json.Array.initCapacity(allocator, bytes.len);
                for (bytes) |byte| result.appendAssumeCapacity(.{ .integer = byte });
                return tag(allocator, "blob", .{ .array = result });
            },
        }
    }
};

fn tag(allocator: Allocator, key: []const u8, value: Json) Allocator.Error!Json {
    var object: std.json.ObjectMap = .empty;
    try object.put(allocator, key, value);
    return .{ .object = object };
}

pub fn bindings(allocator: Allocator, params: []const Json) Error![]db.Value {
    const args = try allocator.alloc(db.Value, params.len);
    for (params, args) |param, *arg| arg.* = switch (param) {
        .null => .null,
        .bool => |flag| .{ .integer = @intFromBool(flag) },
        .integer => |integer| .{ .integer = integer },
        .float => |real| if (@trunc(real) == real and @abs(real) <= wire.max_id) .{ .integer = @intFromFloat(real) } else .{ .real = real },
        .string => |text| .{ .text = text },
        .object => |special| try bindingTag(allocator, special),
        else => return error.InvalidSqlProtocol,
    };
    return args;
}

fn bindingTag(allocator: Allocator, object: std.json.ObjectMap) Error!db.Value {
    if (object.get("integer")) |integer| return .{ .integer = std.fmt.parseInt(i64, integer.string, 10) catch return error.InvalidSqlProtocol };
    if (object.get("real")) |real| return .{ .real = if (std.mem.eql(u8, real.string, "NaN")) std.math.nan(f64) else if (real.string[0] == '-') -std.math.inf(f64) else std.math.inf(f64) };
    const blob = object.get("blob") orelse return error.InvalidSqlProtocol;
    const bytes = try allocator.alloc(u8, blob.array.items.len);
    for (blob.array.items, bytes) |byte, *result| result.* = @intCast(byte.integer);
    return .{ .blob = bytes };
}
