//! SharedSqlite fields as native JSON frames. The host projects structured
//! clone values to the pinned receipt representations for bigint and blobs.
const std = @import("std");
const json = @import("../rpc/json.zig");

const Allocator = std.mem.Allocator;
pub const Json = json.Json;
pub const max_id = json.max_safe_integer;
pub const batch_sql = "SELECT 1 WHERE 0";
pub const transaction_lost = "@smthrs/platform-browser/TransactionLost";
pub const transaction_undecided = "@smthrs/platform-browser/TransactionUndecided";
pub const transaction_unrecorded = "@smthrs/platform-browser/TransactionUnrecorded";
pub const tab_overflow = "@smthrs/platform-browser/TabChannelOverflow";

pub const Error = Allocator.Error || error{ InvalidSqlProtocol, SqlFrameTooLarge };

pub const Statement = struct { sql: []const u8, params: []const Json = &.{} };
pub const Query = struct { sql: []const u8, params: []const Json = &.{}, batch: ?[]const Statement = null };
pub const Execute = struct {
    client: []const u8,
    id: u64,
    sql: []const u8,
    params: []const Json,
    transaction: ?[]const u8,
    opened: ?u64 = null,
    batch: ?[]const Statement = null,

    pub fn jsonStringify(request: Execute, stream: anytype) !void {
        try stream.beginObject();
        try stream.objectField("_tag");
        try stream.write("Execute");
        try stream.objectField("client");
        try stream.write(request.client);
        try stream.objectField("id");
        try stream.write(request.id);
        try stream.objectField("sql");
        try stream.write(request.sql);
        try stream.objectField("params");
        try stream.write(request.params);
        try stream.objectField("transaction");
        try stream.write(request.transaction);
        if (request.opened) |id| {
            try stream.objectField("opened");
            try stream.write(id);
        }
        if (request.batch) |batch| {
            try stream.objectField("batch");
            try stream.write(batch);
        }
        try stream.endObject();
    }
};

pub const Address = struct { client: []const u8, id: u64 };
pub const Answer = struct {
    address: Address,
    leader: []const u8,
    open: bool,
    opened: ?u64,
    rows: Json,
    results: ?Json,
};
pub const Failure = struct {
    address: Address,
    tag: []const u8,
    leader: ?[]const u8,
    open: ?bool,
    opened: ?u64,
    code: ?i64,
    message: ?[]const u8,
};
pub const Reply = union(enum) {
    ready,
    executed: Answer,
    failed: Failure,

    pub fn addressed(reply: Reply) ?Address {
        return switch (reply) {
            .ready => null,
            .executed => |answer| answer.address,
            .failed => |failure| failure.address,
        };
    }
};
pub const Message = struct {
    parsed: std.json.Parsed(Json),
    reply: Reply,

    pub fn deinit(message: *Message) void {
        message.parsed.deinit();
        message.* = undefined;
    }
};

pub fn validName(value: []const u8) bool {
    return value.len > 0 and value.len <= 1024 and std.unicode.utf8ValidateSlice(value) and
        std.mem.findScalar(u8, value, 0) == null;
}

pub fn validate(query: Query, limit: usize) Error!void {
    var remaining = limit;
    try checkStatement(.{ .sql = query.sql, .params = query.params }, &remaining);
    if (query.batch) |batch| {
        if (batch.len == 0 or batch.len > 1024 or !std.mem.eql(u8, query.sql, batch_sql) or query.params.len != 0)
            return error.InvalidSqlProtocol;
        for (batch) |stmt| try checkStatement(stmt, &remaining);
    }
}

fn checkStatement(statement: Statement, remaining: *usize) Error!void {
    if (statement.sql.len > remaining.*) return error.SqlFrameTooLarge;
    if (!std.unicode.utf8ValidateSlice(statement.sql) or statement.params.len > 4096)
        return error.InvalidSqlProtocol;
    remaining.* -= statement.sql.len;
    for (statement.params) |value| {
        if (!validCell(value, true)) return error.InvalidSqlProtocol;
        const bytes = switch (value) {
            .string => |text| text.len +| 1,
            .object => |object| if (object.get("blob")) |blob| blob.array.items.len +| 1 else 22,
            else => 1,
        };
        if (bytes > remaining.*) return error.SqlFrameTooLarge;
        remaining.* -= bytes;
    }
}

pub fn encode(allocator: Allocator, request: Execute, limit: usize) Error![]u8 {
    if (!validName(request.client) or request.id > max_id or (request.transaction == null) != (request.opened == null))
        return error.InvalidSqlProtocol;
    if (request.transaction) |leader| if (!validName(leader) or request.opened.? >= request.id) return error.InvalidSqlProtocol;
    try validate(.{ .sql = request.sql, .params = request.params, .batch = request.batch }, limit);
    const bytes = try std.json.Stringify.valueAlloc(allocator, request, .{});
    errdefer allocator.free(bytes);
    if (bytes.len > limit) return error.SqlFrameTooLarge;
    return bytes;
}

pub fn decode(allocator: Allocator, bytes: []const u8, limit: usize) Error!Message {
    const document = try readDocument(allocator, bytes, limit);
    errdefer document.deinit();
    return .{ .parsed = document, .reply = try decodeReply(document.value) };
}

pub fn requireExecuteAddress(allocator: Allocator, bytes: []const u8, limit: usize, expected: Address) Error!void {
    var document = try readDocument(allocator, bytes, limit);
    defer document.deinit();
    const object = json.object(document.value) catch return error.InvalidSqlProtocol;
    const tag = json.field(object, "_tag") catch return error.InvalidSqlProtocol;
    const client = json.field(object, "client") catch return error.InvalidSqlProtocol;
    const id = json.natur(object, "id") catch return error.InvalidSqlProtocol;
    if (!std.mem.eql(u8, tag, "Execute") or !std.mem.eql(u8, client, expected.client) or id != expected.id)
        return error.InvalidSqlProtocol;
}

fn readDocument(allocator: Allocator, bytes: []const u8, limit: usize) Error!std.json.Parsed(Json) {
    if (bytes.len > limit) return error.SqlFrameTooLarge;
    return json.parse(allocator, bytes, .{ .max_frame = limit, .max_depth = 12 }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidSqlProtocol,
    };
}

fn decodeReply(value: Json) error{InvalidSqlProtocol}!Reply {
    const object = json.object(value) catch return error.InvalidSqlProtocol;
    const tag = json.field(object, "_tag") catch return error.InvalidSqlProtocol;
    if (std.mem.eql(u8, tag, "Ready")) return .ready;
    const client = json.field(object, "client") catch return error.InvalidSqlProtocol;
    if (!validName(client)) return error.InvalidSqlProtocol;
    const id = json.natur(object, "id") catch return error.InvalidSqlProtocol;
    const address: Address = .{ .client = client, .id = id };
    const leader = json.optional(object, "leader") catch return error.InvalidSqlProtocol;
    if (leader) |name| if (!validName(name)) return error.InvalidSqlProtocol;
    const opened = if (object.get("opened") != null) json.natur(object, "opened") catch return error.InvalidSqlProtocol else null;
    if (opened) |number| if (number > id) return error.InvalidSqlProtocol;
    const open: ?bool = if (object.get("open")) |item| switch (item) {
        .bool => |flag| flag,
        else => return error.InvalidSqlProtocol,
    } else null;
    if (std.mem.eql(u8, tag, "Executed")) {
        const rows = object.get("rows") orelse return error.InvalidSqlProtocol;
        if (!validRows(rows)) return error.InvalidSqlProtocol;
        const results = object.get("results");
        if (results) |result| {
            if (result != .array or result.array.items.len > 1024) return error.InvalidSqlProtocol;
            for (result.array.items) |group| if (!validRows(group)) return error.InvalidSqlProtocol;
        }
        return .{ .executed = .{
            .address = address,
            .leader = leader orelse return error.InvalidSqlProtocol,
            .open = open orelse return error.InvalidSqlProtocol,
            .opened = opened,
            .rows = rows,
            .results = results,
        } };
    }
    if (!std.mem.eql(u8, tag, "Failed")) return error.InvalidSqlProtocol;
    const failure = json.field(object, "error") catch return error.InvalidSqlProtocol;
    if (!validName(failure)) return error.InvalidSqlProtocol;
    return .{ .failed = .{
        .address = address,
        .leader = leader,
        .open = open,
        .opened = opened,
        .tag = failure,
        .code = if (object.get("code")) |number| json.integer(number) catch return error.InvalidSqlProtocol else null,
        .message = json.optional(object, "message") catch return error.InvalidSqlProtocol,
    } };
}

pub fn validRows(value: Json) bool {
    if (value != .array) return false;
    for (value.array.items) |row| {
        if (row != .object) return false;
        for (row.object.values()) |cell| if (!validCell(cell, false)) return false;
    }
    return true;
}

fn validCell(value: Json, allow_bool: bool) bool {
    return switch (value) {
        .null => true,
        .integer => |number| number >= -max_id and number <= max_id,
        .bool => allow_bool,
        .string => |text| std.unicode.utf8ValidateSlice(text),
        .float => |number| std.math.isFinite(number),
        .object => |object| validTagged(object),
        else => false,
    };
}

fn validTagged(object: json.Object) bool {
    if (object.count() != 1) return false;
    if (object.get("integer")) |integer| {
        if (integer != .string or integer.string.len == 0 or integer.string.len > 20) return false;
        const number = std.fmt.parseInt(i64, integer.string, 10) catch return false;
        var text: [20]u8 = undefined;
        const formatted = std.fmt.bufPrint(&text, "{d}", .{number}) catch return false;
        return std.mem.eql(u8, formatted, integer.string);
    }
    if (object.get("real")) |real| {
        return real == .string and (std.mem.eql(u8, real.string, "Infinity") or
            std.mem.eql(u8, real.string, "-Infinity") or std.mem.eql(u8, real.string, "NaN"));
    }
    const blob = object.get("blob") orelse return false;
    if (blob != .array) return false;
    for (blob.array.items) |item| if (item != .integer or item.integer < 0 or item.integer > 255) return false;
    return true;
}
