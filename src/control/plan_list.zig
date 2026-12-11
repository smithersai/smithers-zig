//! Operator-only listings of durable Control review cards.
const std = @import("std");
const database = @import("../database.zig");
const json = @import("../rpc/json.zig");
const protocol = @import("protocol.zig");
const offset = @import("offset.zig");
const inventory = @import("plan_watch_sql.zig");
const watch = @import("watch.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const scan_size = 200;
const max_document = 4 * 1024 * 1024;
pub const Error = Allocator.Error || Io.Cancelable || error{PlanReadFailed};

pub const Decision = enum { pending, approved, denied };
pub const Request = struct {
    after: u64,
    limit: usize,
    flow: ?[]const u8,
    decision: ?Decision,
};

pub const Source = struct {
    context: *const anyopaque,
    read: *const fn (*const anyopaque, Allocator, Io, Request) Error!json.Json,
};

pub fn list(arena: Allocator, io: Io, access: protocol.Access, source: ?Source, fields: json.Object) !protocol.DomainPage {
    const bounds = try offset.Request.decode(fields);
    const raw = fields.get("filters");
    const filters = if (raw) |value| try json.object(value) else json.Object.empty;
    const flow = try json.optional(filters, "flowId");
    const decision = if (try json.optional(filters, "decision")) |value|
        std.meta.stringToEnum(Decision, value) orelse return error.InvalidPayload
    else
        null;
    const after = bounds.start() catch return .{ .fail = .{ .InvalidInput = "cursor: must be a cursor this listing returned" } };
    if (!access.sees_all_runs) return .{ .page = try empty(arena) };
    const port = source orelse return .{ .fail = .{ .Unavailable = "plans" } };
    const response = port.read(port.context, arena, io, .{ .after = after, .limit = bounds.limit, .flow = flow, .decision = decision }) catch |err| switch (err) {
        error.PlanReadFailed => return .{ .fail = .{ .PersistenceError = "page plans" } },
        else => |host| return host,
    };
    return .{ .page = response };
}

fn empty(arena: Allocator) !json.Json {
    return protocol.objectFrom(arena, .{ ._tag = "plans", .items = @as([]const json.Json, &.{}) });
}

/// Borrows an already migrated SQLite control database. The caller owns its
/// connection and can use a separate read-only copy alongside a native store.
pub const SqliteSource = struct {
    writer: *database.DurableWriter,
    max_result_bytes: usize = 16 * 1024 * 1024,

    pub fn service(store: *const SqliteSource) Source {
        return .{ .context = store, .read = read };
    }

    pub fn watchInventory(store: *const SqliteSource) watch.PlanInventory {
        return inventory.port(store.writer);
    }

    fn read(context: *const anyopaque, allocator: Allocator, io: Io, request: Request) Error!json.Json {
        const store: *const SqliteSource = @ptrCast(@alignCast(context));
        if (store.writer.client.dialect != .sqlite or request.limit == 0 or
            request.limit > protocol.max_limit or request.after > protocol.max_safe_integer)
            return error.PlanReadFailed;
        var owned: std.heap.ArenaAllocator = .init(store.writer.allocator);
        defer owned.deinit();
        var scan: Scan = .{
            .allocator = store.writer.allocator,
            .arena = owned.allocator(),
            .request = request,
            .position = request.after,
            .remaining = store.max_result_bytes,
        };
        while (true) {
            try io.checkCancel();
            scan.count = 0;
            store.writer.query(
                "SELECT rowid, plan_id, card_json, decoded_input_json, decision FROM control_plans " ++
                    "WHERE rowid > ?1 AND (?2 IS NULL OR decision = ?2) ORDER BY rowid LIMIT ?3",
                &.{
                    .{ .integer = @intCast(scan.position) },
                    if (request.decision) |value| .{ .text = @tagName(value) } else .null,
                    .{ .integer = scan_size },
                },
                .{ .context = &scan, .row = Scan.row },
            ) catch |err| return switch (err) {
                error.Canceled => error.Canceled,
                error.OutOfMemory => error.OutOfMemory,
                else => error.PlanReadFailed,
            };
            if (scan.items.items.len >= request.limit or scan.count < scan_size) break;
        }
        const next = if (scan.more or (scan.count == scan_size and scan.items.items.len == request.limit))
            try std.fmt.allocPrint(scan.arena, "{d}", .{scan.selected_position orelse return error.PlanReadFailed})
        else
            null;
        return object(allocator, .{ ._tag = "plans", .items = scan.items.items, .nextCursor = next });
    }
};

const Scan = struct {
    allocator: Allocator,
    arena: Allocator,
    request: Request,
    position: u64,
    remaining: usize,
    items: std.ArrayList(json.Json) = .empty,
    count: usize = 0,
    selected_position: ?u64 = null,
    more: bool = false,

    fn row(context: ?*anyopaque, fields: []const database.Field) database.DatabaseError!void {
        const scan: *Scan = @ptrCast(@alignCast(context orelse return error.Schema));
        if (fields.len != 5 or scan.count == scan_size or fields[0].value != .integer) return error.Schema;
        const position = fields[0].value.integer;
        if (position < 1 or position > protocol.max_safe_integer or position <= scan.position) return error.Schema;
        scan.position = @intCast(position);
        scan.count += 1;
        if (scan.items.items.len == scan.request.limit) {
            scan.more = true;
            return;
        }
        if (fields[1].value != .text or fields[2].value != .text or fields[3].value != .text or fields[4].value != .text)
            return error.Schema;
        var scratch: std.heap.ArenaAllocator = .init(scan.allocator);
        defer scratch.deinit();
        const temp = scratch.allocator();
        const card_source = fields[2].value.text;
        const input_source = fields[3].value.text;
        const card = try decode(temp, card_source);
        const projected = cardProjection(temp, card, fields[1].value.text) catch |err| switch (err) {
            error.InvalidPayload => return error.Schema,
            error.OutOfMemory => return error.OutOfMemory,
        };
        const input = try decode(temp, input_source);
        const decision = std.meta.stringToEnum(Decision, fields[4].value.text) orelse return error.Schema;
        const flow = json.field(projected, "flowId") catch return error.Schema;
        if (scan.request.flow) |selected| if (!std.mem.eql(u8, selected, flow)) return;
        const consumed = card_source.len +| input_source.len;
        if (consumed > scan.remaining) return error.Schema;
        scan.remaining -= consumed;
        const summary = object(scan.arena, .{ .card = json.Json{ .object = projected }, .input = input, .decision = decision }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.Schema,
        };
        try scan.items.append(scan.arena, summary);
        scan.selected_position = scan.position;
    }
};

pub const ProjectionError = Allocator.Error || error{InvalidPayload};

pub fn cardProjection(arena: Allocator, value: json.Json, id: []const u8) ProjectionError!json.Object {
    const card = try json.object(value);
    const plan_id = try json.field(card, "planId");
    if (!std.mem.eql(u8, id, plan_id)) return error.InvalidPayload;
    var output: json.Object = .empty;
    for ([_][]const u8{ "planId", "flowId", "digest", "inputSummary" }) |name| {
        try output.put(arena, name, .{ .string = try json.field(card, name) });
    }
    const deploy = try json.require(card, "deployClass");
    const nodes = try json.require(card, "nodes");
    if (deploy != .bool or nodes != .array) return error.InvalidPayload;
    for (nodes.array.items) |node| {
        const fields = try json.object(node);
        const status = try json.field(fields, "status");
        if (!std.mem.eql(u8, status, "cached") and !std.mem.eql(u8, status, "run")) return error.InvalidPayload;
    }
    try output.put(arena, "deployClass", deploy);
    try output.put(arena, "nodes", nodes);
    try output.put(arena, "envelope", .{ .object = try envelope(arena, try json.require(card, "envelope")) });
    try output.put(arena, "approval", .{ .object = try approval(arena, try json.require(card, "approval")) });
    if (try json.optional(card, "executionDigest")) |digest|
        try output.put(arena, "executionDigest", .{ .string = digest });
    const optional_fields = [_][]const u8{ "warnings", "plan", "graph" };
    const types = [_]std.meta.Tag(json.Json){ .array, .object, .object };
    for (optional_fields, types) |name, tag| {
        if (card.get(name)) |field| {
            if (field != tag) return error.InvalidPayload;
            try output.put(arena, name, field);
        }
    }
    return output;
}

pub fn envelope(arena: Allocator, value: json.Json) ProjectionError!json.Object {
    const fields = try json.object(value);
    var output: json.Object = .empty;
    for ([_][]const u8{ "capabilities", "flows", "hostImports" }) |name| {
        const list_value = fields.get(name) orelse {
            if (std.mem.eql(u8, name, "hostImports")) continue;
            return error.InvalidPayload;
        };
        if (list_value != .array) return error.InvalidPayload;
        for (list_value.array.items) |item| _ = try json.string(item);
        try output.put(arena, name, list_value);
    }
    try output.put(arena, "budget", .{ .object = try budgetProjection(arena, try json.require(fields, "budget")) });
    if (try json.optional(fields, "host")) |host| try output.put(arena, "host", .{ .string = host });
    return output;
}

pub fn budgetProjection(arena: Allocator, raw: json.Json) ProjectionError!json.Object {
    const raw_budget = try json.object(raw);
    var budget: json.Object = .empty;
    for ([_][]const u8{ "tokens", "milliseconds", "usd" }) |name| {
        const amount = raw_budget.get(name) orelse continue;
        switch (amount) {
            .integer => |n| if (n < 0) return error.InvalidPayload,
            .float => |n| if (n < 0 or !std.math.isFinite(n)) return error.InvalidPayload,
            else => return error.InvalidPayload,
        }
        try budget.put(arena, name, amount);
    }
    if (raw_budget.get("deadline")) |deadline| {
        if (try json.integer(deadline) < 1) return error.InvalidPayload;
        try budget.put(arena, "deadline", deadline);
    }
    if (try json.optional(raw_budget, "onExceeded")) |policy| {
        if (std.meta.stringToEnum(enum { fail, warn, @"skip-remaining", park }, policy) == null) return error.InvalidPayload;
        try budget.put(arena, "onExceeded", .{ .string = policy });
    }
    return budget;
}

pub fn approval(arena: Allocator, value: json.Json) ProjectionError!json.Object {
    const fields = try json.object(value);
    const scope = try json.field(fields, "scope");
    if (!std.mem.eql(u8, scope, "once") and !std.mem.eql(u8, scope, "run") and !std.mem.eql(u8, scope, "remembered"))
        return error.InvalidPayload;
    const target = try approvalTarget(arena, try json.require(fields, "target"));
    var output: json.Object = .empty;
    try output.put(arena, "target", .{ .object = target });
    try output.put(arena, "scope", .{ .string = scope });
    try output.put(arena, "idempotencyKey", .{ .string = try json.field(fields, "idempotencyKey") });
    return output;
}

pub fn approvalTarget(arena: Allocator, value: json.Json) ProjectionError!json.Object {
    const original = try json.object(value);
    const tag = try json.field(original, "_tag");
    var target: json.Object = .empty;
    if (std.mem.eql(u8, tag, "Plan")) {
        try target.put(arena, "planId", .{ .string = try json.field(original, "planId") });
    } else if (std.mem.eql(u8, tag, "Node")) {
        try target.put(arena, "runId", .{ .string = try json.field(original, "runId") });
        try target.put(arena, "requestId", .{ .string = try json.field(original, "requestId") });
    } else return error.InvalidPayload;
    try target.put(arena, "_tag", .{ .string = tag });
    try target.put(arena, "digest", .{ .string = try json.field(original, "digest") });
    try target.put(arena, "envelope", .{ .object = try envelope(arena, try json.require(original, "envelope")) });
    return target;
}

fn decode(arena: Allocator, source: []const u8) database.DatabaseError!json.Json {
    json.preflight(arena, source, .{ .max_frame = max_document, .max_depth = 96, .max_tokens = 300_000 }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.Schema,
    };
    return std.json.parseFromSliceLeaky(json.Json, arena, source, .{}) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.Schema,
    };
}

fn object(arena: Allocator, model: anytype) Error!json.Json {
    return protocol.objectFrom(arena, model) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.PlanReadFailed,
    };
}
