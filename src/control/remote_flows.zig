//! Read the complete remote flow listing through the injected Control RPC client.
const std = @import("std");
const wire = @import("../rpc/wire.zig");
const transport = @import("../rpc/service.zig");
const json = @import("../rpc/json.zig");
const clone = @import("../json_clone.zig");
const registry = @import("../registry.zig");
const protocol = @import("protocol.zig");
const flow_list = @import("flow_list.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const max_entries = 50_000;
pub const max_bytes = 16 * 1024 * 1024;
const json_options: std.json.Stringify.Options = .{ .emit_null_optional_fields = false };

pub const Catalog = struct {
    items: []const flow_list.Row,
    warnings: []const registry.Warning,
};

pub const Error = transport.Error || error{
    FlowListingResourceLimit,
    RepeatedFlowListingCursor,
    UnexpectedFlowListing,
    RemoteControlUnavailable,
    RemoteControlTransportError,
    RemoteControlPersistenceError,
    RemoteControlFailure,
};

/// Copies admitted rows, warnings and cursors into the caller's listing arena.
/// Each HTTP response is released before the next exchange, including duplicates.
pub fn collect(allocator: Allocator, arena: Allocator, io: Io, client: transport.Transport) Error!Catalog {
    var items: std.ArrayList(flow_list.Row) = .empty;
    var warnings: std.ArrayList(registry.Warning) = .empty;
    var cursors: std.StringHashMapUnmanaged(void) = .empty;
    defer cursors.deinit(allocator);
    var warning_keys: std.StringHashMapUnmanaged(void) = .empty;
    defer warning_keys.deinit(allocator);
    var key: std.ArrayList(u8) = .empty;
    defer key.deinit(allocator);
    var cursor: ?[]const u8 = null;
    var next_id: i64 = 0;
    var byte_buffer: [1024]u8 = undefined;
    var budget: Budget = .{ .size = .init(&byte_buffer) };
    // Bound cursor history even for empty pages, independently of catalog rows and warnings.
    var cursor_buffer: [1024]u8 = undefined;
    var cursor_budget: Budget = .{ .size = .init(&cursor_buffer) };

    while (true) : (next_id += 1) {
        try io.checkCancel();
        var scope: std.heap.ArenaAllocator = .init(allocator);
        defer scope.deinit();
        const payload = try requestPayload(scope.allocator(), cursor);
        const message = try client.call(allocator, io, .{ .id = .{ .number = next_id }, .tag = "List", .payload = payload });
        defer message.deinit();
        const body = switch (message.value.exit.exit) {
            .success => |value| try json.object(value),
            .failure => |causes| return controlFailure(causes),
        };
        const tag = try json.field(body, "_tag");
        if (!std.mem.eql(u8, tag, "flows")) return error.UnexpectedFlowListing;
        const rows = try json.require(body, "items");
        if (rows != .array) return error.UnexpectedFlowListing;
        for (rows.array.items) |item| {
            try io.checkCancel();
            const fields = try json.object(item);
            const row: flow_list.Row = .{
                .flowId = try json.field(fields, "flowId"),
                .description = try json.field(fields, "description"),
                .inputSchema = fields.get("inputSchema"),
            };
            try budget.reserve(row);
            try items.append(arena, .{
                .flowId = try arena.dupe(u8, row.flowId),
                .description = try arena.dupe(u8, row.description),
                .inputSchema = if (row.inputSchema) |value| clone.copy(arena, allocator, value) catch |err| switch (err) {
                    error.InvalidData => return error.InvalidPayload,
                    error.OutOfMemory => return error.OutOfMemory,
                } else null,
            });
        }
        if (body.get("warnings")) |entries| {
            if (entries != .array) return error.UnexpectedFlowListing;
            for (entries.array.items) |entry| {
                try io.checkCancel();
                const fields = try json.object(entry);
                const code = try json.field(fields, "code");
                const warning: registry.Warning = .{
                    .code = std.meta.stringToEnum(registry.WarningCode, code) orelse return error.UnexpectedFlowListing,
                    .path = try json.field(fields, "path"),
                    .name = try json.optional(fields, "name"),
                    .message = try json.field(fields, "message"),
                };
                key.clearRetainingCapacity();
                try key.appendSlice(allocator, code);
                try key.append(allocator, 0);
                try key.appendSlice(allocator, warning.path);
                try key.append(allocator, 0);
                try key.appendSlice(allocator, warning.message);
                if (warning_keys.contains(key.items)) continue;
                // The peer's optional cause is charged but never shown in the CLI.
                try budget.reserve(.{ .code = warning.code, .path = warning.path, .name = warning.name, .message = warning.message, .cause = fields.get("cause") });
                try warning_keys.put(allocator, try arena.dupe(u8, key.items), {});
                try warnings.append(arena, .{
                    .code = warning.code,
                    .path = try arena.dupe(u8, warning.path),
                    .name = if (warning.name) |name| try arena.dupe(u8, name) else null,
                    .message = try arena.dupe(u8, warning.message),
                });
            }
        }
        const next = (try json.optional(body, "nextCursor")) orelse break;
        if (cursors.contains(next)) return error.RepeatedFlowListingCursor;
        try cursor_budget.reserve(next);
        cursor = try arena.dupe(u8, next);
        try cursors.put(allocator, cursor.?, {});
    }
    return .{ .items = items.items, .warnings = warnings.items };
}

fn requestPayload(arena: Allocator, cursor: ?[]const u8) Allocator.Error!json.Json {
    var fields: json.Object = .empty;
    try fields.put(arena, "_tag", .{ .string = "flows" });
    try fields.put(arena, "limit", .{ .integer = protocol.max_limit });
    if (cursor) |value| try fields.put(arena, "cursor", .{ .string = value });
    return .{ .object = fields };
}

const Budget = struct {
    size: Io.Writer.Discarding,
    entries: usize = 0,

    fn reserve(budget: *Budget, value: anytype) Error!void {
        if (budget.entries == max_entries) return error.FlowListingResourceLimit;
        std.json.Stringify.value(value, json_options, &budget.size.writer) catch return error.ProtocolFailed;
        budget.size.writer.writeByte('\n') catch return error.ProtocolFailed;
        if (budget.size.fullCount() > max_bytes) return error.FlowListingResourceLimit;
        budget.entries += 1;
    }
};

fn controlFailure(causes: []const wire.Failure) Error {
    for (causes) |cause| {
        if (cause != .fail or cause.fail != .object) continue;
        const tag = cause.fail.object.get("_tag") orelse continue;
        if (tag != .string) continue;
        const errors = std.StaticStringMap(Error).initComptime(.{
            .{ "/control/Unauthorized", error.Unauthorized },
            .{ "/control/InvalidInput", error.InvalidPayload },
            .{ "/control/Unavailable", error.RemoteControlUnavailable },
            .{ "/control/TransportError", error.RemoteControlTransportError },
            .{ "/control/PersistenceError", error.RemoteControlPersistenceError },
            .{ "/control/ResourceLimit", error.FlowListingResourceLimit },
        });
        return errors.get(tag.string) orelse error.RemoteControlFailure;
    }
    return error.RemoteControlFailure;
}

test "remote listing reserves entries and measures their NDJSON bytes" {
    var buffer: [64]u8 = undefined;
    var budget: Budget = .{ .size = .init(&buffer), .entries = max_entries - 1 };
    try budget.reserve("a\n");
    try std.testing.expectEqual(@as(usize, 6), budget.size.fullCount());
    try std.testing.expectEqual(max_entries, budget.entries);
    try std.testing.expectError(error.FlowListingResourceLimit, budget.reserve("another"));
    try std.testing.expectEqual(@as(usize, 6), budget.size.fullCount());
}
