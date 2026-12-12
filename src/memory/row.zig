//! Decodes the trusted SQL projection and owns copies before the cursor advances.
const std = @import("std");
const db = @import("../database.zig");
const json = @import("../rpc/json.zig");
const model = @import("model.zig");
const scope = @import("namespace.zig");

pub const columns = "namespace_kind, namespace_id, id, text, tags_json, provenance_json, status, " ++
    "created_at_ms, status_at_ms, accepted_todo";

pub const DecodeError = db.DatabaseError || error{InvalidTag};

pub const Row = struct {
    namespace: scope.Namespace,
    id: []const u8,
    text: []const u8,
    tags_json: []const u8,
    provenance_json: []const u8,
    status: model.NoteStatus,
    created_at_ms: i64,
    status_at_ms: ?i64,
    accepted_todo: ?[]const u8,

    pub fn fromFields(fields: []const db.Field) db.DatabaseError!Row {
        if (fields.len != 10) return error.Schema;
        const kind = std.meta.stringToEnum(scope.Kind, try text(fields[0].value)) orelse return error.Schema;
        const status = std.meta.stringToEnum(model.NoteStatus, try text(fields[6].value)) orelse return error.Schema;
        const result: Row = .{
            .namespace = .{ .kind = kind, .id = try text(fields[1].value) },
            .id = try text(fields[2].value),
            .text = try text(fields[3].value),
            .tags_json = try text(fields[4].value),
            .provenance_json = try text(fields[5].value),
            .status = status,
            .created_at_ms = try millis(fields[7].value),
            .status_at_ms = if (fields[8].value == .null) null else try millis(fields[8].value),
            .accepted_todo = if (fields[9].value == .null) null else try text(fields[9].value),
        };
        result.namespace.validate() catch return error.Schema;
        model.requireId(result.id) catch return error.Schema;
        if (result.accepted_todo) |todo| model.requireId(todo) catch return error.Schema;
        return result;
    }

    pub fn tags(row: Row, arena: std.mem.Allocator) DecodeError![]const []const u8 {
        return readTags(arena, row.tags_json);
    }

    pub fn snapshot(row: Row, arena: std.mem.Allocator, tag_values: []const []const u8) db.DatabaseError!model.Note {
        const tags_out = try arena.alloc([]const u8, tag_values.len);
        for (tags_out, tag_values) |*destination, tag| destination.* = try arena.dupe(u8, tag);
        const provenance = try readJson(arena, row.provenance_json);
        if (provenance != .object and provenance != .array) return error.Schema;
        return .{
            .namespace = .{ .kind = row.namespace.kind, .id = try arena.dupe(u8, row.namespace.id) },
            .id = try arena.dupe(u8, row.id),
            .text = try arena.dupe(u8, row.text),
            .tags = tags_out,
            .provenance = provenance,
            .status = row.status,
            .created_at_ms = row.created_at_ms,
            .status_at_ms = row.status_at_ms,
            .accepted_todo = if (row.accepted_todo) |todo| try arena.dupe(u8, todo) else null,
        };
    }
};

pub fn text(value: db.Value) db.DatabaseError![]const u8 {
    if (value != .text or !std.unicode.utf8ValidateSlice(value.text)) return error.Schema;
    return value.text;
}

pub fn millis(value: db.Value) db.DatabaseError!i64 {
    if (value != .integer or !model.validTime(value.integer)) return error.Schema;
    return value.integer;
}

pub fn readTags(arena: std.mem.Allocator, bytes: []const u8) DecodeError![]const []const u8 {
    const value = try readJson(arena, bytes);
    if (value != .array or value.array.items.len > scope.max_tags) return error.InvalidTag;
    const strings = try arena.alloc([]const u8, value.array.items.len);
    for (value.array.items, strings) |element, *slot| {
        if (element != .string) return error.InvalidTag;
        slot.* = element.string;
    }
    try scope.validateTags(strings);
    return strings;
}

pub fn readJson(arena: std.mem.Allocator, bytes: []const u8) db.DatabaseError!std.json.Value {
    json.preflight(arena, bytes, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.Schema,
    };
    return std.json.parseFromSliceLeaky(std.json.Value, arena, bytes, .{ .allocate = .alloc_always }) catch |err|
        switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.Schema,
        };
}
