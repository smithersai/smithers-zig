// SPDX-License-Identifier: Apache-2.0
//! Operation fields and legacy defaults from simple_op_store.rs.
const std = @import("std");
const model = @import("model.zig");
const wire = @import("wire.zig");
const Allocator = std.mem.Allocator;

pub fn decode(allocator: Allocator, bytes: []const u8) wire.Error!model.Operation {
    var input: wire.Decoder = .{ .bytes = bytes };
    var view_id: []const u8 = "";
    var parents: std.ArrayList(model.OperationId) = .empty;
    var metadata: model.Metadata = .{};
    var attributes: wire.Map([]const u8) = .{};
    var predecessors: wire.Map([]const []const u8) = .{};
    var stores_predecessors = false;
    var fields: usize = 0;
    while (try input.next()) |field| {
        fields += 1;
        if (fields > wire.max_entries) return error.OpStoreTooManyEntries;
        switch (field.tag) {
            1 => view_id = try wire.bytes(field),
            2 => try wire.append(model.OperationId, allocator, &parents, try wire.id(try wire.bytes(field))),
            3 => try metadataFromProto(allocator, &metadata, &attributes, try wire.bytes(field)),
            4 => {
                const entry = try predecessorsFromProto(allocator, try wire.bytes(field));
                try predecessors.put(allocator, entry.name, entry.value);
            },
            5 => stores_predecessors = try wire.number(field) != 0,
            else => {},
        }
    }
    metadata.attributes = try attributes.sorted(allocator);
    return .{
        .view_id = try wire.id(view_id),
        .parents = parents.items,
        .metadata = metadata,
        .commit_predecessors = if (stores_predecessors) try predecessors.sorted(allocator) else null,
    };
}

fn metadataFromProto(
    allocator: Allocator,
    metadata: *model.Metadata,
    attributes: *wire.Map([]const u8),
    bytes: []const u8,
) wire.Error!void {
    var input: wire.Decoder = .{ .bytes = bytes };
    while (try input.next()) |field| {
        switch (field.tag) {
            1 => try timestamp(&metadata.start_time, try wire.bytes(field)),
            2 => try timestamp(&metadata.end_time, try wire.bytes(field)),
            3 => metadata.description = try wire.text(field),
            4 => metadata.hostname = try wire.text(field),
            5 => metadata.username = try wire.text(field),
            6 => {
                const entry = try stringPair(try wire.bytes(field));
                try attributes.put(allocator, entry.name, entry.value);
            },
            7 => metadata.is_snapshot = try wire.number(field) != 0,
            8 => metadata.workspace_name = try wire.text(field),
            else => {},
        }
    }
}

fn timestamp(value: *model.Timestamp, bytes: []const u8) wire.Error!void {
    var input: wire.Decoder = .{ .bytes = bytes };
    while (try input.next()) |field| {
        switch (field.tag) {
            1 => value.millis_since_epoch = @bitCast(try wire.number(field)),
            2 => value.tz_offset = try wire.signed32(field),
            else => {},
        }
    }
}

fn stringPair(bytes: []const u8) wire.Error!model.Entry([]const u8) {
    var entry: model.Entry([]const u8) = .{ .name = "", .value = "" };
    var input: wire.Decoder = .{ .bytes = bytes };
    while (try input.next()) |field| {
        switch (field.tag) {
            1 => entry.name = try wire.text(field),
            2 => entry.value = try wire.text(field),
            else => {},
        }
    }
    return entry;
}

fn predecessorsFromProto(allocator: Allocator, bytes: []const u8) wire.Error!model.Entry([]const []const u8) {
    var name: []const u8 = "";
    var values: std.ArrayList([]const u8) = .empty;
    var input: wire.Decoder = .{ .bytes = bytes };
    while (try input.next()) |field| {
        switch (field.tag) {
            1 => name = try wire.bytes(field),
            2 => try wire.append([]const u8, allocator, &values, try wire.bytes(field)),
            else => {},
        }
    }
    return .{ .name = name, .value = values.items };
}
