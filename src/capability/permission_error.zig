//! Tagged permission failures and their persisted JSON representation.
const std = @import("std");
const capability = @import("../capability.zig");
const metadata = @import("metadata.zig");

pub const PermissionRequired = struct {
    request_id: []const u8,
    run_id: ?[]const u8 = null,
    capability: capability.Capability,
    tier: capability.EffectTier,
    meta: std.json.ObjectMap = .{},

    pub const code = "permission_required";
    pub const tag = "@smthrs/capability/PermissionRequired";
};

pub const PermissionDenied = struct {
    capability: capability.Capability,
    reason: []const u8,

    pub const code = "permission_denied";
    pub const tag = "@smthrs/capability/PermissionDenied";
};

pub const GrantStoreErrorCode = enum {
    duplicate_request,
    request_not_found,
    journal_failed,
    store_closed,
    invalid_resolution,
};

pub const GrantStoreError = struct {
    code: GrantStoreErrorCode,
    message: ?[]const u8 = null,
    cause: ?std.json.Value = null,

    pub const tag = "@smthrs/capability/GrantStoreError";
};

pub const PermissionError = union(enum) {
    permission_required: PermissionRequired,
    permission_denied: PermissionDenied,
    grant_store: GrantStoreError,

    pub fn jsonStringify(err: PermissionError, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.beginObject();
        switch (err) {
            .permission_required => |value| {
                try writeField(stream, "_tag", PermissionRequired.tag);
                try writeField(stream, "code", PermissionRequired.code);
                try writeField(stream, "requestId", value.request_id);
                if (value.run_id) |id| try writeField(stream, "runId", id);
                try writeField(stream, "capability", value.capability);
                try writeField(stream, "tier", value.tier);
                try writeField(stream, "meta", std.json.Value{ .object = value.meta });
            },
            .permission_denied => |value| {
                try writeField(stream, "_tag", PermissionDenied.tag);
                try writeField(stream, "code", PermissionDenied.code);
                try writeField(stream, "capability", value.capability);
                try writeField(stream, "reason", value.reason);
            },
            .grant_store => |value| {
                try writeField(stream, "_tag", GrantStoreError.tag);
                try writeField(stream, "code", value.code);
                if (value.message) |message| try writeField(stream, "message", message);
                if (value.cause) |cause| try writeField(stream, "cause", cause);
            },
        }
        try stream.endObject();
    }

    /// Returns an independent failure with validated and owned payload data.
    pub fn snapshot(err: PermissionError, allocator: std.mem.Allocator) DecodeError!DecodedPermissionError {
        const arena = try createArena(allocator);
        errdefer destroyArena(arena);
        const value = try err.copy(arena.allocator());
        return .{ .arena = arena, .value = value };
    }

    fn copy(err: PermissionError, allocator: std.mem.Allocator) DecodeError!PermissionError {
        return switch (err) {
            .permission_required => |value| .{ .permission_required = .{
                .request_id = try dupeText(allocator, value.request_id),
                .run_id = try dupeOptional(allocator, value.run_id),
                .capability = try snapshotCapability(allocator, value.capability.action, value.capability.resource),
                .tier = value.tier,
                .meta = (try metadata.snapshot(allocator, .{ .object = value.meta })).object,
            } },
            .permission_denied => |value| .{ .permission_denied = .{
                .capability = try snapshotCapability(allocator, value.capability.action, value.capability.resource),
                .reason = try dupeText(allocator, value.reason),
            } },
            .grant_store => |value| .{ .grant_store = .{
                .code = value.code,
                .message = try dupeOptional(allocator, value.message),
                .cause = if (value.cause) |cause| try metadata.snapshot(allocator, cause) else null,
            } },
        };
    }

    /// Encodes a validated failure. Use snapshot for locally constructed payloads.
    pub fn write(err: PermissionError, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try std.json.Stringify.value(err, .{}, writer);
    }
};

fn writeField(stream: *std.json.Stringify, key: []const u8, value: anytype) std.Io.Writer.Error!void {
    try stream.objectField(key);
    try stream.write(value);
}

pub const DecodeError = std.mem.Allocator.Error || capability.ResourceError || metadata.Error || error{
    InvalidPermissionError,
};

pub const DecodedPermissionError = struct {
    arena: *std.heap.ArenaAllocator,
    value: PermissionError,

    pub fn deinit(result: *DecodedPermissionError) void {
        destroyArena(result.arena);
        result.* = undefined;
    }
};

pub fn permissionRequired(allocator: std.mem.Allocator, value: PermissionRequired) DecodeError!DecodedPermissionError {
    const err = PermissionError{ .permission_required = value };
    return err.snapshot(allocator);
}

pub fn permissionDenied(allocator: std.mem.Allocator, value: PermissionDenied) DecodeError!DecodedPermissionError {
    const err = PermissionError{ .permission_denied = value };
    return err.snapshot(allocator);
}

/// Validates the closed tagged representation and owns a detached snapshot.
pub fn decodePermissionError(allocator: std.mem.Allocator, input: std.json.Value) DecodeError!DecodedPermissionError {
    if (input != .object) return error.InvalidPermissionError;
    const arena = try createArena(allocator);
    errdefer destroyArena(arena);
    const value = try decodeFields(.{ .allocator = arena.allocator(), .mode = .construct }, input.object);
    return .{ .arena = arena, .value = value };
}

/// Checks the data-only wire payload. Constructor budgets apply when the
/// caller later requests an owned permission failure.
pub fn isPermissionError(allocator: std.mem.Allocator, input: std.json.Value) std.mem.Allocator.Error!bool {
    if (input != .object) return false;
    _ = decodeFields(.{ .allocator = allocator, .mode = .inspect }, input.object) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return false,
    };
    return true;
}

const Decoder = struct {
    allocator: std.mem.Allocator,
    mode: enum { inspect, construct },

    fn text(decoder: Decoder, value: []const u8) std.mem.Allocator.Error![]const u8 {
        return if (decoder.mode == .construct) decoder.allocator.dupe(u8, value) else value;
    }

    fn optionalText(decoder: Decoder, value: ?[]const u8) std.mem.Allocator.Error!?[]const u8 {
        return if (value) |text_value| try decoder.text(text_value) else null;
    }
};

fn decodeFields(decoder: Decoder, data: std.json.ObjectMap) DecodeError!PermissionError {
    const tag = try stringField(data, "_tag");
    return if (std.mem.eql(u8, tag, PermissionRequired.tag))
        .{ .permission_required = try decodeRequired(decoder, data) }
    else if (std.mem.eql(u8, tag, PermissionDenied.tag))
        .{ .permission_denied = try decodeDenied(decoder, data) }
    else if (std.mem.eql(u8, tag, GrantStoreError.tag))
        .{ .grant_store = try decodeStore(decoder, data) }
    else
        error.InvalidPermissionError;
}

fn createArena(allocator: std.mem.Allocator) std.mem.Allocator.Error!*std.heap.ArenaAllocator {
    // JSON managed arrays hold an allocator reference to this arena.
    const arena = try allocator.create(std.heap.ArenaAllocator);
    arena.* = .init(allocator);
    return arena;
}

fn destroyArena(arena: *std.heap.ArenaAllocator) void {
    const allocator = arena.child_allocator;
    arena.deinit();
    allocator.destroy(arena);
}

fn decodeRequired(decoder: Decoder, data: std.json.ObjectMap) DecodeError!PermissionRequired {
    try hasOnly(data, &.{ "_tag", "code", "requestId", "runId", "capability", "tier", "meta" });
    if (!std.mem.eql(u8, try stringField(data, "code"), PermissionRequired.code)) return error.InvalidPermissionError;
    const tier = std.meta.stringToEnum(capability.EffectTier, try stringField(data, "tier")) orelse
        return error.InvalidPermissionError;
    const meta = data.get("meta") orelse return error.InvalidPermissionError;
    if (meta != .object) return error.InvalidPermissionError;
    const context = switch (decoder.mode) {
        .construct => (try metadata.snapshot(decoder.allocator, meta)).object,
        .inspect => if (try metadata.isJsonObject(decoder.allocator, meta)) meta.object else return error.InvalidMetadata,
    };
    return .{
        .request_id = try decoder.text(try stringField(data, "requestId")),
        .run_id = try decoder.optionalText(try optionalStringField(data, "runId")),
        .capability = try decodeCapability(decoder, data),
        .tier = tier,
        .meta = context,
    };
}

fn decodeDenied(decoder: Decoder, data: std.json.ObjectMap) DecodeError!PermissionDenied {
    try hasOnly(data, &.{ "_tag", "code", "capability", "reason" });
    if (!std.mem.eql(u8, try stringField(data, "code"), PermissionDenied.code)) return error.InvalidPermissionError;
    return .{
        .capability = try decodeCapability(decoder, data),
        .reason = try decoder.text(try stringField(data, "reason")),
    };
}

fn decodeStore(decoder: Decoder, data: std.json.ObjectMap) DecodeError!GrantStoreError {
    try hasOnly(data, &.{ "_tag", "code", "message", "cause" });
    const code = std.meta.stringToEnum(GrantStoreErrorCode, try stringField(data, "code")) orelse
        return error.InvalidPermissionError;
    const cause = if (data.get("cause")) |value|
        if (decoder.mode == .construct) try metadata.snapshot(decoder.allocator, value) else value
    else
        null;
    return .{
        .code = code,
        .message = try decoder.optionalText(try optionalStringField(data, "message")),
        .cause = cause,
    };
}

fn decodeCapability(decoder: Decoder, data: std.json.ObjectMap) DecodeError!capability.Capability {
    const field = data.get("capability") orelse return error.InvalidPermissionError;
    if (field != .object) return error.InvalidPermissionError;
    try hasOnly(field.object, &.{ "action", "resource" });
    const action = std.meta.stringToEnum(capability.Action, try stringField(field.object, "action")) orelse
        return error.InvalidPermissionError;
    const request = try capability.Capability.init(action, try stringField(field.object, "resource"));
    return .{ .action = request.action, .resource = try decoder.text(request.resource) };
}

fn snapshotCapability(
    allocator: std.mem.Allocator,
    action: capability.Action,
    name: []const u8,
) DecodeError!capability.Capability {
    const request = try capability.Capability.init(action, name);
    return .{ .action = request.action, .resource = try allocator.dupe(u8, request.resource) };
}

fn optionalStringField(data: std.json.ObjectMap, key: []const u8) DecodeError!?[]const u8 {
    const field = data.get(key) orelse return null;
    if (field != .string or !std.unicode.utf8ValidateSlice(field.string)) return error.InvalidPermissionError;
    return field.string;
}

fn stringField(data: std.json.ObjectMap, key: []const u8) DecodeError![]const u8 {
    return (try optionalStringField(data, key)) orelse return error.InvalidPermissionError;
}

fn dupeText(allocator: std.mem.Allocator, text: []const u8) DecodeError![]const u8 {
    if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidPermissionError;
    return allocator.dupe(u8, text);
}

fn dupeOptional(allocator: std.mem.Allocator, value: ?[]const u8) DecodeError!?[]const u8 {
    return if (value) |text| try dupeText(allocator, text) else null;
}

fn hasOnly(data: std.json.ObjectMap, fields: []const []const u8) DecodeError!void {
    for (data.keys()) |key| {
        for (fields) |field| {
            if (std.mem.eql(u8, field, key)) break;
        } else return error.InvalidPermissionError;
    }
}

test "golden permission payload preserves the tagged representation and owns metadata" {
    const allocator = std.testing.allocator;
    const wire = "{\"_tag\":\"@smthrs/capability/PermissionRequired\",\"code\":\"permission_required\"," ++
        "\"requestId\":\"r1\",\"runId\":\"run1\",\"capability\":{\"action\":\"fs:read\",\"resource\":\"/a\"}," ++
        "\"tier\":\"sealed\",\"meta\":{\"k\":1,\"__proto__\":[null]}}";
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, wire, .{});
    var owned = decodePermissionError(allocator, parsed.value) catch |err| {
        parsed.deinit();
        return err;
    };
    parsed.deinit();
    defer owned.deinit();
    try std.testing.expectEqualStrings("r1", owned.value.permission_required.request_id);
    const array = owned.value.permission_required.meta.get("__proto__") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@intFromPtr(owned.arena), @intFromPtr(array.array.allocator.ptr));
    var buffer: [512]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&buffer);
    try owned.value.write(&writer);
    try std.testing.expectEqualStrings(wire, writer.buffered());
}

test "grant store decodes only recognized codes and fields" {
    const allocator = std.testing.allocator;
    const wire = "{\"_tag\":\"@smthrs/capability/GrantStoreError\",\"code\":\"journal_failed\",\"extra\":true}";
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, wire, .{});
    defer parsed.deinit();
    try std.testing.expectError(error.InvalidPermissionError, decodePermissionError(allocator, parsed.value));
}

test "native permission constructors snapshot borrowed fields and omit absent fields" {
    const allocator = std.testing.allocator;
    var name = "src/main.zig".*;
    var value = try permissionRequired(allocator, .{
        .request_id = "confirm1",
        .capability = try capability.Capability.init(.@"fs:write", &name),
        .tier = .compensable,
    });
    defer value.deinit();
    @memset(&name, '*');
    try std.testing.expectEqualStrings("src/main.zig", value.value.permission_required.capability.resource);
    var buffer: [512]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&buffer);
    try std.json.Stringify.value(value.value, .{}, &writer);
    try std.testing.expect(std.mem.indexOf(u8, writer.buffered(), "runId") == null);
}

test {
    _ = metadata;
}
