//! Validated, explicitly configured OTLP resource metadata.
const std = @import("std");
const common = @import("common.zig");

pub const maximum_identity_length = 1_024;
pub const maximum_attribute_key_length = 1_024;
pub const maximum_attribute_string_length = 65_536;
pub const maximum_attribute_array_length = 256;
pub const maximum_attributes = 256;
pub const maximum_resource_bytes = 131_072;
pub const error_tag = "@smthrs/observability/InvalidResourceConfiguration";
pub const code = "invalid_resource_configuration";

pub const InvalidResourceConfiguration = error{InvalidResourceConfiguration};
const WriteError = std.Io.Writer.Error || InvalidResourceConfiguration;

pub const AttributeValue = union(enum) {
    string: []const u8,
    number: f64,
    boolean: bool,
    strings: []const []const u8,
    numbers: []const f64,
    booleans: []const bool,
};

pub const Attribute = struct { key: []const u8, value: AttributeValue };

pub const Identity = struct {
    name: []const u8 = "smithers-zig",
    language: []const u8 = "zig",
    version: []const u8 = "0.1.0",
};

pub const Configuration = struct {
    service_name: []const u8,
    service_version: ?[]const u8 = null,
    attributes: []const Attribute = &.{},
    sdk: Identity = .{},
};

pub const Resource = struct {
    json: []const u8,

    pub fn deinit(resource: Resource, allocator: std.mem.Allocator) void {
        allocator.free(resource.json);
    }

    pub fn make(
        allocator: std.mem.Allocator,
        configuration: Configuration,
    ) (std.mem.Allocator.Error || InvalidResourceConfiguration)!Resource {
        try validate(configuration);
        const buffer = try allocator.alloc(u8, maximum_resource_bytes);
        defer allocator.free(buffer);
        var writer: std.Io.Writer = .fixed(buffer);
        writeResource(&writer, configuration) catch return error.InvalidResourceConfiguration;
        return .{ .json = try allocator.dupe(u8, writer.buffered()) };
    }
};

fn validIdentity(text: []const u8) bool {
    return text.len != 0 and common.validText(text, maximum_identity_length);
}

fn validate(configuration: Configuration) InvalidResourceConfiguration!void {
    if (!validIdentity(configuration.service_name) or !validIdentity(configuration.sdk.name) or
        !validIdentity(configuration.sdk.language) or !validIdentity(configuration.sdk.version))
    {
        return error.InvalidResourceConfiguration;
    }
    if (configuration.service_version) |version| {
        if (!validIdentity(version)) return error.InvalidResourceConfiguration;
    }
    if (configuration.attributes.len > maximum_attributes) return error.InvalidResourceConfiguration;
    for (configuration.attributes, 0..) |attribute, i| {
        if (attribute.key.len == 0 or !common.validText(attribute.key, maximum_attribute_key_length)) {
            return error.InvalidResourceConfiguration;
        }
        if (reserved(attribute.key)) return error.InvalidResourceConfiguration;
        for (configuration.attributes[0..i]) |previous| {
            if (std.mem.eql(u8, previous.key, attribute.key)) return error.InvalidResourceConfiguration;
        }
    }
}

fn reserved(key: []const u8) bool {
    return std.mem.startsWith(u8, key, "telemetry.sdk.") or std.mem.eql(u8, key, "service.name") or
        std.mem.eql(u8, key, "service.version");
}

fn writeResource(writer: *std.Io.Writer, config: Configuration) WriteError!void {
    try writer.writeAll("{\"attributes\":[");
    try writeAttribute(writer, .{ .key = "telemetry.sdk.name", .value = .{ .string = config.sdk.name } });
    try writer.writeByte(',');
    try writeAttribute(writer, .{ .key = "telemetry.sdk.language", .value = .{ .string = config.sdk.language } });
    try writer.writeByte(',');
    try writeAttribute(writer, .{ .key = "telemetry.sdk.version", .value = .{ .string = config.sdk.version } });
    try writer.writeByte(',');
    try writeAttribute(writer, .{ .key = "service.name", .value = .{ .string = config.service_name } });
    if (config.service_version) |version| {
        try writer.writeByte(',');
        try writeAttribute(writer, .{ .key = "service.version", .value = .{ .string = version } });
    }
    for (config.attributes) |attribute| {
        try writer.writeByte(',');
        try writeAttribute(writer, attribute);
    }
    try writer.writeAll("],\"droppedAttributesCount\":0}");
}

fn writeAttribute(writer: *std.Io.Writer, attribute: Attribute) WriteError!void {
    try writer.writeAll("{\"key\":");
    try std.json.Stringify.encodeJsonString(attribute.key, .{}, writer);
    try writer.writeAll(",\"value\":");
    try writeValue(writer, attribute.value);
    try writer.writeByte('}');
}

fn writeValue(writer: *std.Io.Writer, value: AttributeValue) WriteError!void {
    switch (value) {
        .string => |text| {
            if (!common.validText(text, maximum_attribute_string_length)) return error.InvalidResourceConfiguration;
            try writer.writeAll("{\"stringValue\":");
            try std.json.Stringify.encodeJsonString(text, .{}, writer);
            try writer.writeByte('}');
        },
        .number => |number| try writeNumber(writer, number),
        .boolean => |flag| try writer.writeAll(if (flag) "{\"boolValue\":true}" else "{\"boolValue\":false}"),
        .strings => |items| try writeArray(writer, []const u8, items, .string),
        .numbers => |items| try writeArray(writer, f64, items, .number),
        .booleans => |items| try writeArray(writer, bool, items, .boolean),
    }
}

fn writeArray(
    writer: *std.Io.Writer,
    comptime T: type,
    items: []const T,
    comptime tag: std.meta.Tag(AttributeValue),
) WriteError!void {
    if (items.len > maximum_attribute_array_length) return error.InvalidResourceConfiguration;
    try writer.writeAll("{\"arrayValue\":{\"values\":[");
    for (items, 0..) |item, i| {
        if (i != 0) try writer.writeByte(',');
        try writeValue(writer, @unionInit(AttributeValue, @tagName(tag), item));
    }
    try writer.writeAll("]}}");
}

fn writeNumber(writer: *std.Io.Writer, number: f64) WriteError!void {
    if (!std.math.isFinite(number)) return error.InvalidResourceConfiguration;
    if (@trunc(number) == number and number >= -0x1p63 and number < 0x1p63) {
        const integer: i64 = @intFromFloat(number);
        const max_safe = (1 << 53) - 1;
        if (@abs(integer) <= max_safe) return writer.print("{{\"intValue\":{d}}}", .{integer});
        return writer.print("{{\"intValue\":\"{d}\"}}", .{integer});
    }
    try writer.writeAll("{\"doubleValue\":");
    try std.json.Stringify.value(number, .{}, writer);
    try writer.writeByte('}');
}

test "resource counts encoded OTLP wrappers and escaped bytes" {
    const allocator = std.testing.allocator;
    const meta = [_]Attribute{
        .{ .key = "count", .value = .{ .number = 42 } },
        .{ .key = "samples", .value = .{ .numbers = &.{ 3.5, 0x1p53 } } },
    };
    const resource = try Resource.make(allocator, .{ .service_name = "run", .attributes = &meta });
    defer resource.deinit(allocator);
    try std.testing.expect(std.mem.find(u8, resource.json, "\"intValue\":42") != null);
    try std.testing.expect(std.mem.find(u8, resource.json, "\"intValue\":\"9007199254740992\"") != null);
    var text: [maximum_attribute_string_length]u8 = undefined;
    @memset(&text, '\n');
    try std.testing.expectError(error.InvalidResourceConfiguration, Resource.make(allocator, .{
        .service_name = "run",
        .attributes = &.{.{ .key = "too much", .value = .{ .string = &text } }},
    }));
}
