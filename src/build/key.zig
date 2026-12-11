//! The type-tagged key encoding used by the pinned build planner.
const std = @import("std");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");

const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
pub const execution_format = 5;
pub const KeyMaterialError = Allocator.Error || Writer.Error || crypto.DigestError || error{
    InvalidKeyText,
    NonFiniteKeyNumber,
    DuplicateKeyField,
    CircularKeyMaterial,
    KeyMaterialDepthExceeded,
};

pub const Value = union(enum) {
    undefined,
    null,
    boolean: bool,
    number: f64,
    text: []const u8,
    array: []const Value,
    object: []const Field,
};

pub const Field = struct { name: []const u8, value: Value };

pub const Material = struct {
    body: Value,
    inputs: Value,
    layers: []const []const u8 = &.{},
    capabilities: []const []const u8 = &.{},
};

pub fn keyOf(allocator: Allocator, digest: crypto.Digest, material: Material) KeyMaterialError![64]u8 {
    const encoded = try encode(allocator, material);
    defer allocator.free(encoded);
    return digest.digest(encoded);
}

pub fn encode(allocator: Allocator, material: Material) KeyMaterialError![]u8 {
    var output: Writer.Allocating = .init(allocator);
    defer output.deinit();
    write(allocator, &output.writer, material) catch |err| switch (err) {
        error.WriteFailed => return error.OutOfMemory,
        else => |other| return other,
    };
    return output.toOwnedSlice();
}

pub fn write(allocator: Allocator, writer: *Writer, material: Material) KeyMaterialError!void {
    try writer.writeAll("smithers-build-key/1\x00o4:s4:body");
    var cursor: Encoder = .{ .allocator = allocator, .writer = writer };
    defer cursor.deinit();
    try cursor.value(material.body);
    try writer.writeAll("s12:capabilities");
    try strings(writer, material.capabilities);
    try writer.writeAll("s6:inputs");
    try cursor.value(material.inputs);
    try writer.writeAll("s6:layers");
    try strings(writer, material.layers);
}

fn strings(writer: *Writer, list: []const []const u8) KeyMaterialError!void {
    try writer.print("a{d}:", .{list.len});
    for (list) |member| try text(writer, member);
}

fn text(writer: *Writer, bytes: []const u8) KeyMaterialError!void {
    const units = std.unicode.calcUtf16LeLen(bytes) catch return error.InvalidKeyText;
    try writer.print("s{d}:{s}", .{ units, bytes });
}

fn number(writer: *Writer, value: f64) KeyMaterialError!void {
    if (!std.math.isFinite(value)) return error.NonFiniteKeyNumber;
    try writer.writeByte('d');
    if (value == 0 and std.math.signbit(value)) {
        try writer.writeAll("-0");
    } else {
        canonical.writeNumber(writer, value) catch |err| switch (err) {
            error.WriteFailed => return error.WriteFailed,
            else => return error.NonFiniteKeyNumber,
        };
    }
    try writer.writeByte(';');
}

const Container = union(enum) {
    array: []const Value,
    object: struct { fields: []const Field, order: []usize },
};

const Identity = struct { kind: std.meta.Tag(Container), address: usize, length: usize };
const Frame = struct {
    data: Container,
    index: usize = 0,

    fn identity(frame: Frame) Identity {
        return switch (frame.data) {
            .array => |items| .{ .kind = .array, .address = @intFromPtr(items.ptr), .length = items.len },
            .object => |record| .{ .kind = .object, .address = @intFromPtr(record.fields.ptr), .length = record.fields.len },
        };
    }

    fn deinit(frame: Frame, allocator: Allocator) void {
        if (frame.data == .object) allocator.free(frame.data.object.order);
    }
};

const Encoder = struct {
    allocator: Allocator,
    writer: *Writer,
    frames: std.ArrayList(Frame) = .empty,
    ancestors: std.AutoHashMapUnmanaged(Identity, void) = .empty,

    fn deinit(encoder: *Encoder) void {
        for (encoder.frames.items) |frame| frame.deinit(encoder.allocator);
        encoder.frames.deinit(encoder.allocator);
        encoder.ancestors.deinit(encoder.allocator);
    }

    fn value(encoder: *Encoder, root: Value) KeyMaterialError!void {
        var pending: ?Value = root;
        while (true) {
            if (pending) |item| try encoder.enter(item);
            const frame = encoder.frames.getLastOrNull() orelse return;
            const top = &encoder.frames.items[encoder.frames.items.len - 1];
            pending = try encoder.take(top);
            if (pending == null) {
                _ = encoder.frames.pop();
                _ = encoder.ancestors.remove(frame.identity());
                frame.deinit(encoder.allocator);
            }
        }
    }

    fn enter(encoder: *Encoder, item: Value) KeyMaterialError!void {
        if (encoder.frames.items.len > canonical.max_depth) return error.KeyMaterialDepthExceeded;
        const writer = encoder.writer;
        const data: Container = switch (item) {
            .undefined => return writer.writeByte('u'),
            .null => return writer.writeByte('n'),
            .boolean => |flag| return writer.writeByte(if (flag) 't' else 'f'),
            .number => |numeric| return number(writer, numeric),
            .text => |bytes| return text(writer, bytes),
            .array => |items| .{ .array = items },
            .object => |fields| .{ .object = .{ .fields = fields, .order = try encoder.sorted(fields) } },
        };
        const frame: Frame = .{ .data = data };
        errdefer frame.deinit(encoder.allocator);
        const id = frame.identity();
        if ((try encoder.ancestors.getOrPut(encoder.allocator, id)).found_existing) return error.CircularKeyMaterial;
        try writer.print("{c}{d}:", .{ if (data == .array) @as(u8, 'a') else 'o', id.length });
        try encoder.frames.append(encoder.allocator, frame);
    }

    fn take(encoder: *Encoder, frame: *Frame) KeyMaterialError!?Value {
        const index = frame.index;
        const child: Value = switch (frame.data) {
            .array => |items| if (index < items.len) items[index] else return null,
            .object => |record| entry: {
                if (index == record.order.len) return null;
                const field = record.fields[record.order[index]];
                try text(encoder.writer, field.name);
                break :entry field.value;
            },
        };
        frame.index += 1;
        return child;
    }

    fn sorted(encoder: *Encoder, fields: []const Field) KeyMaterialError![]usize {
        const order = try encoder.allocator.alloc(usize, fields.len);
        errdefer encoder.allocator.free(order);
        for (fields, order, 0..) |field, *index, i| {
            if (!std.unicode.utf8ValidateSlice(field.name)) return error.InvalidKeyText;
            index.* = i;
        }
        std.mem.sortUnstable(usize, order, fields, fieldOrder);
        for (order[0..order.len -| 1], order[@min(1, order.len)..]) |a, b| {
            if (std.mem.eql(u8, fields[a].name, fields[b].name)) return error.DuplicateKeyField;
        }
        return order;
    }
};

fn fieldOrder(fields: []const Field, a: usize, b: usize) bool {
    return canonical.utf16LessThan(fields[a].name, fields[b].name);
}

test "build keys match upstream type tags, UTF-16 sorting and Number text" {
    const allocator = std.testing.allocator;
    const shared: []const Value = &.{ .{ .text = "\x00:" }, .undefined, .{ .boolean = true }, .{ .number = -0.0 } };
    const material: Material = .{
        .body = .{ .object = &.{
            .{ .name = "\u{e000}", .value = .null },
            .{ .name = "😀", .value = .{ .array = shared } },
            .{ .name = "x", .value = .{ .array = shared } },
        } },
        .inputs = .{ .array = &.{ .{ .number = -0.0 }, .{ .number = 0.0 }, .{ .number = 1e-6 }, .{ .number = 1e-7 }, .{ .number = 1e21 }, .{ .boolean = false } } },
        .layers = &.{"zig\x00"},
        .capabilities = &.{"fs:read:📁"},
    };
    const encoded = try encode(allocator, material);
    defer allocator.free(encoded);
    try std.testing.expectEqualStrings(
        "smithers-build-key/1\x00o4:s4:bodyo3:s1:xa4:s2:\x00:utd-0;s2:😀a4:s2:\x00:utd-0;s1:\u{e000}ns12:capabilitiesa1:s10:fs:read:📁s6:inputsa6:d-0;d0;d0.000001;d1e-7;d1e+21;fs6:layersa1:s4:zig\x00",
        encoded,
    );
    try std.testing.expectEqualStrings("056cb4384351cf16d66bca5241128731e1ecce09216e6873415ddd32e46efeae", &(try keyOf(allocator, .standard, material)));
    try std.testing.expectEqualStrings("c9f2ee39b8e3a1e31072e9106ddd2f16b47da1233a263e84c25290ceb30b5302", &(try keyOf(allocator, .standard, .{ .body = .undefined, .inputs = .null })));
}

test "build key material refuses duplicate names, cycles, malformed UTF-8, and non-finite numbers" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.DuplicateKeyField, encode(allocator, .{
        .body = .{ .object = &.{ .{ .name = "member", .value = .undefined }, .{ .name = "member", .value = .null } } },
        .inputs = .null,
    }));
    var self: [1]Value = undefined;
    self[0] = .{ .array = &self };
    try std.testing.expectError(error.CircularKeyMaterial, encode(allocator, .{ .body = self[0], .inputs = .null }));
    try std.testing.expectError(error.InvalidKeyText, encode(allocator, .{ .body = .{ .text = "\xed\xa0\x80" }, .inputs = .null }));
    try std.testing.expectError(error.NonFiniteKeyNumber, encode(allocator, .{ .body = .{ .number = std.math.inf(f64) }, .inputs = .null }));
}
