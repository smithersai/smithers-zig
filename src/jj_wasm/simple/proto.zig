// SPDX-License-Identifier: Apache-2.0
//! Bounded Proto3 wire fields for Jujutsu's pinned SimpleBackend stores.
const std = @import("std");
const Allocator = std.mem.Allocator;

pub const max_message_bytes = 8 * 1024 * 1024;
pub const DecodeError = error{ InvalidFieldNumber, InvalidWireType, UnexpectedEnd, VarintOverflow, MessageTooLarge };
pub const Error = DecodeError || Allocator.Error;

pub const Field = struct {
    tag: u29,
    value: Value,

    pub const Value = union(enum) {
        varint: u64,
        bytes: []const u8,
        fixed32: u32,
        fixed64: u64,
    };
};

const Wire = enum(u3) { varint = 0, fixed64 = 1, bytes = 2, fixed32 = 5 };

/// Length-delimited fields borrow the original message. Schema-specific
/// decoders handle cardinality, defaults, string validation and child depths.
pub const Decoder = struct {
    bytes: []const u8,
    offset: usize = 0,

    /// Reads one of the four wire types used by the Proto3 stores. Legacy
    /// groups and reserved wire types are rejected. An error leaves offset unchanged.
    pub fn next(decoder: *Decoder) DecodeError!?Field {
        if (decoder.bytes.len > max_message_bytes) return error.MessageTooLarge;
        if (decoder.offset > decoder.bytes.len) return error.UnexpectedEnd;
        if (decoder.offset == decoder.bytes.len) return null;
        var read = decoder.*;
        const key = try read.readVarint();
        const number = key >> 3;
        if (number == 0 or number > std.math.maxInt(u29)) return error.InvalidFieldNumber;
        const value: Field.Value = switch (@as(u3, @truncate(key))) {
            @backingInt(Wire.varint) => .{ .varint = try read.readVarint() },
            @backingInt(Wire.bytes) => .{ .bytes = try read.take(try read.readVarint()) },
            @backingInt(Wire.fixed32) => .{ .fixed32 = std.mem.readInt(u32, (try read.take(4))[0..4], .little) },
            @backingInt(Wire.fixed64) => .{ .fixed64 = std.mem.readInt(u64, (try read.take(8))[0..8], .little) },
            else => return error.InvalidWireType,
        };
        decoder.offset = read.offset;
        return .{ .tag = @intCast(number), .value = value };
    }

    fn take(decoder: *Decoder, len: u64) DecodeError![]const u8 {
        if (len > decoder.bytes.len - decoder.offset) return error.UnexpectedEnd;
        const start = decoder.offset;
        decoder.offset += @intCast(len);
        return decoder.bytes[start..decoder.offset];
    }

    fn readVarint(decoder: *Decoder) DecodeError!u64 {
        var value: u64 = 0;
        for (0..10) |index| {
            if (decoder.offset == decoder.bytes.len) return error.UnexpectedEnd;
            const byte = decoder.bytes[decoder.offset];
            decoder.offset += 1;
            if (index == 9 and byte > 1) return error.VarintOverflow;
            const shift: u6 = @intCast(index * 7);
            value |= @as(u64, byte & 0x7f) << shift;
            if (byte & 0x80 == 0) return value;
        }
        return error.VarintOverflow;
    }
};

/// Writes one message in caller-selected field order. Explicit zero scalars
/// and empty fields are emitted. Schema-specific callers omit their defaults.
pub const Encoder = struct {
    allocator: Allocator,
    buffer: std.ArrayList(u8) = .empty,

    pub fn init(allocator: Allocator) Encoder {
        return .{ .allocator = allocator };
    }

    pub fn deinit(encoder: *Encoder) void {
        encoder.buffer.deinit(encoder.allocator);
        encoder.* = undefined;
    }

    pub fn varint(encoder: *Encoder, tag: u29, value: u64) Error!void {
        var header: [20]u8 = undefined;
        const key_len = try writeKey(&header, tag, .varint);
        const len = key_len + writeVarint(header[key_len..], value);
        try encoder.append(header[0..len], &.{});
    }

    pub fn bytes(encoder: *Encoder, tag: u29, value: []const u8) Error!void {
        var header: [20]u8 = undefined;
        const key_len = try writeKey(&header, tag, .bytes);
        if (value.len > max_message_bytes) return error.MessageTooLarge;
        const len = key_len + writeVarint(header[key_len..], value.len);
        try encoder.append(header[0..len], value);
    }

    pub fn fixed32(encoder: *Encoder, tag: u29, value: u32) Error!void {
        var header: [5]u8 = undefined;
        const key_len = try writeKey(&header, tag, .fixed32);
        var payload: [4]u8 = undefined;
        std.mem.writeInt(u32, &payload, value, .little);
        try encoder.append(header[0..key_len], &payload);
    }

    pub fn fixed64(encoder: *Encoder, tag: u29, value: u64) Error!void {
        var header: [5]u8 = undefined;
        const key_len = try writeKey(&header, tag, .fixed64);
        var payload: [8]u8 = undefined;
        std.mem.writeInt(u64, &payload, value, .little);
        try encoder.append(header[0..key_len], &payload);
    }

    /// Transfers the caller-owned bytes and resets the encoder's message.
    pub fn finish(encoder: *Encoder) Allocator.Error![]u8 {
        return encoder.buffer.toOwnedSlice(encoder.allocator);
    }

    fn append(encoder: *Encoder, header: []const u8, payload: []const u8) Error!void {
        const available = max_message_bytes - encoder.buffer.items.len;
        if (header.len > available or payload.len > available - header.len) return error.MessageTooLarge;
        const required = encoder.buffer.items.len + header.len + payload.len;
        if (required > encoder.buffer.capacity) {
            const capacity = @min(max_message_bytes, @max(required, 32 + encoder.buffer.capacity + encoder.buffer.capacity / 2));
            try encoder.buffer.ensureTotalCapacityPrecise(encoder.allocator, capacity);
        }
        encoder.buffer.appendSliceAssumeCapacity(header);
        encoder.buffer.appendSliceAssumeCapacity(payload);
    }
};

fn writeKey(out: []u8, tag: u29, wire: Wire) DecodeError!usize {
    if (tag == 0) return error.InvalidFieldNumber;
    return writeVarint(out, (@as(u64, tag) << 3) | @backingInt(wire));
}

fn writeVarint(out: []u8, initial: u64) usize {
    var value = initial;
    var index: usize = 0;
    while (value >= 0x80) : (index += 1) {
        out[index] = @as(u8, @truncate(value)) | 0x80;
        value >>= 7;
    }
    out[index] = @intCast(value);
    return index + 1;
}

test {
    _ = @import("proto_conformance.zig");
}
