//! Server-side RFC 6455 framing for a bounded terminal byte channel.
const std = @import("std");
const protocol = @import("terminal_protocol.zig");

pub const Error = error{ WebSocketProtocolError, InvalidPayloadData, FrameTooBig };
pub const max_fragments = 256;

pub const Opcode = enum(u4) {
    continuation = 0,
    text = 1,
    binary = 2,
    close = 8,
    ping = 9,
    pong = 10,
};

pub const Message = union(enum) {
    text: []const u8,
    binary: []const u8,
    close: ?u16,
    ping: []const u8,
    pong,
};

const Frame = struct {
    opcode: Opcode,
    final: bool,
    length: usize,
    remaining: usize,
    mask: [4]u8,
};

/// Payload slices borrow the decoder's storage until the next consume call.
pub const Decoder = struct {
    message: []u8,
    message_length: usize = 0,
    message_opcode: ?Opcode = null,
    fragments: usize = 0,
    control: [125]u8 = undefined,
    header: [14]u8 = undefined,
    header_used: usize = 0,
    header_size: usize = 2,
    frame: ?Frame = null,

    pub fn init(storage: []u8) Decoder {
        return .{ .message = storage[0..@min(storage.len, protocol.max_frame_bytes)] };
    }

    /// Consumes a prefix of input and returns at most one complete message.
    /// The transport must close the decoder after a framing error.
    pub fn consume(decoder: *Decoder, input: *[]const u8) Error!?Message {
        while (true) {
            if (decoder.frame == null) {
                const available = @min(input.len, decoder.header_size - decoder.header_used);
                @memcpy(decoder.header[decoder.header_used..][0..available], input.*[0..available]);
                input.* = input.*[available..];
                decoder.header_used += available;
                if (decoder.header_used < decoder.header_size) return null;
                if (decoder.header_size == 2) {
                    try decoder.validatePrefix();
                    const code = decoder.header[1] & 0x7f;
                    decoder.header_size = if (code < 126) 6 else if (code == 126) 8 else 14;
                    continue;
                }
                decoder.frame = try decoder.beginFrame();
                decoder.header_used = 0;
                decoder.header_size = 2;
            }
            const frame = if (decoder.frame) |*frame| frame else return error.WebSocketProtocolError;
            const start = frame.length - frame.remaining;
            const count = @min(input.len, frame.remaining);
            const control = isControl(frame.opcode);
            const output = if (control)
                decoder.control[start..][0..count]
            else
                decoder.message[decoder.message_length..][0..count];
            for (input.*[0..count], output, 0..) |byte, *slot, index| slot.* = byte ^ frame.mask[(start + index) % 4];
            if (!control) decoder.message_length += count;
            input.* = input.*[count..];
            frame.remaining -= count;
            if (frame.remaining != 0) return null;
            const completed = frame.*;
            decoder.frame = null;
            if (control) return try decodeControl(completed.opcode, decoder.control[0..completed.length]);
            if (!completed.final) continue;
            const message = decoder.message[0..decoder.message_length];
            const opcode = decoder.message_opcode orelse return error.WebSocketProtocolError;
            decoder.message_opcode = null;
            decoder.message_length = 0;
            decoder.fragments = 0;
            return switch (opcode) {
                .text => if (std.unicode.utf8ValidateSlice(message)) .{ .text = message } else error.InvalidPayloadData,
                .binary => .{ .binary = message },
                else => error.WebSocketProtocolError,
            };
        }
    }

    pub fn unfinished(decoder: Decoder) bool {
        return decoder.header_used != 0 or decoder.frame != null or decoder.message_opcode != null;
    }

    fn validatePrefix(decoder: *const Decoder) Error!void {
        const head = decoder.header[0];
        if (head & 0x70 != 0 or decoder.header[1] & 0x80 == 0) return error.WebSocketProtocolError;
        const opcode = std.enums.fromInt(Opcode, head & 0x0f) orelse return error.WebSocketProtocolError;
        const final = head & 0x80 != 0;
        if (isControl(opcode) and (!final or decoder.header[1] & 0x7f > 125)) return error.WebSocketProtocolError;
        if (opcode == .continuation and decoder.message_opcode == null) return error.WebSocketProtocolError;
        if ((opcode == .text or opcode == .binary) and decoder.message_opcode != null) return error.WebSocketProtocolError;
    }

    fn beginFrame(decoder: *Decoder) Error!Frame {
        const base = decoder.header[1] & 0x7f;
        const length = switch (base) {
            126 => value: {
                const value = std.mem.readInt(u16, decoder.header[2..4], .big);
                if (value < 126) return error.WebSocketProtocolError;
                break :value value;
            },
            127 => value: {
                const value = std.mem.readInt(u64, decoder.header[2..10], .big);
                if (value < 65536 or value >> 63 != 0) return error.WebSocketProtocolError;
                break :value value;
            },
            else => base,
        };
        const opcode = std.enums.fromInt(Opcode, decoder.header[0] & 0x0f) orelse return error.WebSocketProtocolError;
        if (!isControl(opcode)) {
            if (decoder.fragments == max_fragments or length > decoder.message.len - decoder.message_length)
                return error.FrameTooBig;
            if (opcode != .continuation) decoder.message_opcode = opcode;
            decoder.fragments += 1;
        }
        const size: usize = @intCast(length);
        const mask = decoder.header[decoder.header_size - 4 ..][0..4].*;
        return .{
            .opcode = opcode,
            .final = decoder.header[0] & 0x80 != 0,
            .length = size,
            .remaining = size,
            .mask = mask,
        };
    }
};

pub fn isControl(opcode: Opcode) bool {
    return @backingInt(opcode) >= 8;
}

fn decodeControl(opcode: Opcode, data: []const u8) Error!Message {
    return switch (opcode) {
        .ping => .{ .ping = data },
        .pong => .pong,
        .close => close: {
            if (data.len == 0) break :close .{ .close = null };
            if (data.len < 2) return error.WebSocketProtocolError;
            const code = std.mem.readInt(u16, data[0..2], .big);
            if (!allowedClose(code)) return error.WebSocketProtocolError;
            if (!std.unicode.utf8ValidateSlice(data[2..])) return error.InvalidPayloadData;
            break :close .{ .close = code };
        },
        else => error.WebSocketProtocolError,
    };
}

pub fn allowedClose(code: u16) bool {
    return switch (code) {
        1000...1003, 1007...1014, 3000...4999 => true,
        else => false,
    };
}

/// Server frames are unmasked. The caller appends exactly length bytes.
pub fn header(output: *[10]u8, opcode: Opcode, length: usize) Error![]const u8 {
    if (opcode == .continuation or (isControl(opcode) and length > 125)) return error.WebSocketProtocolError;
    if (length > protocol.max_frame_bytes) return error.FrameTooBig;
    output[0] = 0x80 | @as(u8, @backingInt(opcode));
    if (length < 126) {
        output[1] = @intCast(length);
        return output[0..2];
    }
    if (length <= std.math.maxInt(u16)) {
        output[1] = 126;
        std.mem.writeInt(u16, output[2..4], @intCast(length), .big);
        return output[0..4];
    }
    output[1] = 127;
    std.mem.writeInt(u64, output[2..10], @intCast(length), .big);
    return output;
}
