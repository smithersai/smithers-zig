//! MCP data events with independent line, event, and response budgets.
const std = @import("std");

const Allocator = std.mem.Allocator;
pub const Error = Allocator.Error || error{FrameLimit};

pub const Decoder = struct {
    allocator: Allocator,
    maximum: usize,
    remaining: usize,
    line: std.ArrayList(u8) = .empty,
    data: std.ArrayList(u8) = .empty,
    has_data: bool = false,
    reset_data: bool = false,
    skip_lf: bool = false,
    first_line: bool = true,

    pub fn init(allocator: Allocator, max_frame: usize, max_response: usize) Decoder {
        return .{ .allocator = allocator, .maximum = max_frame, .remaining = max_response };
    }

    pub fn deinit(decoder: *Decoder) void {
        decoder.line.deinit(decoder.allocator);
        decoder.data.deinit(decoder.allocator);
    }

    /// Charge all bytes from the source chunk before delivering its events,
    /// including comments and unused events that follow a reply.
    pub fn admit(decoder: *Decoder, bytes: usize) Error!void {
        if (bytes > decoder.remaining) return error.FrameLimit;
        decoder.remaining -= bytes;
    }

    /// Consume one admitted chunk, advancing input through the event that
    /// was returned. Undelimited trailing data stays buffered and undispatched.
    pub fn next(decoder: *Decoder, input: *[]const u8) Error!?[]const u8 {
        if (decoder.reset_data) {
            decoder.data.clearRetainingCapacity();
            decoder.has_data = false;
            decoder.reset_data = false;
        }
        while (input.len != 0) {
            const bytes = input.*;
            if (decoder.skip_lf) {
                decoder.skip_lf = false;
                if (bytes[0] == '\n') {
                    input.* = bytes[1..];
                    continue;
                }
            }
            const delimiter = std.mem.findAny(u8, bytes, "\r\n");
            const line = bytes[0 .. delimiter orelse bytes.len];
            if (line.len > decoder.maximum - decoder.line.items.len) return error.FrameLimit;
            try decoder.line.appendSlice(decoder.allocator, line);
            const end = delimiter orelse {
                input.* = &.{};
                return null;
            };
            input.* = bytes[end + 1 ..];
            decoder.skip_lf = bytes[end] == '\r';
            const event = try decoder.finishLine();
            decoder.line.clearRetainingCapacity();
            if (event) |data| return data;
        }
        return null;
    }

    fn finishLine(decoder: *Decoder) Error!?[]const u8 {
        var line = decoder.line.items;
        if (decoder.first_line) {
            decoder.first_line = false;
            if (std.mem.startsWith(u8, line, "\xef\xbb\xbf")) line = line[3..];
        }
        if (line.len == 0) {
            const data = decoder.data.items;
            if (data.len != 0) {
                decoder.reset_data = true;
                return data;
            }
            decoder.has_data = false;
            return null;
        }
        if (!std.mem.startsWith(u8, line, "data:")) return null;
        const value = line[if (std.mem.startsWith(u8, line, "data: ")) @as(usize, 6) else @as(usize, 5)..];
        const join: usize = @intFromBool(decoder.has_data);
        const free = decoder.maximum - decoder.data.items.len;
        if (value.len + join > free) return error.FrameLimit;
        if (decoder.has_data) try decoder.data.append(decoder.allocator, '\n');
        try decoder.data.appendSlice(decoder.allocator, value);
        decoder.has_data = true;
        return null;
    }
};
