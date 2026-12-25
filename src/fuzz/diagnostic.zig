//! The reason and message half of the pinned FuzzError, which a Zig error
//! code cannot carry.
const std = @import("std");

/// One message in caller-owned storage. Text past the capacity is cut on a
/// code point boundary, so reporting a failure never allocates.
pub const Message = struct {
    buffer: [capacity]u8 = undefined,
    len: usize = 0,

    pub const capacity = 1024;

    pub fn slice(message: *const Message) []const u8 {
        return message.buffer[0..message.len];
    }

    pub fn set(message: *Message, comptime format: []const u8, args: anytype) void {
        var writer: std.Io.Writer = .fixed(&message.buffer);
        writer.print(format, args) catch {};
        var len = writer.end;
        while (len > 0 and !std.unicode.utf8ValidateSlice(message.buffer[0..len]) and writer.end - len < 4) len -= 1;
        message.len = len;
    }
};

pub const Reason = enum { Configuration, Corpus, Generation, Feedback, Execution, Codec };

/// Filled when a campaign returns a fuzz error. Cancellation and allocation
/// failure are not fuzz errors, so they leave it empty.
pub const Diagnostic = struct {
    reason: ?Reason = null,
    text: Message = .{},

    pub fn message(diagnostic: *const Diagnostic) []const u8 {
        return diagnostic.text.slice();
    }

    pub fn set(diagnostic: *Diagnostic, reason: Reason, comptime format: []const u8, args: anytype) void {
        diagnostic.reason = reason;
        diagnostic.text.set(format, args);
    }
};
