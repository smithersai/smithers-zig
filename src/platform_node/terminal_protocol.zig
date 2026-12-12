//! Shared byte/control protocol for headless terminal attachments.
const std = @import("std");

const Allocator = std.mem.Allocator;

pub const max_frame_bytes = 64 * 1024;
pub const max_cols = 1000;
pub const max_rows = 500;

pub const Access = enum { read, write };
pub const EndReason = enum { closed, slept, lost, revoked };
pub const Size = struct {
    cols: u16,
    rows: u16,

    pub fn valid(size: Size) bool {
        return size.cols > 0 and size.cols <= max_cols and size.rows > 0 and size.rows <= max_rows;
    }
};

pub const CloseCode = enum(u16) { ended = 1000, unsupported = 1003, no_access = 1008, too_big = 1009, failed = 1011 };

pub fn isFinal(code: u16) bool {
    return switch (code) {
        @backingInt(CloseCode.ended),
        @backingInt(CloseCode.unsupported),
        @backingInt(CloseCode.no_access),
        @backingInt(CloseCode.too_big),
        => true,
        else => false,
    };
}

pub fn reconnectDelay(attempt: usize) ?u32 {
    if (attempt == 0 or attempt > 10) return null;
    return @min(@as(u32, 1000) << @as(u5, @intCast(attempt - 1)), 30_000);
}

pub const ServerControl = union(enum) {
    ready: Access,
    ended: EndReason,

    /// The writer supplies its own buffer or transport.
    pub fn encode(control: ServerControl, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (control) {
            .ready => |access| try writer.print("{{\"type\":\"ready\",\"access\":\"{s}\"}}", .{@tagName(access)}),
            .ended => |reason| try writer.print("{{\"type\":\"ended\",\"reason\":\"{s}\"}}", .{@tagName(reason)}),
        }
    }
};

pub fn decodeResize(allocator: Allocator, frame: []const u8) error{ OutOfMemory, FrameTooBig, UnsupportedControl }!Size {
    if (frame.len > max_frame_bytes) return error.FrameTooBig;
    if (!std.unicode.utf8ValidateSlice(frame)) return error.UnsupportedControl;
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, frame, .{ .duplicate_field_behavior = .use_last }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.UnsupportedControl,
    };
    defer parsed.deinit();
    if (parsed.value != .object) return error.UnsupportedControl;
    const fields = parsed.value.object;
    const kind = fields.get("type") orelse return error.UnsupportedControl;
    if (kind != .string or !std.mem.eql(u8, kind.string, "resize")) return error.UnsupportedControl;
    return .{
        .cols = dimension(fields.get("cols"), max_cols) orelse return error.UnsupportedControl,
        .rows = dimension(fields.get("rows"), max_rows) orelse return error.UnsupportedControl,
    };
}

fn dimension(value: ?std.json.Value, limit: u16) ?u16 {
    const item = value orelse return null;
    const n = switch (item) {
        .integer => |integer| @as(f64, @floatFromInt(integer)),
        .float => |float| float,
        else => return null,
    };
    if (!std.math.isFinite(n) or n < 1 or n > @as(f64, @floatFromInt(limit)) or @floor(n) != n) return null;
    return @intFromFloat(n);
}
