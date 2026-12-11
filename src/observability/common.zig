const std = @import("std");

pub fn validText(text: []const u8, max_units: usize) bool {
    if (text.len > max_units *| 3) return false;
    const view = std.unicode.Utf8View.init(text) catch return false;
    var cursor = view.iterator();
    var units: usize = 0;
    while (cursor.nextCodepoint()) |codepoint| {
        if (codepoint == 0) return false;
        units += if (codepoint > 0xffff) @as(usize, 2) else 1;
        if (units > max_units) return false;
    }
    return true;
}

pub const Clock = struct {
    context: ?*anyopaque,
    now_fn: *const fn (?*anyopaque, std.Io) i64,
    sleep_fn: *const fn (?*anyopaque, std.Io, u32) std.Io.Cancelable!void,
    monotonic_fn: ?*const fn (?*anyopaque, std.Io) i64 = null,

    pub const standard: Clock = .{ .context = null, .now_fn = nowWall, .sleep_fn = sleepIo, .monotonic_fn = nowAwake };

    pub fn nowMillis(clock: Clock, io: std.Io) i64 {
        return clock.now_fn(clock.context, io);
    }

    pub fn monotonicMillis(clock: Clock, io: std.Io) i64 {
        return (clock.monotonic_fn orelse clock.now_fn)(clock.context, io);
    }

    pub fn sleep(clock: Clock, io: std.Io, milliseconds: u32) std.Io.Cancelable!void {
        return clock.sleep_fn(clock.context, io, milliseconds);
    }

    fn nowWall(_: ?*anyopaque, io: std.Io) i64 {
        return std.Io.Clock.real.now(io).toMilliseconds();
    }

    fn nowAwake(_: ?*anyopaque, io: std.Io) i64 {
        return std.Io.Clock.awake.now(io).toMilliseconds();
    }

    fn sleepIo(_: ?*anyopaque, io: std.Io, milliseconds: u32) std.Io.Cancelable!void {
        return std.Io.sleep(io, .fromMilliseconds(milliseconds), .awake);
    }
};

pub const Signal = enum { traces, metrics, logs };
