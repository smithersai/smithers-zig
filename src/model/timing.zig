//! Credential-free clocks and stage offsets for model calls.
const std = @import("std");

const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const FailedTry = struct {
    sentMs: ?f64 = null,
    failedMs: f64,
    code: []const u8,
    httpStatus: ?u16 = null,

    pub fn jsonStringify(value: FailedTry, writer: *std.json.Stringify) Io.Writer.Error!void {
        try writeFields(value, writer);
    }
};

pub const Timing = struct {
    startedAt: ?f64 = null,
    attempts: ?i64 = null,
    requestBytes: ?f64 = null,
    preparedMs: ?f64 = null,
    signedMs: ?f64 = null,
    sentMs: ?f64 = null,
    headersMs: ?f64 = null,
    firstEventMs: ?f64 = null,
    firstThinkingMs: ?f64 = null,
    firstOutputMs: ?f64 = null,
    lastOutputMs: ?f64 = null,
    completedMs: ?f64 = null,
    closedMs: ?f64 = null,
    failedTries: ?[]const FailedTry = null,

    pub fn jsonStringify(value: Timing, writer: *std.json.Stringify) Io.Writer.Error!void {
        try writeFields(value, writer);
    }

    /// Copies borrowed try codes and descriptors into the operation arena.
    pub fn detach(value: Timing, arena: Allocator) Allocator.Error!Timing {
        var owned = value;
        if (value.failedTries) |recorded| {
            const tries = try arena.dupe(FailedTry, recorded);
            for (tries) |*failed| failed.code = try arena.dupe(u8, failed.code);
            owned.failedTries = tries;
        }
        return owned;
    }
};

fn writeFields(value: anytype, writer: *std.json.Stringify) Io.Writer.Error!void {
    try writer.beginObject();
    inline for (@typeInfo(@TypeOf(value)).@"struct".field_names) |field| {
        const member = @field(value, field);
        if (@typeInfo(@TypeOf(member)) == .optional) {
            if (member) |present| {
                try writer.objectField(field);
                try writer.write(present);
            }
        } else {
            try writer.objectField(field);
            try writer.write(member);
        }
    }
    try writer.endObject();
}

pub const Clock = struct {
    context: ?*anyopaque,
    now: *const fn (?*anyopaque, Io) i64,

    pub const realtime: Clock = .{ .context = null, .now = nowRealtime };

    fn nowRealtime(_: ?*anyopaque, io: Io) i64 {
        return Io.Clock.real.now(io).toMilliseconds();
    }
};

pub const Watch = struct {
    allocator: Allocator,
    io: Io,
    clock: Clock,
    started: i64,
    timing: Timing,
    failures: std.ArrayList(FailedTry) = .empty,

    pub fn start(allocator: Allocator, io: Io, clock: Clock) Watch {
        const started = clock.now(clock.context, io);
        return .{ .allocator = allocator, .io = io, .clock = clock, .started = started, .timing = .{
            .startedAt = @floatFromInt(started),
        } };
    }

    pub fn deinit(watch: *Watch) void {
        for (watch.failures.items) |recorded| watch.allocator.free(recorded.code);
        watch.failures.deinit(watch.allocator);
        watch.* = undefined;
    }

    pub fn prepared(watch: *Watch, bytes: usize) void {
        watch.timing.requestBytes = @floatFromInt(bytes);
        watch.timing.preparedMs = watch.now();
    }

    pub fn signed(watch: *Watch) void {
        watch.timing.signedMs = watch.now();
    }

    pub fn sent(watch: *Watch, timestamp: i64) void {
        watch.timing.attempts = (watch.timing.attempts orelse 0) +| 1;
        watch.timing.sentMs = watch.offset(timestamp);
    }

    pub fn failed(watch: *Watch, sent_at: ?i64, failed_at: i64, code: []const u8, status: ?u16) Allocator.Error!void {
        const public = try watch.allocator.dupe(u8, code);
        errdefer watch.allocator.free(public);
        try watch.failures.append(watch.allocator, .{
            .sentMs = if (sent_at) |at| watch.offset(at) else null,
            .failedMs = watch.offset(failed_at),
            .code = public,
            .httpStatus = status,
        });
    }

    pub fn headers(watch: *Watch) void {
        watch.timing.headersMs = watch.now();
    }

    pub fn frame(watch: *Watch) void {
        if (watch.timing.firstEventMs == null) watch.timing.firstEventMs = watch.now();
    }

    pub fn thinking(watch: *Watch) void {
        if (watch.timing.firstThinkingMs == null) watch.timing.firstThinkingMs = watch.now();
    }

    pub fn output(watch: *Watch) void {
        const time = watch.now();
        if (watch.timing.firstOutputMs == null) watch.timing.firstOutputMs = time;
        watch.timing.lastOutputMs = time;
    }

    pub fn completed(watch: *Watch) void {
        if (watch.timing.completedMs == null) watch.timing.completedMs = watch.now();
    }

    pub fn closed(watch: *Watch) void {
        if (watch.timing.closedMs == null) watch.timing.closedMs = watch.now();
    }

    /// The returned try evidence borrows the watch until the next mutation.
    pub fn read(watch: *const Watch) Timing {
        var value = watch.timing;
        if (watch.failures.items.len != 0) value.failedTries = watch.failures.items;
        return value;
    }

    fn now(watch: *const Watch) f64 {
        return watch.offset(watch.clock.now(watch.clock.context, watch.io));
    }

    fn offset(watch: *const Watch, time: i64) f64 {
        return @floatFromInt(time -| watch.started);
    }
};

test "model timing tracks observed stages only and retains detached failed tries in order" {
    const Fixture = struct {
        fn now(pointer: ?*anyopaque, _: Io) i64 {
            const time: *const i64 = @ptrCast(@alignCast(pointer.?));
            return time.*;
        }
    };
    const allocator = std.testing.allocator;
    var clock: i64 = 1234;
    var watch = Watch.start(allocator, std.testing.io, .{ .context = &clock, .now = Fixture.now });
    defer watch.deinit();
    clock += 2;
    watch.prepared(50);
    clock += 1;
    watch.signed();
    watch.sent(clock);
    try watch.failed(clock, clock + 4, "transport", null);
    clock += 7;
    watch.sent(clock);
    clock += 11;
    watch.headers();
    watch.frame();
    clock += 4;
    watch.output();
    clock += 12;
    watch.output();
    watch.completed();
    watch.closed();
    clock += 20;
    watch.closed();
    const observed = watch.read();
    try std.testing.expectEqual(@as(i64, 2), observed.attempts.?);
    try std.testing.expectEqual(@as(f64, 2), observed.preparedMs.?);
    try std.testing.expectEqual(@as(f64, 21), observed.firstEventMs.?);
    try std.testing.expectEqual(@as(f64, 25), observed.firstOutputMs.?);
    try std.testing.expectEqual(@as(f64, 37), observed.lastOutputMs.?);
    try std.testing.expectEqual(@as(f64, 37), observed.closedMs.?);
    try std.testing.expect(observed.firstThinkingMs == null);
    try std.testing.expectEqualStrings("transport", observed.failedTries.?[0].code);
}
