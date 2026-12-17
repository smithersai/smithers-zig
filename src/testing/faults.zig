//! Process fault injection and scoped test clocks over injected services.
const std = @import("std");
const builtin = @import("builtin");
const process_table = @import("process_table.zig");
const engine = @import("../engine.zig");
const scope_api = @import("../scope.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
pub const default_timeout_ms: u32 = 5_000;
const poll_interval: Io.Duration = .fromMilliseconds(25);

pub const Signal = enum { probe, kill, terminate };
pub const Target = union(enum) {
    process: i32,
    group: i32,

    fn id(target: Target) i32 {
        return switch (target) {
            .process, .group => |value| value,
        };
    }
};

pub const ProcessError = Io.Cancelable || error{
    ProcessNotFound,
    PermissionDenied,
    SignalFailed,
    UnsupportedProcessSignal,
};

pub const ProcessSignals = struct {
    context: ?*anyopaque,
    send: *const fn (?*anyopaque, Io, Target, Signal) ProcessError!void,

    pub const native: ProcessSignals = .{ .context = null, .send = sendNative };

    fn sendNative(_: ?*anyopaque, io: Io, target: Target, signal: Signal) ProcessError!void {
        if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.UnsupportedProcessSignal;
        try io.checkCancel();
        const id = target.id();
        if (id <= 0) return error.ProcessNotFound;
        const pid = if (target == .group) -id else id;
        const value: std.posix.SIG = switch (signal) {
            .probe => @fromBackingInt(@intCast(0)),
            .kill => .KILL,
            .terminate => .TERM,
        };
        std.posix.kill(pid, value) catch |err| switch (err) {
            error.ProcessNotFound, error.PermissionDenied => |cause| return cause,
            else => return error.SignalFailed,
        };
    }
};

pub fn isAlive(io: Io, signals: ProcessSignals, target: Target) ProcessError!bool {
    if (target.id() <= 0) return false;
    signals.send(signals.context, io, target, .probe) catch |err| switch (err) {
        error.ProcessNotFound => return false,
        error.PermissionDenied => return true,
        else => |cause| return cause,
    };
    return true;
}

pub const FaultError = ProcessError || error{
    AlreadyExited,
    InvalidProcessId,
    InvalidFaultSignal,
    FaultTimedOut,
};

/// The caller owns a process it launched for the fault test and arranges for
/// its parent to reap it. A successful result confirms the PID disappeared.
pub fn killProcess(io: Io, signals: ProcessSignals, pid: i32, signal: Signal, timeout_ms: u32) FaultError!void {
    if (pid <= 0) return error.InvalidProcessId;
    if (signal == .probe) return error.InvalidFaultSignal;
    const target: Target = .{ .process = pid };
    signals.send(signals.context, io, target, signal) catch |err| switch (err) {
        error.ProcessNotFound => return error.AlreadyExited,
        else => |cause| return cause,
    };
    const deadline = Deadline.init(io, timeout_ms);
    while (try isAlive(io, signals, target)) try deadline.wait(io);
}

/// Teardown of a group created by the fixture. A missing group is successful.
pub fn killGroup(io: Io, signals: ProcessSignals, pgid: i32, signal: Signal) FaultError!void {
    if (pgid <= 0) return;
    if (signal == .probe) return error.InvalidFaultSignal;
    signals.send(signals.context, io, .{ .group = pgid }, signal) catch |err| switch (err) {
        error.ProcessNotFound => return,
        else => |cause| return cause,
    };
}

pub const Predicate = struct {
    context: ?*anyopaque,
    check: *const fn (?*anyopaque, Io) anyerror!bool,
};

pub fn waitFor(io: Io, predicate: Predicate, timeout_ms: u32) anyerror!void {
    const deadline = Deadline.init(io, timeout_ms);
    while (true) {
        try io.checkCancel();
        if (try predicate.check(predicate.context, io)) return;
        try deadline.wait(io);
    }
}

pub fn parentPid(allocator: Allocator, io: Io, transport: process_table.Transport, pid: i32, timeout_ms: u32) anyerror!?i32 {
    const output = try process_table.query(allocator, io, .{ .pid = pid, .columns = &.{.ppid}, .timeout_ms = timeout_ms }, transport);
    defer allocator.free(output);
    const text = std.mem.trim(u8, output, " \t\r\n");
    if (text.len == 0) return null;
    for (text) |byte| if (!std.ascii.isDigit(byte)) return error.InvalidProcessProbeOutput;
    const value = std.fmt.parseUnsigned(i32, text, 10) catch return error.InvalidProcessProbeOutput;
    return value;
}

pub fn waitForReparent(
    allocator: Allocator,
    io: Io,
    transport: process_table.Transport,
    pid: i32,
    expected_parent: i32,
    timeout_ms: u32,
) anyerror!i32 {
    const deadline = Deadline.init(io, timeout_ms);
    while (true) {
        const remaining = @max(0, deadline.remaining(io));
        const milliseconds: u32 = @intCast(@min(timeout_ms, @divFloor(remaining + std.time.ns_per_ms - 1, std.time.ns_per_ms)));
        const parent = try parentPid(allocator, io, transport, pid, milliseconds) orelse return error.ProcessNotFound;
        if (parent != expected_parent) return parent;
        try deadline.wait(io);
    }
}

const Deadline = struct {
    at: Io.Timestamp,

    fn init(io: Io, timeout_ms: u32) Deadline {
        const now = Io.Clock.awake.now(io).nanoseconds;
        const timeout: Io.Duration = .fromMilliseconds(timeout_ms);
        return .{ .at = .{ .nanoseconds = now +| timeout.nanoseconds } };
    }

    fn remaining(deadline: Deadline, io: Io) i128 {
        return @as(i128, deadline.at.nanoseconds) - Io.Clock.awake.now(io).nanoseconds;
    }

    fn wait(deadline: Deadline, io: Io) (Io.Cancelable || error{FaultTimedOut})!void {
        const left = deadline.remaining(io);
        if (left <= 0) return error.FaultTimedOut;
        try Io.sleep(io, .{ .nanoseconds = @intCast(@min(left, poll_interval.nanoseconds)) }, .awake);
    }
};

test "native fault test signals and observes reaping of its own child" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    const testing = std.testing;
    const io = testing.io;
    var child = try std.process.spawn(io, .{ .argv = &.{ "/bin/sleep", "30" }, .stdin = .ignore, .stdout = .ignore, .stderr = .ignore });
    defer child.kill(io);
    const pid = child.id orelse return error.MissingFaultFixturePid;
    try testing.expect(try isAlive(io, .native, .{ .process = pid }));
    var reaper = try io.concurrent(std.process.Child.wait, .{ &child, io });
    defer {
        const term = reaper.cancel(io);
        if (term) |_| {} else |err| switch (err) {
            error.Canceled => {},
            else => std.log.err("fault fixture could not reap its child: {t}", .{err}),
        }
    }
    try killProcess(io, .native, pid, .kill, default_timeout_ms);
    const term = try reaper.await(io);
    try testing.expectEqual(.KILL, term.signal);
}

test "fault injection distinguishes stale targets, probe denials and an expired deadline" {
    const testing = std.testing;
    const Fixture = struct {
        status: ?ProcessError = null,
        calls: usize = 0,
        target: Target = .{ .process = 0 },
        signal: Signal = .probe,

        fn send(pointer: ?*anyopaque, _: Io, target: Target, signal: Signal) ProcessError!void {
            const fixture: *@This() = @ptrCast(@alignCast(pointer.?));
            fixture.calls += 1;
            fixture.target = target;
            fixture.signal = signal;
            if (fixture.status) |err| return err;
        }
    };
    var fixture: Fixture = .{};
    const signals: ProcessSignals = .{ .context = &fixture, .send = Fixture.send };
    const io = testing.io;
    try testing.expectError(error.InvalidProcessId, killProcess(io, signals, -1, .kill, 0));
    try testing.expectError(error.InvalidFaultSignal, killProcess(io, signals, 42, .probe, 0));
    try testing.expectEqual(0, fixture.calls);
    fixture.status = error.ProcessNotFound;
    try testing.expectError(error.AlreadyExited, killProcess(io, signals, 42, .kill, 0));
    try testing.expectEqual(.kill, fixture.signal);
    try killGroup(io, signals, 12, .terminate);
    try testing.expectEqual(12, fixture.target.group);
    fixture.status = error.PermissionDenied;
    try testing.expect(try isAlive(io, signals, .{ .process = 42 }));
    try testing.expectError(error.PermissionDenied, killGroup(io, signals, 12, .kill));
    fixture.status = null;
    try testing.expectError(error.FaultTimedOut, killProcess(io, signals, 42, .kill, 0));
    try testing.expectEqual(.probe, fixture.signal);
}

test "fault reparent probe distinguishes a changed parent, exit and invalid output" {
    const testing = std.testing;
    const Fixture = struct {
        response: []const u8,
        timeout: ?u64 = null,

        fn run(pointer: ?*anyopaque, owner: Allocator, _: Io, request: process_table.Request) anyerror!std.process.RunResult {
            const fixture: *@This() = @ptrCast(@alignCast(pointer.?));
            fixture.timeout = request.timeout_ms;
            const output = try owner.dupe(u8, fixture.response);
            errdefer owner.free(output);
            return .{ .stdout = output, .stderr = try owner.alloc(u8, 0), .term = .{ .exited = if (output.len == 0) 1 else 0 } };
        }
    };
    var fixture: Fixture = .{ .response = "  1\n" };
    const transport: process_table.Transport = .{ .context = &fixture, .run = Fixture.run };
    try testing.expectEqual(1, try waitForReparent(testing.allocator, testing.io, transport, 42, 19, 0));
    try testing.expectEqual(0, fixture.timeout.?);
    try testing.expectError(error.FaultTimedOut, waitForReparent(testing.allocator, testing.io, transport, 42, 1, 0));
    fixture.response = "";
    try testing.expectError(error.ProcessNotFound, waitForReparent(testing.allocator, testing.io, transport, 42, 1, 0));
    fixture.response = "1_000";
    try testing.expectError(error.InvalidProcessProbeOutput, waitForReparent(testing.allocator, testing.io, transport, 42, 1, 0));
}

test "scoped skew leaves the injected base clock intact" {
    const Fixture = struct {
        fn now(pointer: ?*anyopaque, _: Io) i64 {
            const value: *const i64 = @ptrCast(@alignCast(pointer.?));
            return value.*;
        }
    };
    const testing = std.testing;
    var wall: i64 = 10;
    const base: engine.Clock = .{ .context = &wall, .now_ms = Fixture.now };
    var clock: SkewedClock = .init(base, 30);
    var scope: scope_api.Scope = .init(testing.allocator, testing.io, .sequential);
    defer {
        var cleanup = scope.close(.success);
        cleanup.deinit();
    }
    try clock.bindScope(&scope);
    const service = clock.service();
    try testing.expectEqual(40, service.now_ms(service.context, testing.io));
    try clock.advance(-3);
    wall = 11;
    try testing.expectEqual(38, service.now_ms(service.context, testing.io));
    try testing.expectError(error.ClockOverflow, clock.advance(std.math.maxInt(i64)));
    try testing.expectEqual(11, base.now_ms(base.context, testing.io));
    var cleanup = scope.close(.{ .failure = error.TestFault });
    defer cleanup.deinit();
    var cursor: usize = 0;
    try testing.expectEqual(null, cleanup.nextFailure(&cursor));
    try testing.expectEqual(11, service.now_ms(service.context, testing.io));
    clock.restore();
    try testing.expectEqual(11, service.now_ms(service.context, testing.io));
}

/// A scoped wall clock for injected engine and deadline services. Waiting
/// still uses the caller's monotonic I/O clock.
pub const SkewedClock = struct {
    base: engine.Clock,
    offset_ms: std.atomic.Value(i64),

    pub fn init(base: engine.Clock, offset_ms: i64) SkewedClock {
        return .{ .base = base, .offset_ms = .init(offset_ms) };
    }

    pub fn service(clock: *SkewedClock) engine.Clock {
        return .{ .context = clock, .now_ms = now };
    }

    /// Keep the clock at this address until the scope has joined its finalizers.
    pub fn bindScope(clock: *SkewedClock, scope: *scope_api.Scope) (Allocator.Error || error{ScopeClosed})!void {
        try scope.addOpenFinalizer(.{ .context = clock, .run = restoreOnExit });
    }

    pub fn advance(clock: *SkewedClock, delta_ms: i64) error{ClockOverflow}!void {
        var current = clock.offset_ms.load(.monotonic);
        while (true) {
            const next = std.math.add(i64, current, delta_ms) catch return error.ClockOverflow;
            current = clock.offset_ms.cmpxchgWeak(current, next, .monotonic, .monotonic) orelse return;
        }
    }

    pub fn restore(clock: *SkewedClock) void {
        clock.offset_ms.store(0, .monotonic);
    }

    fn restoreOnExit(userdata: ?*anyopaque, _: Io, _: scope_api.Exit) anyerror!void {
        const clock: *SkewedClock = @ptrCast(@alignCast(userdata.?));
        clock.restore();
    }

    fn now(userdata: ?*anyopaque, io: Io) i64 {
        const clock: *SkewedClock = @ptrCast(@alignCast(userdata.?));
        const wall = clock.base.now_ms(clock.base.context, io);
        return wall +| clock.offset_ms.load(.monotonic);
    }
};
