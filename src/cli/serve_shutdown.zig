//! POSIX termination joins server request scopes before releasing CLI services.
const builtin = @import("builtin");
const std = @import("std");
const smithers = @import("smithers");
const Io = std.Io;
const Server = smithers.gateway.http.Server;

const posix = std.posix;
const supported = builtin.os.tag == .linux or builtin.os.tag == .macos;

pub const Signals = if (supported) PosixSignals else struct {
    pub fn install() error{OtlpSignalsUnavailable}!@This() {
        return error.OtlpSignalsUnavailable;
    }

    pub fn deinit(_: @This()) void {}

    pub fn run(_: @This(), _: *Server, _: std.mem.Allocator, _: Io, _: usize) error{OtlpSignalsUnavailable}!u8 {
        return error.OtlpSignalsUnavailable;
    }

    pub fn runTask(_: @This(), _: Io, comptime task: anytype, _: std.meta.ArgsTuple(@TypeOf(task))) error{OtlpSignalsUnavailable}!u8 {
        return error.OtlpSignalsUnavailable;
    }
};

const PosixSignals = struct {
    interrupt: posix.Sigaction = undefined,
    terminate: posix.Sigaction = undefined,

    var pending: std.atomic.Value(u8) = .init(0);

    pub fn install() error{OtlpSignalsUnavailable}!PosixSignals {
        pending.store(0, .monotonic);
        var signals: PosixSignals = .{};
        const action: posix.Sigaction = .{
            .handler = .{ .handler = signal },
            .mask = posix.sigemptyset(),
            .flags = 0,
        };
        posix.sigaction(.INT, &action, &signals.interrupt);
        posix.sigaction(.TERM, &action, &signals.terminate);
        return signals;
    }

    pub fn deinit(signals: PosixSignals) void {
        posix.sigaction(.TERM, &signals.terminate, null);
        posix.sigaction(.INT, &signals.interrupt, null);
    }

    pub fn run(signals: PosixSignals, server: *Server, allocator: std.mem.Allocator, io: Io, connections: usize) !u8 {
        return signals.runTask(io, Server.run, .{ server, allocator, io, connections });
    }

    pub fn runTask(_: PosixSignals, io: Io, comptime task: anytype, args: std.meta.ArgsTuple(@TypeOf(task))) !u8 {
        const Result = union(enum) { listening: anyerror!void, signal: Io.Cancelable!u8 };
        var results: [2]Result = undefined;
        var tasks: Io.Select(Result) = .init(io, &results);
        defer tasks.cancelDiscard();
        try tasks.concurrent(.signal, wait, .{io});
        try tasks.concurrent(.listening, task, args);
        return switch (try tasks.await()) {
            .listening => |outcome| block: {
                try outcome;
                break :block 0;
            },
            .signal => |outcome| 128 + try outcome,
        };
    }

    fn signal(kind: posix.SIG) callconv(.c) void {
        _ = pending.cmpxchgStrong(0, @intCast(@backingInt(kind)), .monotonic, .monotonic);
    }

    fn wait(io: Io) Io.Cancelable!u8 {
        while (true) {
            const kind = pending.load(.monotonic);
            if (kind != 0) return kind;
            try Io.sleep(io, .fromMilliseconds(50), .awake);
        }
    }
};
