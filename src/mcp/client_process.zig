//! POSIX MCP stdio client for a caller-authorized executable.
const std = @import("std");
const builtin = @import("builtin");
const client = @import("client.zig");
const stdio = @import("client_stdio.zig");
const stderr = @import("client_stderr.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = client.McpError;
const Child = std.process.Child;
const Environ = std.process.Environ;

// POSIX guarantees writes of this size to a pipe that is writable can
// complete atomically. Larger blocking writes could outlive a poll deadline.
const pipe_chunk = 512;
const supported = builtin.os.tag == .linux or builtin.os.tag == .macos;

pub const Options = struct {
    /// argv[0] is an explicitly selected absolute program, including any
    /// sandbox launcher required by the caller. Arguments are literal.
    argv: []const []const u8,
    cwd: Io.Dir,
    /// Process environment is replaced with this map. A null map is empty.
    environment: ?*const Environ.Map = null,
    /// Enabled only with a trusted `client.Options.diagnostics` reporter.
    /// The allocator and the stderr redactor must support concurrent, prompt calls.
    max_stderr_bytes: usize = stderr.default_tail_bytes,
    reaper: Reaper = .posix,
};

/// Owns only termination of the direct child returned to this connection.
pub const Reaper = struct {
    context: ?*anyopaque,
    stop: *const fn (?*anyopaque, Io, *Child) void,

    pub const posix: Reaper = .{ .context = null, .stop = forceReap };

    fn forceReap(_: ?*anyopaque, io: Io, child: *Child) void {
        if (comptime !supported) return;
        const pid = child.id orelse return;
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        // Threaded Child.kill sends TERM then waits without a deadline. Own the
        // PID until wait reaps it, and force the stopped direct child first.
        if (pid > 0) std.posix.kill(pid, .KILL) catch {
            releaseChild(io, child);
            return;
        } else {
            releaseChild(io, child);
            return;
        }
        _ = child.wait(io) catch {
            releaseChild(io, child);
            return;
        };
    }

    fn releaseChild(io: Io, child: *Child) void {
        for ([_]?Io.File{ child.stdin, child.stdout, child.stderr }) |pipe| if (pipe) |file| file.close(io);
        child.stdin = null;
        child.stdout = null;
        child.stderr = null;
        child.id = null;
    }
};

pub const Connection = struct {
    client: client.McpClient,
    process: *Process,

    /// The caller's I/O must implement bounded pipe operations and report
    /// broken pipes as errors. Use the application's initialized Io.Threaded.
    pub fn open(allocator: Allocator, io: Io, options: Options, settings: client.Options) Error!Connection {
        if (comptime !supported) return error.SpawnFailed;
        try settings.validate();
        if (options.max_stderr_bytes == 0) return error.ProtocolError;
        if (options.argv.len == 0 or !std.fs.path.isAbsolutePosix(options.argv[0])) return error.SpawnFailed;
        for (options.argv) |arg| if (std.mem.findScalar(u8, arg, 0) != null) return error.SpawnFailed;
        const process = try allocator.create(Process);
        errdefer allocator.destroy(process);
        process.* = .{ .allocator = allocator, .io = io, .reaper = options.reaper };
        if (settings.diagnostics) |reporter|
            process.stderr_drain = stderr.Drain.start(allocator, io, settings.server, reporter, options.max_stderr_bytes) catch |err| switch (err) {
                error.ConcurrencyUnavailable, error.OutOfMemory => null,
            };
        errdefer if (process.stderr_drain) |drain| drain.destroy();
        process.session = try stdio.Session.init(allocator, io, process.channel(), .{
            .context = null,
            .milliseconds = milliseconds,
        }, .{ .inbound = settings.max_frame_bytes, .outbound = settings.max_outbound_frame_bytes });
        errdefer process.session.deinit();
        var empty = Environ.Map.init(allocator);
        defer empty.deinit();
        process.child = std.process.spawn(io, .{
            .argv = options.argv,
            .cwd = .{ .dir = options.cwd },
            .environ_map = options.environment orelse &empty,
            .stdin = .pipe,
            .stdout = .pipe,
            .stderr = if (process.stderr_drain == null) .ignore else .pipe,
        }) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                if (settings.diagnostics) |reporter| reporter.report(allocator, settings.server, .spawn, .{ .string = "SpawnFailed" });
                return error.SpawnFailed;
            },
        };
        if (process.stderr_drain) |drain| {
            drain.attached(process.child.?.stderr);
            process.child.?.stderr = null;
        }
        return .{
            .client = try client.McpClient.connect(allocator, io, settings, process.transport()),
            .process = process,
        };
    }

    /// Join callers using the client before releasing its owned process.
    pub fn deinit(connection: *Connection) void {
        connection.client.deinit();
        const process = connection.process;
        process.session.deinit();
        if (process.stderr_drain) |drain| drain.destroy();
        process.allocator.destroy(process);
        connection.* = undefined;
    }
};

const Process = struct {
    allocator: Allocator,
    io: Io,
    child: ?Child = null,
    disconnected: bool = false,
    terminal_io: bool = false,
    stderr_drain: ?*stderr.Drain = null,
    reaper: Reaper,
    session: stdio.Session = undefined,

    fn transport(process: *Process) client.Transport {
        return .{ .context = process, .exchange = exchange, .notify = notify, .close = closeTransport };
    }

    fn exchange(context: *anyopaque, allocator: Allocator, io: Io, request: client.Request) Error![]u8 {
        const process: *Process = @ptrCast(@alignCast(context));
        const inner = process.session.transport();
        return inner.exchange(inner.context, allocator, io, request) catch |err| {
            process.reportTimeout(err);
            return err;
        };
    }

    fn notify(context: *anyopaque, io: Io, bytes: []const u8, timeout_ms: u64) Error!void {
        const process: *Process = @ptrCast(@alignCast(context));
        const inner = process.session.transport();
        inner.notify(inner.context, io, bytes, timeout_ms) catch |err| {
            process.reportTimeout(err);
            return err;
        };
    }

    fn closeTransport(context: *anyopaque, io: Io) void {
        const process: *Process = @ptrCast(@alignCast(context));
        const inner = process.session.transport();
        inner.close(inner.context, io);
    }

    fn reportTimeout(process: *Process, err: Error) void {
        if (err == error.Timeout) if (process.stderr_drain) |drain| drain.report();
    }

    fn channel(process: *Process) stdio.Channel {
        return .{ .context = process, .read = read, .write = write, .try_send = trySend, .close = close };
    }

    fn read(context: *anyopaque, io: Io, target: []u8, remaining: u64) Error!usize {
        const process: *Process = @ptrCast(@alignCast(context));
        const file = stdout(process) orelse return error.ConnectionClosed;
        const result = timed(io, .{ .file_read_streaming = .{ .file = file, .data = &.{target} } }, deadline(io, remaining)) catch |err| {
            if (err == error.ConnectionClosed) process.terminal_io = true;
            return err;
        };
        const count = result.file_read_streaming catch |err| {
            process.terminal_io = true;
            return if (err == error.EndOfStream) 0 else error.ConnectionClosed;
        };
        if (count == 0) process.terminal_io = true;
        return count;
    }

    fn write(context: *anyopaque, io: Io, bytes: []const u8, remaining: u64) Error!void {
        const process: *Process = @ptrCast(@alignCast(context));
        const file = stdin(process) orelse return error.ConnectionClosed;
        const timeout = deadline(io, remaining);
        var rest = bytes;
        while (rest.len != 0) {
            if (timeout.deadline.durationFromNow(io).raw.nanoseconds <= 0) return error.Timeout;
            const chunk = rest[0..@min(rest.len, pipe_chunk)];
            const result = timed(io, .{ .file_write_streaming = .{ .file = file, .data = &.{chunk} } }, timeout) catch |err| {
                if (err == error.ConnectionClosed) process.terminal_io = true;
                return err;
            };
            const count = result.file_write_streaming catch {
                process.terminal_io = true;
                return error.ConnectionClosed;
            };
            if (count == 0 or count > chunk.len) {
                process.terminal_io = true;
                return error.ConnectionClosed;
            }
            rest = rest[count..];
        }
    }

    fn trySend(context: *anyopaque, io: Io, bytes: []const u8) bool {
        const process: *Process = @ptrCast(@alignCast(context));
        if (bytes.len == 0 or bytes.len > pipe_chunk) return false;
        const file = stdin(process) orelse return false;
        const result = timed(io, .{ .file_write_streaming = .{ .file = file, .data = &.{bytes} } }, deadline(io, 0)) catch return false;
        const count = result.file_write_streaming catch |err| switch (err) {
            error.WouldBlock => return false,
            else => {
                process.disconnected = true;
                process.terminal_io = true;
                return false;
            },
        };
        if (count == bytes.len) return true;
        if (count != 0) {
            process.disconnected = true;
            process.terminal_io = true;
        }
        return false;
    }

    fn stdin(process: *const Process) ?Io.File {
        if (process.disconnected) return null;
        return if (process.child) |child| child.stdin else null;
    }

    fn stdout(process: *const Process) ?Io.File {
        if (process.disconnected) return null;
        return if (process.child) |child| child.stdout else null;
    }

    fn close(context: *anyopaque, _: Io) void {
        const process: *Process = @ptrCast(@alignCast(context));
        if (process.stderr_drain) |drain| {
            if (process.terminal_io) drain.awaitTerminal();
            drain.stop();
            if (process.terminal_io) drain.report();
        }
        if (process.child) |*child| process.reaper.stop(process.reaper.context, process.io, child);
        process.child = null;
        process.disconnected = true;
    }
};

fn milliseconds(_: ?*anyopaque, io: Io) u64 {
    return @intCast(@max(0, Io.Clock.awake.now(io).toMilliseconds()));
}

fn deadline(io: Io, remaining: u64) Io.Timeout {
    const duration: Io.Clock.Duration = .{ .clock = .awake, .raw = .fromMilliseconds(@intCast(@min(remaining, std.math.maxInt(i64)))) };
    return .{ .deadline = .fromNow(io, duration) };
}

fn timed(io: Io, operation: Io.Operation, timeout: Io.Timeout) Error!Io.Operation.Result {
    var storage: [1]Io.Operation.Storage = undefined;
    var batch = Io.Batch.init(&storage);
    defer batch.cancel(io);
    _ = batch.add(operation);
    batch.awaitConcurrent(io, timeout) catch |err| {
        batch.cancel(io);
        // A read may have consumed bytes concurrently with cancellation.
        // Deliver its completion and preserve cancellation for the next call.
        if (batch.next()) |complete| {
            if (err == error.Canceled) io.recancel();
            return complete.result;
        }
        return switch (err) {
            error.Canceled => error.Canceled,
            error.Timeout => error.Timeout,
            error.ConcurrencyUnavailable => error.ConnectionClosed,
        };
    };
    const complete = batch.next() orelse return error.ConnectionClosed;
    return complete.result;
}

test {
    _ = @import("client_process_conformance.zig");
}
