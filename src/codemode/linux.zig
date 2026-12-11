//! Linux native Code Mode using separate Bubblewrap compiler and guest sandboxes.
const std = @import("std");
const builtin = @import("builtin");
const crypto = @import("../crypto.zig");
const runner = @import("runner.zig");
const seccomp = @import("seccomp.zig");
const wire = @import("wire.zig");

const guest_source = @embedFile("guest.zig");
const compiler_limit = 16 * 1024 * 1024;
const source_limit = 1024 * 1024;
const missing_file = error.RunnerUnavailable;

const isolation = [_][]const u8{
    "--unshare-all",     "--unshare-user", "--disable-userns", "--assert-userns-disabled", "--new-session",
    "--die-with-parent", "--clearenv",     "--cap-drop",       "ALL",
};

pub const Phase = enum { validate, prepare, compile, execute, complete, cleanup };

pub const Failure = struct {
    phase: Phase,
    reason: runner.ScriptFailure,
    elapsed_ms: i64,
};

pub const Observer = struct {
    context: ?*anyopaque,
    event_fn: *const fn (?*anyopaque, [64]u8, Phase) void,
    failure_fn: ?*const fn (?*anyopaque, [64]u8, Failure) void = null,

    fn emit(observer: Observer, script: runner.Script, phase: Phase) void {
        observer.event_fn(observer.context, script.digest, phase);
    }

    fn fail(observer: Observer, io: std.Io, script: runner.Script, phase: Phase, started: std.Io.Timestamp, reason: runner.ScriptFailure) void {
        const report = observer.failure_fn orelse return;
        const now = std.Io.Clock.awake.now(io);
        report(observer.context, script.digest, .{ .phase = phase, .reason = reason, .elapsed_ms = @max(0, now.toMilliseconds() -| started.toMilliseconds()) });
    }
};

pub const Sandbox = struct {
    zig_root: []const u8,
    bubblewrap: []const u8,
    timeout: []const u8 = "/usr/bin/timeout",
    prlimit: []const u8 = "/usr/bin/prlimit",
    scratch: []const u8,
    digester: crypto.Digest,
    observer: Observer,
    max_calls: u32 = 64,

    pub fn runnerService(sandbox: *const Sandbox) runner.Runner {
        return .{ .context = sandbox, .run_fn = run };
    }

    fn run(
        context: *const anyopaque,
        allocator: std.mem.Allocator,
        io: std.Io,
        script: runner.Script,
        handler: runner.Handler,
    ) runner.ScriptFailure!runner.OwnedOutcome {
        if (builtin.os.tag != .linux) return error.RunnerUnavailable;
        const target = switch (builtin.cpu.arch) {
            .x86_64 => [_][]const u8{ "-target", "x86_64-linux-musl", "-fno-llvm" },
            .aarch64 => [_][]const u8{ "-target", "aarch64-linux-musl", "-fllvm" },
            else => return error.RunnerUnavailable,
        };
        const sandbox: *const Sandbox = @ptrCast(@alignCast(context));
        sandbox.observer.emit(script, .validate);
        if (script.text.len > source_limit) return error.ResourceLimit;
        if (!std.unicode.utf8ValidateSlice(script.text)) return error.Compile;
        for ([_][]const u8{ sandbox.zig_root, sandbox.bubblewrap, sandbox.timeout, sandbox.prlimit, sandbox.scratch }) |p| {
            if (!std.fs.path.isAbsolute(p)) return error.RunnerUnavailable;
        }
        var arena_state = std.heap.ArenaAllocator.init(allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var token: [16]u8 = undefined;
        io.randomSecure(&token) catch |err| return translate(err);
        const name = "cell-" ++ std.fmt.bytesToHex(token, .lower);
        const path = try std.fs.path.join(arena, &.{ sandbox.scratch, name });
        sandbox.observer.emit(script, .prepare);
        std.Io.Dir.createDirAbsolute(io, path, .fromMode(0o700)) catch |err| return translate(err);
        defer std.Io.Dir.cwd().deleteTree(io, path) catch |err| {
            sandbox.observer.emit(script, .cleanup);
            std.log.warn("Code Mode scratch cleanup failed: {s}", .{@errorName(err)});
        };
        const dir = std.Io.Dir.openDirAbsolute(io, path, .{}) catch |err| return translate(err);
        defer dir.close(io);
        try prepare(io, dir, script);
        sandbox.observer.emit(script, .compile);
        const compile_started = std.Io.Clock.awake.now(io);
        sandbox.compile(arena, io, dir, path, target) catch |err| {
            sandbox.observer.fail(io, script, .compile, compile_started, err);
            return err;
        };
        sandbox.observer.emit(script, .execute);
        const execution_started = std.Io.Clock.awake.now(io);
        const result = sandbox.execute(allocator, arena, io, dir, path, handler) catch |err| {
            sandbox.observer.fail(io, script, .execute, execution_started, err);
            return err;
        };
        sandbox.observer.emit(script, .complete);
        return result;
    }

    fn compile(
        sandbox: *const Sandbox,
        arena: std.mem.Allocator,
        io: std.Io,
        dir: std.Io.Dir,
        path: []const u8,
        target: [3][]const u8,
    ) runner.ScriptFailure!void {
        const source = try std.fs.path.join(arena, &.{ path, "input" });
        const output = try std.fs.path.join(arena, &.{ path, "out" });
        const argv = [_][]const u8{
            sandbox.timeout,    "--signal=KILL",   "--kill-after=1s",   "45s",          sandbox.prlimit,
            "--core=0",         "--as=3221225472", "--fsize=134217728", "--nofile=256", "--",
            sandbox.bubblewrap,
        } ++ isolation ++ [_][]const u8{
            "--ro-bind", sandbox.zig_root, "/zig",         "--ro-bind",   source,         "/input",             "--bind",      output,                    "/out",
            "--size",    "268435456",      "--tmpfs",      "/tmp",        "--setenv",     "HOME",               "/tmp",        "--chdir",                 "/input",
            "--proc",    "/proc",          "--remount-ro", "/proc",       "--remount-ro", "/",                  "/zig/zig",    "build-exe",               "-ODebug",
            "-fstrip",   "-mcpu",          "baseline",     "--cache-dir", "/tmp/local",   "--global-cache-dir", "/tmp/global", "-femit-bin=/out/program",
        } ++ target ++ [_][]const u8{
            "-j2", "--dep", "smithers", "-Mroot=/input/program.zig", "-Msmithers=/input/guest.zig",
        };
        var env = std.process.Environ.Map.init(arena);
        defer env.deinit();
        const result = std.process.run(arena, io, .{
            .argv = &argv,
            .environ_map = &env,
            .stdout_limit = .limited(64 * 1024),
            .stderr_limit = .limited(64 * 1024),
            .timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(47) } },
        }) catch |err| return translate(err);
        if (!result.term.success()) {
            if (std.mem.startsWith(u8, result.stderr, "bwrap:")) return missing_file;
            if (guestFailure(result.term) == error.ResourceLimit) return error.ResourceLimit;
            return error.Compile;
        }
        const stat = dir.statFile(io, "out/program", .{ .follow_symlinks = false }) catch |err| return translate(err);
        if (stat.kind != .file or stat.size > compiler_limit) return error.Compile;
    }

    fn execute(
        sandbox: *const Sandbox,
        allocator: std.mem.Allocator,
        arena: std.mem.Allocator,
        io: std.Io,
        dir: std.Io.Dir,
        path: []const u8,
        handler: runner.Handler,
    ) runner.ScriptFailure!runner.OwnedOutcome {
        const filter = dir.openFile(io, "seccomp", .{}) catch |err| return translate(err);
        defer filter.close(io);
        const fd = try std.fmt.allocPrint(arena, "{d}", .{filter.handle});
        const program = try std.fs.path.join(arena, &.{ path, "out", "program" });
        const argv = [_][]const u8{
            sandbox.timeout, "--signal=KILL",    "--kill-after=1s", "5s",        sandbox.prlimit,
            "--core=0",      "--as=268435456",   "--cpu=3",         "--fsize=0", "--nofile=64",
            "--",            sandbox.bubblewrap,
        } ++ isolation ++ [_][]const u8{
            "--ro-bind", program, "/program", "--chdir", "/", "--remount-ro", "/", "--seccomp", fd, "/program",
        };
        var env = std.process.Environ.Map.init(arena);
        defer env.deinit();
        var child = std.process.spawn(io, .{
            .argv = &argv,
            .environ_map = &env,
            .inherit_files = &.{filter},
            .stdin = .pipe,
            .stdout = .pipe,
            .stderr = .ignore,
        }) catch |err| return translate(err);
        defer child.kill(io);
        const stdin = child.stdin orelse return missing_file;
        const stdout = child.stdout orelse return missing_file;
        const buffer = try arena.alloc(u8, wire.max_frame + 1);
        var read = stdout.readerStreaming(io, buffer);
        var write = stdin.writerStreaming(io, &.{});
        var result = runner.exchange(allocator, io, sandbox.digester, &read.interface, &write.interface, handler, sandbox.max_calls) catch |err| {
            if (err != error.InvalidOutcome) return err;
            const term = child.wait(io) catch |wait_err| return translate(wait_err);
            if (!term.success()) return guestFailure(term);
            return err;
        };
        errdefer result.deinit();
        const term = child.wait(io) catch |err| return translate(err);
        if (!term.success()) return guestFailure(term);
        return result;
    }
};

fn prepare(io: std.Io, dir: std.Io.Dir, script: runner.Script) runner.ScriptFailure!void {
    dir.createDir(io, "input", .fromMode(0o700)) catch |err| return translate(err);
    dir.createDir(io, "out", .fromMode(0o700)) catch |err| return translate(err);
    dir.writeFile(io, .{ .sub_path = "input/program.zig", .data = script.text }) catch |err| return translate(err);
    dir.writeFile(io, .{ .sub_path = "input/guest.zig", .data = guest_source }) catch |err| return translate(err);
    dir.writeFile(io, .{ .sub_path = "seccomp", .data = seccomp.bytes() }) catch |err| return translate(err);
}

fn translate(err: anyerror) runner.ScriptFailure {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.StreamTooLong, error.Timeout => error.ResourceLimit,
        else => error.RunnerUnavailable,
    };
}

fn guestFailure(term: std.process.Child.Term) runner.ScriptFailure {
    return switch (term) {
        .signal => |sig| if (sig == .KILL or sig == .XCPU or sig == .XFSZ) error.ResourceLimit else error.Runtime,
        .exited => |code| if (code == 124 or code == 137 or code == 153) error.ResourceLimit else error.Runtime,
        else => error.Runtime,
    };
}

test "Code Mode distinguishes resource limits from a guest runtime error" {
    try std.testing.expectEqual(error.ResourceLimit, guestFailure(.{ .signal = .KILL }));
    try std.testing.expectEqual(error.Runtime, guestFailure(.{ .exited = 1 }));
}
