//! Linux native Code Mode using separate Bubblewrap compiler and guest sandboxes.
const std = @import("std");
const builtin = @import("builtin");
const crypto = @import("../crypto.zig");
const host = @import("linux_host.zig");
const metadata = @import("../platform_node/metadata.zig");
const process_io = @import("../platform_node/process_io.zig");
const runner = @import("runner.zig");
const seccomp = @import("seccomp.zig");
const wire = @import("wire.zig");

const guest_source = @embedFile("guest.zig");
const compiler_limit = 16 * 1024 * 1024;
const source_limit = 1024 * 1024;
const missing_file = error.RunnerUnavailable;
const execution_ceiling_ms: u32 = 5000;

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
    /// Total guest execution and host exchange time. Caller-supplied values
    /// can tighten the native ceiling. Handlers must honor Io cancellation.
    execution_timeout_ms: u32 = execution_ceiling_ms,

    pub fn runnerService(sandbox: *const Sandbox) runner.Runner {
        return .{ .context = sandbox, .run_fn = run };
    }

    /// Verifies the configured identities and runs a trusted, source-free
    /// namespace probe. Each actual run acquires fresh pins before preparing
    /// its input. A successful probe does not grant future access.
    pub fn preflight(sandbox: *const Sandbox, allocator: std.mem.Allocator, io: std.Io) runner.ScriptFailure!void {
        if (comptime builtin.os.tag != .linux or (builtin.cpu.arch != .x86_64 and builtin.cpu.arch != .aarch64))
            return error.RunnerUnavailable;
        try sandbox.validateLimits();
        const pins = try host.Prerequisites.acquire(allocator, io, sandbox.paths());
        defer pins.release(io);
        const fd = try std.fmt.allocPrint(allocator, "{d}", .{pins.zig_exe.file.handle});
        defer allocator.free(fd);
        const lib = try std.fmt.allocPrint(allocator, "{d}", .{pins.zig_lib.dir.handle});
        defer allocator.free(lib);
        const argv = [_][]const u8{
            sandbox.timeout,    "--signal=KILL", "--kill-after=1s", "5s", sandbox.prlimit, "--core=0", "--nofile=64", "--",
            sandbox.bubblewrap,
        } ++ isolation ++ [_][]const u8{ "--ro-bind-fd", fd, "/zig/zig", "--ro-bind-fd", lib, "/zig/lib", "--remount-ro", "/", "/zig/zig", "version" };
        try pins.verify(allocator, io, sandbox.paths());
        const result = try runBounded(allocator, io, pins, &argv, &.{pins.zig_lib.dir}, &.{pins.zig_exe.file}, .fromSeconds(7));
        defer allocator.free(result.stdout);
        defer allocator.free(result.stderr);
        if (!result.term.success()) return error.RunnerUnavailable;
        _ = std.SemanticVersion.parse(std.mem.trim(u8, result.stdout, " \r\n\t")) catch return error.RunnerUnavailable;
    }

    fn paths(sandbox: *const Sandbox) host.Paths {
        return .{ .zig = sandbox.zig_root, .bubblewrap = sandbox.bubblewrap, .timeout = sandbox.timeout, .prlimit = sandbox.prlimit, .scratch = sandbox.scratch };
    }

    fn validateLimits(sandbox: *const Sandbox) runner.ScriptFailure!void {
        if (sandbox.execution_timeout_ms == 0 or sandbox.execution_timeout_ms > execution_ceiling_ms) return error.ResourceLimit;
    }

    fn run(
        context: *const anyopaque,
        allocator: std.mem.Allocator,
        io: std.Io,
        script: runner.Script,
        handler: runner.Handler,
    ) runner.ScriptFailure!runner.OwnedOutcome {
        if (comptime builtin.os.tag != .linux) return error.RunnerUnavailable;
        const target = switch (builtin.cpu.arch) {
            .x86_64 => [_][]const u8{ "-target", "x86_64-linux-musl", "-fno-llvm" },
            .aarch64 => [_][]const u8{ "-target", "aarch64-linux-musl", "-fllvm" },
            else => return error.RunnerUnavailable,
        };
        const sandbox: *const Sandbox = @ptrCast(@alignCast(context));
        sandbox.observer.emit(script, .validate);
        try sandbox.validateLimits();
        if (script.text.len > source_limit) return error.ResourceLimit;
        if (!std.unicode.utf8ValidateSlice(script.text)) return error.Compile;
        var arena_state = std.heap.ArenaAllocator.init(allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        const validate_started = std.Io.Clock.awake.now(io);
        const pins = host.Prerequisites.acquire(arena, io, sandbox.paths()) catch |err| {
            sandbox.observer.fail(io, script, .validate, validate_started, err);
            return err;
        };
        defer pins.release(io);
        sandbox.observer.emit(script, .prepare);
        var cell = try host.Cell.create(arena, io, pins.scratch, sandbox.scratch);
        defer cell.dir.close(io);
        defer cell.cleanup(io, pins.scratch, sandbox.scratch) catch |err| {
            sandbox.observer.emit(script, .cleanup);
            std.log.warn("Code Mode scratch cleanup failed: {s}", .{@errorName(err)});
        };
        const prepared = try Prepared.create(io, &cell, script);
        defer prepared.release(io);
        sandbox.observer.emit(script, .compile);
        const compile_started = std.Io.Clock.awake.now(io);
        const program = sandbox.compile(arena, io, pins, cell, prepared, target) catch |err| {
            sandbox.observer.fail(io, script, .compile, compile_started, err);
            return err;
        };
        defer program.file.close(io);
        sandbox.observer.emit(script, .execute);
        const execution_started = std.Io.Clock.awake.now(io);
        const result = sandbox.execute(allocator, arena, io, pins, cell, prepared, program, handler) catch |err| {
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
        pins: host.Prerequisites,
        cell: host.Cell,
        prepared: Prepared,
        target: [3][]const u8,
    ) runner.ScriptFailure!Program {
        const zig = try std.fmt.allocPrint(arena, "{d}", .{pins.zig_exe.file.handle});
        const lib = try std.fmt.allocPrint(arena, "{d}", .{pins.zig_lib.dir.handle});
        const source = try std.fmt.allocPrint(arena, "{d}", .{prepared.input.dir.handle});
        const output = try std.fmt.allocPrint(arena, "{d}", .{prepared.output.dir.handle});
        const argv = [_][]const u8{
            sandbox.timeout,    "--signal=KILL",   "--kill-after=1s",   "45s",          sandbox.prlimit,
            "--core=0",         "--as=3221225472", "--fsize=134217728", "--nofile=256", "--",
            sandbox.bubblewrap,
        } ++ isolation ++ [_][]const u8{
            "--ro-bind-fd", zig,                       "/zig/zig", "--ro-bind-fd", lib,          "/zig/lib",
            "--ro-bind-fd", source,                    "/input",   "--bind-fd",    output,       "/out",
            "--size",       "268435456",               "--tmpfs",  "/tmp",         "--setenv",   "HOME",
            "/tmp",         "--chdir",                 "/input",   "--proc",       "/proc",      "--remount-ro",
            "/proc",        "--remount-ro",            "/",        "/zig/zig",     "build-exe",  "-ODebug",
            "-fstrip",      "-mcpu",                   "baseline", "--cache-dir",  "/tmp/local", "--global-cache-dir",
            "/tmp/global",  "-femit-bin=/out/program",
        } ++ target ++ [_][]const u8{
            "-j2", "--dep", "smithers", "-Mroot=/input/program.zig", "-Msmithers=/input/guest.zig",
        };
        try pins.verify(arena, io, sandbox.paths());
        try cell.verify(io, pins.scratch, sandbox.scratch);
        try prepared.verify(io, cell.dir);
        const result = try runBounded(arena, io, pins, &argv, &.{ pins.zig_lib.dir, prepared.input.dir, prepared.output.dir }, &.{pins.zig_exe.file}, .fromSeconds(47));
        if (!result.term.success()) {
            if (std.mem.startsWith(u8, result.stderr, "bwrap:")) return missing_file;
            if (guestFailure(result.term) == error.ResourceLimit) return error.ResourceLimit;
            return error.Compile;
        }
        try cell.verify(io, pins.scratch, sandbox.scratch);
        try prepared.verify(io, cell.dir);
        return Program.open(io, prepared.output.dir);
    }

    fn execute(
        sandbox: *const Sandbox,
        allocator: std.mem.Allocator,
        arena: std.mem.Allocator,
        io: std.Io,
        pins: host.Prerequisites,
        cell: host.Cell,
        prepared: Prepared,
        program: Program,
        handler: runner.Handler,
    ) runner.ScriptFailure!runner.OwnedOutcome {
        const fd = try std.fmt.allocPrint(arena, "{d}", .{prepared.filter.handle});
        const executable = try std.fmt.allocPrint(arena, "{d}", .{program.file.handle});
        const timeout = try std.fmt.allocPrint(arena, "{d}.{d:0>3}s", .{ sandbox.execution_timeout_ms / 1000, sandbox.execution_timeout_ms % 1000 });
        const argv = [_][]const u8{
            sandbox.timeout, "--signal=KILL",    "--kill-after=1s", timeout,     sandbox.prlimit,
            "--core=0",      "--as=268435456",   "--cpu=3",         "--fsize=0", "--nofile=64",
            "--",            sandbox.bubblewrap,
        } ++ isolation ++ [_][]const u8{
            "--ro-bind-fd", executable, "/program", "--chdir", "/", "--remount-ro", "/", "--seccomp", fd, "/program",
        };
        var env = std.process.Environ.Map.init(arena);
        defer env.deinit();
        try pins.verify(arena, io, sandbox.paths());
        try cell.verify(io, pins.scratch, sandbox.scratch);
        try prepared.verify(io, cell.dir);
        try program.verify(io, prepared.output.dir);
        const deadline: std.Io.Clock.Timestamp = .fromNow(io, .{ .clock = .awake, .raw = .fromMilliseconds(sandbox.execution_timeout_ms) });
        var child = std.process.spawn(io, .{
            .exe = .{ .file = pins.timeout.file },
            .argv = &argv,
            .environ_map = &env,
            .inherit_files = &.{ prepared.filter, program.file },
            .stdin = .pipe,
            .stdout = .pipe,
            .stderr = .ignore,
        }) catch |err| return translate(err);
        const result = watchExchange(allocator, io, &child, sandbox.digester, handler, sandbox.max_calls, deadline);
        errdefer if (result) |value| {
            var owned = value;
            owned.deinit();
        } else |_| {};
        try reap(io, &child);
        return result;
    }
};

fn watchExchange(
    allocator: std.mem.Allocator,
    io: std.Io,
    child: *std.process.Child,
    digester: crypto.Digest,
    handler: runner.Handler,
    max_calls: u32,
    deadline: std.Io.Clock.Timestamp,
) runner.ScriptFailure!runner.OwnedOutcome {
    const Result = union(enum) { exchange: runner.ScriptFailure!runner.OwnedOutcome, timer: std.Io.Cancelable!void };
    var buffer: [2]Result = undefined;
    var tasks: std.Io.Select(Result) = .init(io, &buffer);
    defer while (tasks.cancel()) |discarded| switch (discarded) {
        .timer => {},
        .exchange => |result| if (result) |value| {
            var owned = value;
            owned.deinit();
        } else |_| {},
    };
    const timeout: std.Io.Timeout = .{ .deadline = deadline };
    tasks.concurrent(.timer, std.Io.Timeout.sleep, .{ timeout, io }) catch |err| return translate(err);
    tasks.concurrent(.exchange, finishExchange, .{ allocator, io, child, digester, handler, max_calls, deadline }) catch |err| return translate(err);
    return switch (try tasks.await()) {
        .exchange => |result| result,
        .timer => |result| {
            try result;
            return error.ResourceLimit;
        },
    };
}

fn finishExchange(
    allocator: std.mem.Allocator,
    io: std.Io,
    child: *std.process.Child,
    digester: crypto.Digest,
    handler: runner.Handler,
    max_calls: u32,
    deadline: std.Io.Clock.Timestamp,
) runner.ScriptFailure!runner.OwnedOutcome {
    const stdin = child.stdin orelse return missing_file;
    const stdout = child.stdout orelse return missing_file;
    const buffer = try allocator.alloc(u8, wire.max_frame + 1);
    defer allocator.free(buffer);
    var read = stdout.readerStreaming(io, buffer);
    var write = stdin.writerStreaming(io, &.{});
    var result = runner.exchange(allocator, io, digester, &read.interface, &write.interface, handler, max_calls) catch |err| {
        if (read.err) |failure| if (failure == error.Canceled) return error.Canceled;
        const broken_pipe = if (write.err) |failure| switch (failure) {
            error.Canceled => return error.Canceled,
            error.BrokenPipe => true,
            else => false,
        } else false;
        if (err == error.InvalidOutcome or broken_pipe) {
            const term = try wait(io, child, deadline);
            if (!term.success()) return guestFailure(term);
        }
        return err;
    };
    errdefer result.deinit();
    const term = try wait(io, child, deadline);
    if (!term.success()) return guestFailure(term);
    return result;
}

const Prepared = struct {
    input: WorkspaceDir,
    output: WorkspaceDir,
    filter: std.Io.File,
    filter_info: metadata.Info,

    fn create(io: std.Io, cell: *host.Cell, script: runner.Script) runner.ScriptFailure!Prepared {
        const dir = cell.dir;
        const input = try WorkspaceDir.create(io, dir, "input");
        errdefer input.dir.close(io);
        cell.input = input.identity;
        const output = try WorkspaceDir.create(io, dir, "out");
        errdefer output.dir.close(io);
        cell.output = output.identity;
        const options: std.Io.Dir.CreateFileOptions = .{ .exclusive = true, .permissions = .fromMode(0o600) };
        input.dir.writeFile(io, .{ .sub_path = "program.zig", .data = script.text, .flags = options }) catch |err| return translate(err);
        input.dir.writeFile(io, .{ .sub_path = "guest.zig", .data = guest_source, .flags = options }) catch |err| return translate(err);
        const filter = dir.createFile(io, "seccomp", .{ .exclusive = true, .read = true, .permissions = .fromMode(0o600) }) catch |err|
            return translate(err);
        errdefer filter.close(io);
        const uninitialized = metadata.describeFile(io, filter) catch |err| return translate(err);
        if (uninitialized.kind != .file or uninitialized.nlink != 1) return error.RunnerUnavailable;
        cell.filter = uninitialized.identity;
        filter.writePositionalAll(io, seccomp.bytes(), 0) catch |err| return translate(err);
        const info = metadata.describeFile(io, filter) catch |err| return translate(err);
        if (info.kind != .file or info.nlink != 1) return error.RunnerUnavailable;
        return .{ .input = input, .output = output, .filter = filter, .filter_info = info };
    }

    fn release(prepared: Prepared, io: std.Io) void {
        std.Io.Dir.closeMany(io, &.{ prepared.input.dir, prepared.output.dir });
        prepared.filter.close(io);
    }

    fn verify(prepared: Prepared, io: std.Io, dir: std.Io.Dir) runner.ScriptFailure!void {
        try host.verifyChildDirectory(io, dir, "input", prepared.input.dir, prepared.input.identity);
        try host.verifyChildDirectory(io, dir, "out", prepared.output.dir, prepared.output.identity);
        const info = try host.stat(io, dir, "seccomp") orelse return error.RunnerUnavailable;
        if (!host.sameFile(prepared.filter_info, info)) return error.RunnerUnavailable;
    }
};

const WorkspaceDir = struct {
    dir: std.Io.Dir,
    identity: metadata.Identity,

    fn create(io: std.Io, parent: std.Io.Dir, leaf: [:0]const u8) runner.ScriptFailure!WorkspaceDir {
        parent.createDir(io, leaf, .fromMode(0o700)) catch |err| return translate(err);
        const dir = parent.openDir(io, leaf, .{ .follow_symlinks = false }) catch |err| return translate(err);
        errdefer dir.close(io);
        const info = try host.directoryInfo(io, dir, .private);
        if (info.identity.device != (try host.directoryInfo(io, parent, .private)).identity.device)
            return error.RunnerUnavailable;
        try host.verifyChildDirectory(io, parent, leaf, dir, info.identity);
        return .{ .dir = dir, .identity = info.identity };
    }
};

const Program = struct {
    file: std.Io.File,
    info: metadata.Info,

    fn open(io: std.Io, dir: std.Io.Dir) runner.ScriptFailure!Program {
        const file = try host.openFile(io, dir, "program");
        errdefer file.close(io);
        const info = metadata.describeFile(io, file) catch |err| return translate(err);
        if (info.kind != .file or info.nlink != 1 or info.size > compiler_limit) return error.Compile;
        const program: Program = .{ .file = file, .info = info };
        try program.verify(io, dir);
        return program;
    }

    fn verify(program: Program, io: std.Io, dir: std.Io.Dir) runner.ScriptFailure!void {
        const info = try host.stat(io, dir, "program") orelse return error.RunnerUnavailable;
        if (!host.sameFile(program.info, info)) return error.RunnerUnavailable;
    }
};

fn runBounded(
    allocator: std.mem.Allocator,
    io: std.Io,
    pins: host.Prerequisites,
    argv: []const []const u8,
    dirs: []const std.Io.Dir,
    files: []const std.Io.File,
    duration: std.Io.Duration,
) runner.ScriptFailure!std.process.RunResult {
    var env = std.process.Environ.Map.init(allocator);
    defer env.deinit();
    const deadline: std.Io.Clock.Timestamp = .fromNow(io, .{ .clock = .awake, .raw = duration });
    var child = std.process.spawn(io, .{
        .exe = .{ .file = pins.timeout.file },
        .argv = argv,
        .environ_map = &env,
        .inherit_dirs = dirs,
        .inherit_files = files,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .pipe,
    }) catch |err| return translate(err);
    const result = captureBounded(allocator, io, &child, deadline);
    errdefer if (result) |output| {
        allocator.free(output.stdout);
        allocator.free(output.stderr);
    } else |_| {};
    try reap(io, &child);
    return result;
}

fn captureBounded(
    allocator: std.mem.Allocator,
    io: std.Io,
    child: *std.process.Child,
    deadline: std.Io.Clock.Timestamp,
) runner.ScriptFailure!std.process.RunResult {
    const output = child.stdout orelse return error.RunnerUnavailable;
    const diagnostics = child.stderr orelse return error.RunnerUnavailable;
    var buffers: std.Io.File.MultiReader.Buffer(2) = undefined;
    var readers: std.Io.File.MultiReader = undefined;
    readers.init(allocator, io, buffers.toStreams(), &.{ output, diagnostics });
    defer readers.deinit();
    while (readers.fill(64, .{ .deadline = deadline })) |_| {
        if (readers.reader(0).buffered().len > 64 * 1024 or readers.reader(1).buffered().len > 64 * 1024)
            return error.ResourceLimit;
    } else |err| switch (err) {
        error.EndOfStream => {},
        else => return translate(err),
    }
    readers.checkAnyError() catch |err| return translate(err);
    const term = try wait(io, child, deadline);
    const stdout = readers.toOwnedSlice(0) catch |err| return translate(err);
    errdefer allocator.free(stdout);
    const stderr = readers.toOwnedSlice(1) catch |err| return translate(err);
    return .{ .term = term, .stdout = stdout, .stderr = stderr };
}

fn wait(io: std.Io, child: *std.process.Child, deadline: std.Io.Clock.Timestamp) runner.ScriptFailure!std.process.Child.Term {
    // Polling retains the child and its pipes on interruption so the owner
    // still has the process identity needed for cleanup.
    const port: process_io.Port = .native;
    while (true) {
        try io.checkCancel();
        const remaining = deadline.durationFromNow(io).raw.nanoseconds;
        if (remaining <= 0) return error.ResourceLimit;
        if (port.poll(port.context, io, child) catch |err| return translate(err)) |term| return term;
        try io.sleep(.fromNanoseconds(@min(remaining, 5 * std.time.ns_per_ms)), .awake);
    }
}

fn reap(io: std.Io, child: *std.process.Child) runner.ScriptFailure!void {
    const port: process_io.Port = .native;
    const protection = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(protection);
    port.reap(port.context, io, child) catch |err| return translate(err);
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
        .exited => |code| if (code == 124 or code == 137 or code == 152 or code == 153) error.ResourceLimit else error.Runtime,
        else => error.Runtime,
    };
}

test "Code Mode distinguishes resource limits from a guest runtime error" {
    try std.testing.expectEqual(error.ResourceLimit, guestFailure(.{ .signal = .KILL }));
    try std.testing.expectEqual(error.ResourceLimit, guestFailure(.{ .exited = 152 }));
    try std.testing.expectEqual(error.Runtime, guestFailure(.{ .exited = 1 }));
}
