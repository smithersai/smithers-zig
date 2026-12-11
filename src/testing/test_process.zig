//! Synthetic TestHost child processes. No host commands are executed.
const std = @import("std");
const kernel = @import("../kernel.zig");
const scopes = @import("../scope.zig");
const TestClock = @import("clock.zig").TestClock;
const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const Error = Allocator.Error || Io.Cancelable || error{
    InvalidCommand,
    InvalidEnvironment,
    InvalidWorkingDirectory,
    UnsupportedProcessOption,
    ProcessLimit,
    ProcessClockReversal,
    ProcessAborted,
    ProcessTimedOut,
    ProcessExecutionFailed,
    ProcessHostClosed,
    UnknownProcess,
};

pub const Clock = struct {
    context: ?*anyopaque,
    monotonic_ms: *const fn (?*anyopaque) u64,

    pub fn testClock(clock: *TestClock) Clock {
        return .{ .context = clock, .monotonic_ms = read };
    }

    fn read(context: ?*anyopaque) u64 {
        const clock: *TestClock = @ptrCast(@alignCast(context.?));
        return clock.read().monotonic_ms;
    }
};

pub const WorkingDirectory = struct {
    context: ?*anyopaque = null,
    /// Check a resolved directory in the test host, without ambient FS access.
    check: *const fn (?*anyopaque, Io, []const u8) Error!void = defaultDirectory,
};

pub const Env = struct { name: []const u8, value: []const u8 };
pub const EnvOverride = struct { name: []const u8, value: ?[]const u8 };
pub const OutputMode = enum { pipe, overlapped, ignore, inherit };
pub const OutputStream = enum { stdout, stderr, all };
pub const State = enum { queued, running, aborting, exited, aborted, timed_out, failed };
pub const ProcessId = u32;

pub const Script = struct {
    /// Pinned CommandLine.renderForExecution output, used as a data key only.
    line: []const u8,
    stdout: []const u8 = "",
    stderr: []const u8 = "",
    exit_code: u8 = 0,
    delay_ms: u32 = 0,
    pending: bool = false,
    fails: bool = false,
};

pub const Command = struct {
    argv: []const []const u8,
    cwd: ?[]const u8 = null,
    environment: ?[]const EnvOverride = null,
    extend_environment: bool = false,
    shell: bool = false,
    named_shell: ?[]const u8 = null,
    pipeline: bool = false,
    stream_stdin: bool = false,
    additional_fds: usize = 0,
    detached: bool = false,
    force_kill_after_ms: ?u64 = null,
    timeout_ms: ?u64 = null,
    stdout: OutputMode = .pipe,
    stderr: OutputMode = .pipe,
};

pub const Invocation = struct {
    argv: []const []const u8,
    line: []const u8,
    cwd: ?[]const u8,
    supplied_environment: ?[]const Env,
    environment: []const Env,
    replace_environment: bool,
};

pub const Kill = struct {
    /// A browser interpreter acknowledges an abort rather than an OS signal.
    signal: ?std.posix.SIG = null,
    force_kill_after_ms: ?u64 = null,
};

pub const Output = struct {
    /// At most one chunk per captured channel, in stdout then stderr order.
    chunks: [2][]const u8 = .{ "", "" },
    len: usize = 0,

    pub fn items(output: *const Output) []const []const u8 {
        return output.chunks[0..output.len];
    }

    fn add(output: *Output, bytes: []const u8) void {
        if (bytes.len == 0) return;
        output.chunks[output.len] = bytes;
        output.len += 1;
    }
};

pub const Handle = struct {
    host: *Host,
    pid: ProcessId,

    /// The invocation snapshot borrows the host's immutable storage.
    pub fn invocation(handle: Handle) Error!Invocation {
        const host = handle.host;
        try host.mutex.lock(host.io);
        defer host.mutex.unlock(host.io);
        return (try host.find(handle.pid)).invocation;
    }

    pub fn state(handle: Handle) Error!State {
        const host = handle.host;
        try host.mutex.lock(host.io);
        defer host.mutex.unlock(host.io);
        const now = try host.now();
        host.refresh(now);
        return (try host.find(handle.pid)).state;
    }

    pub fn isRunning(handle: Handle) Error!bool {
        return live(try handle.state());
    }

    pub fn wait(handle: Handle) Error!u8 {
        return (try handle.completed()).exit_code;
    }

    /// Each successful observation replays the completed captured streams.
    /// Callers own the host lifetime while borrowing the returned bytes.
    pub fn output(handle: Handle, which: OutputStream) Error!Output {
        const result = try handle.completed();
        var out: Output = .{};
        if (which != .stderr) out.add(result.stdout);
        if (which != .stdout) out.add(result.stderr);
        return out;
    }

    /// Request an abort without waiting for the interpreter's scripted delay.
    pub fn requestKill(handle: Handle, options: Kill) Error!void {
        if (options.force_kill_after_ms != null) return error.UnsupportedProcessOption;
        const host = handle.host;
        try host.mutex.lock(host.io);
        defer host.mutex.unlock(host.io);
        const now = try host.now();
        host.refresh(now);
        const process = try host.find(handle.pid);
        if (process.state == .queued) {
            process.state = .aborted;
        } else if (process.state == .running) {
            process.state = .aborting;
            process.abort = .aborted;
            process.abort_at = now;
        }
        host.refresh(now);
        host.changed.broadcast(host.io);
    }

    /// Wait for abort to finish before returning, as the scoped browser worker
    /// does. While delayed, an aborted interpreter still holds the run permit.
    pub fn kill(handle: Handle, options: Kill) Error!void {
        try handle.requestKill(options);
        _ = try handle.awaitTerminal();
    }

    /// Keep the handle address stable until this finalizer returns. If a
    /// delayed interpreter is active, its test clock can be driven elsewhere.
    pub fn bindScope(handle: *Handle, scope: *scopes.Scope) anyerror!void {
        errdefer handle.abortCleanup();
        try scope.addFinalizerExit(.{ .context = handle, .run = scopeClose });
    }

    fn scopeClose(context: ?*anyopaque, _: Io, _: scopes.Exit) anyerror!void {
        const handle: *Handle = @ptrCast(@alignCast(context.?));
        try handle.kill(.{});
    }

    fn abortCleanup(handle: Handle) void {
        const io = handle.host.io;
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        handle.requestKill(.{}) catch |err| {
            std.log.warn("synthetic process cleanup failed with {s}", .{@errorName(err)});
        };
    }

    fn awaitTerminal(handle: Handle) Error!Result {
        const host = handle.host;
        try host.mutex.lock(host.io);
        defer host.mutex.unlock(host.io);
        while (true) {
            const now = try host.now();
            host.refresh(now);
            const process = try host.find(handle.pid);
            if (!live(process.state)) return .{ .state = process.state, .exit_code = process.script.exit_code, .stdout = process.stdout, .stderr = process.stderr };
            try host.changed.wait(host.io, &host.mutex);
        }
    }

    fn completed(handle: Handle) Error!Result {
        const result = try handle.awaitTerminal();
        return switch (result.state) {
            .exited => result,
            .aborted => error.ProcessAborted,
            .timed_out => error.ProcessTimedOut,
            .failed => error.ProcessExecutionFailed,
            else => error.UnknownProcess,
        };
    }
};

const Result = struct { state: State, exit_code: u8, stdout: []const u8, stderr: []const u8 };
const Process = struct {
    arena: std.heap.ArenaAllocator,
    invocation: Invocation,
    script: Script,
    stdout: []const u8,
    stderr: []const u8,
    charge: usize,
    state: State = .queued,
    delay_end: u128 = 0,
    deadline: ?u128,
    abort: State = .aborted,
    abort_at: u128 = 0,
};

/// Each host owns its scripts, call snapshots and serialized process table.
/// Advance the injected clock and call tick to publish due transitions and
/// wake blocked waiters. Join callers before deinit, as with TestClock.
pub const Host = struct {
    allocator: Allocator,
    io: Io,
    clock: Clock,
    options: Options,
    arena: std.heap.ArenaAllocator,
    scripts: std.StringHashMapUnmanaged(Script),
    environment: []const Env,
    mutex: Io.Mutex = .init,
    changed: Io.Condition = .init,
    processes: std.ArrayList(Process) = .empty,
    queued: usize = 0,
    running: ?usize = null,
    time: u64,
    remaining: usize,
    closed: bool = false,

    pub const Options = struct {
        max_scripts: usize = 1024,
        max_script_bytes: usize = 32 * 1024 * 1024,
        max_processes: usize = 1024,
        max_invocation_bytes: usize = 1024 * 1024,
        max_history_bytes: usize = 32 * 1024 * 1024,
        environment: []const Env = &.{},
        directory: WorkingDirectory = .{},
    };

    pub fn init(allocator: Allocator, io: Io, clock: Clock, scripts: []const Script, options: Options) Error!Host {
        if (scripts.len > options.max_scripts or options.environment.len > max_environment) return error.ProcessLimit;
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const owner = arena.allocator();
        var budget = options.max_script_bytes;
        var table: std.StringHashMapUnmanaged(Script) = .empty;
        for (scripts) |script| {
            try io.checkCancel();
            const key = try copyText(owner, &budget, script.line);
            const slot = try table.getOrPut(owner, key);
            if (slot.found_existing) return error.InvalidCommand;
            var owned = script;
            owned.line = key;
            owned.stdout = try copyBytes(owner, &budget, script.stdout);
            owned.stderr = try copyBytes(owner, &budget, script.stderr);
            slot.value_ptr.* = owned;
        }
        const environment = try owner.alloc(Env, options.environment.len);
        var names: EnvironmentMap = .empty;
        for (options.environment, environment) |entry, *owned| {
            try validateEnv(entry.name, entry.value);
            const slot = try names.getOrPut(owner, entry.name);
            if (slot.found_existing) return error.InvalidEnvironment;
            owned.* = .{ .name = try copyBytes(owner, &budget, entry.name), .value = try copyBytes(owner, &budget, entry.value) };
        }
        var owned_options = options;
        owned_options.environment = environment;
        return .{
            .allocator = allocator,
            .io = io,
            .clock = clock,
            .options = owned_options,
            .arena = arena,
            .scripts = table,
            .environment = environment,
            .time = clock.monotonic_ms(clock.context),
            .remaining = options.max_history_bytes,
        };
    }

    pub fn deinit(host: *Host) void {
        host.close();
        for (host.processes.items) |*process| process.arena.deinit();
        host.processes.deinit(host.allocator);
        host.arena.deinit();
        host.* = undefined;
    }

    pub fn close(host: *Host) void {
        host.mutex.lockUncancelable(host.io);
        defer host.mutex.unlock(host.io);
        if (host.closed) return;
        host.closed = true;
        for (host.processes.items) |*process| if (live(process.state)) {
            process.state = .aborted;
        };
        host.running = null;
        host.changed.broadcast(host.io);
    }

    /// Publish time-driven transitions after stepping the injected clock.
    pub fn tick(host: *Host) Error!void {
        try host.mutex.lock(host.io);
        defer host.mutex.unlock(host.io);
        if (host.closed) return error.ProcessHostClosed;
        const now_ms = try host.now();
        host.refresh(now_ms);
        host.changed.broadcast(host.io);
    }

    pub fn spawn(host: *Host, command: Command) Error!Handle {
        try validateCommand(command);
        var process = try host.prepare(command);
        errdefer process.arena.deinit();
        try host.mutex.lock(host.io);
        defer host.mutex.unlock(host.io);
        if (host.closed) return error.ProcessHostClosed;
        if (host.processes.items.len == host.options.max_processes or host.processes.items.len >= std.math.maxInt(ProcessId)) return error.ProcessLimit;
        if (process.charge > host.remaining) return error.ProcessLimit;
        const now_ms = try host.now();
        host.refresh(now_ms);
        process.deadline = if (command.timeout_ms) |limit| @as(u128, now_ms) + limit else null;
        try host.processes.append(host.allocator, process);
        host.remaining -= process.charge;
        host.refresh(now_ms);
        host.changed.broadcast(host.io);
        return .{ .host = host, .pid = @intCast(host.processes.items.len) };
    }

    /// Mirrors TestHost's no-op confinement evidence. The run port uses only
    /// scripted responses, and does not attest containment to kernel.Host.
    pub fn service(host: *Host) kernel.ChildProcessSpawner {
        return .{ .context = host, .contained = false, .run = runKernel };
    }

    fn runKernel(context: ?*anyopaque, allocator: Allocator, io: Io, target: kernel.Target, command: kernel.Command) kernel.HostError!std.process.RunResult {
        const host: *Host = @ptrCast(@alignCast(context.?));
        try io.checkCancel();
        const timeout_ms = timeoutMillis(command.timeout) catch return error.InvalidResource;
        var env: [max_environment]EnvOverride = undefined;
        var len: usize = 0;
        if (command.environment) |environment| {
            const keys = environment.keys();
            const values = environment.values();
            if (keys.len > env.len) return error.ResourceLimit;
            len = keys.len;
            for (keys, values, env[0..len]) |key, value, *entry| entry.* = .{ .name = key, .value = value };
        }
        const handle = host.spawn(.{
            .argv = command.argv,
            .cwd = target.resource,
            .environment = if (command.environment != null) env[0..len] else null,
            .timeout_ms = timeout_ms,
        }) catch |err| return normalize(err);
        errdefer handle.abortCleanup();
        const result = handle.completed() catch |err| return normalize(err);
        if (result.stdout.len > command.stdout_limit or result.stderr.len > command.stderr_limit) return error.ResourceLimit;
        const stdout = try allocator.dupe(u8, result.stdout);
        errdefer allocator.free(stdout);
        return .{ .term = .{ .exited = result.exit_code }, .stdout = stdout, .stderr = try allocator.dupe(u8, result.stderr) };
    }

    fn prepare(host: *Host, command: Command) Error!Process {
        var arena: std.heap.ArenaAllocator = .init(host.allocator);
        errdefer arena.deinit();
        const owner = arena.allocator();
        var remaining = host.options.max_invocation_bytes;
        try charge(&remaining, @sizeOf(Process) + command.argv.len * @sizeOf([]const u8));
        const args = try owner.alloc([]const u8, command.argv.len);
        for (args, command.argv) |*output, input| output.* = try copyText(owner, &remaining, input);
        const line = try render(owner, args, command.shell, &remaining);
        const cwd = if (command.cwd) |path| path: {
            try charge(&remaining, path.len);
            if (path.len == 0 or std.mem.findScalar(u8, path, 0) != null) return error.InvalidWorkingDirectory;
            const resolved = if (windowsAbsolute(path)) try owner.dupe(u8, path) else try std.fs.path.resolveAllocPosix(owner, &.{ "/", path });
            const port = host.options.directory;
            try port.check(port.context, host.io, resolved);
            break :path resolved;
        } else null;
        const env = try buildEnvironment(owner, &remaining, host.environment, command.environment, command.extend_environment);
        const script = host.scripts.get(line) orelse missing: {
            const description = "command not found: ";
            try charge(&remaining, description.len + line.len + 1);
            break :missing Script{ .line = line, .stderr = try std.fmt.allocPrint(owner, "{s}{s}\n", .{ description, line }), .exit_code = 127 };
        };
        return .{
            .arena = arena,
            .invocation = .{ .argv = args, .line = line, .cwd = cwd, .supplied_environment = env.declared, .environment = env.effective, .replace_environment = command.environment != null and !command.extend_environment },
            .script = script,
            .stdout = if (isPipe(command.stdout)) script.stdout else "",
            .stderr = if (isPipe(command.stderr)) script.stderr else "",
            .charge = host.options.max_invocation_bytes - remaining,
            .deadline = null,
        };
    }

    fn now(host: *Host) Error!u64 {
        if (host.closed) return host.time;
        const time = host.clock.monotonic_ms(host.clock.context);
        if (time < host.time) return error.ProcessClockReversal;
        host.time = time;
        return time;
    }

    fn find(host: *Host, pid: ProcessId) Error!*Process {
        if (pid == 0 or pid > host.processes.items.len) return error.UnknownProcess;
        return &host.processes.items[pid - 1];
    }

    fn refresh(host: *Host, now_ms: u64) void {
        if (host.closed) return;
        var available: u128 = now_ms;
        var changed = false;
        while (true) {
            if (host.running == null) {
                const next = host.startNext(available, &changed) orelse break;
                host.running = next;
                changed = true;
            }
            const index = host.running.?;
            const process = &host.processes.items[index];
            if (process.state == .running) {
                if (process.deadline) |deadline| {
                    if (deadline <= now_ms and (process.script.pending or deadline < process.delay_end)) {
                        process.state = .aborting;
                        process.abort = .timed_out;
                        process.abort_at = deadline;
                        changed = true;
                    }
                }
            }
            if (process.delay_end > now_ms or (process.script.pending and process.state == .running)) break;
            const natural = if (process.script.fails) State.failed else State.exited;
            const end = if (process.state == .aborting) @max(process.abort_at, process.delay_end) else process.delay_end;
            process.state = if (process.state == .aborting) process.abort else natural;
            host.running = null;
            available = end;
            changed = true;
        }
        for (host.processes.items[host.queued..]) |*process| {
            if (process.state != .queued) continue;
            const due = process.deadline orelse continue;
            if (due > now_ms) continue;
            process.state = .timed_out;
            changed = true;
        }
        if (changed) host.changed.broadcast(host.io);
    }

    fn startNext(host: *Host, start: u128, changed: *bool) ?usize {
        while (host.queued < host.processes.items.len) {
            const index = host.queued;
            host.queued += 1;
            const process = &host.processes.items[index];
            if (process.state != .queued) continue;
            if (process.deadline) |due| {
                if (due < start) {
                    process.state = .timed_out;
                    changed.* = true;
                    continue;
                }
            }
            process.state = .running;
            process.delay_end = start + process.script.delay_ms;
            return index;
        }
        return null;
    }
};

const max_argv = 256;
const max_environment = 512;
const EnvironmentMap = std.array_hash_map.String([]const u8);
const Environments = struct { declared: ?[]const Env, effective: []const Env };

fn validateCommand(command: Command) Error!void {
    if (command.argv.len == 0 or command.argv.len > max_argv or command.argv[0].len == 0) return error.InvalidCommand;
    if (command.pipeline or command.stream_stdin or command.additional_fds != 0 or command.detached or
        command.named_shell != null or command.force_kill_after_ms != null) return error.UnsupportedProcessOption;
    if (command.environment) |entries| if (entries.len > max_environment) return error.ProcessLimit;
}

fn defaultDirectory(_: ?*anyopaque, _: Io, path: []const u8) Error!void {
    if (!std.mem.eql(u8, path, "/") and !std.mem.eql(u8, path, "/tmp")) return error.InvalidWorkingDirectory;
}

fn windowsAbsolute(path: []const u8) bool {
    return std.mem.startsWith(u8, path, "\\\\") or
        (path.len >= 3 and std.ascii.isAlphabetic(path[0]) and path[1] == ':' and (path[2] == '/' or path[2] == '\\'));
}

fn validateEnv(name: []const u8, value: []const u8) Error!void {
    if (name.len == 0 or std.mem.findAny(u8, name, "=\x00") != null or std.mem.findScalar(u8, value, 0) != null) return error.InvalidEnvironment;
}

fn buildEnvironment(allocator: Allocator, budget: *usize, ambient: []const Env, supplied: ?[]const EnvOverride, extend_environment: bool) Error!Environments {
    const overrides = supplied orelse return .{ .declared = null, .effective = ambient };
    var explicit: EnvironmentMap = .empty;
    var effective: EnvironmentMap = .empty;
    if (extend_environment) for (ambient) |entry| try effective.put(allocator, entry.name, entry.value);
    for (overrides) |entry| {
        const value = entry.value orelse continue;
        try validateEnv(entry.name, value);
        const key = try copyBytes(allocator, budget, entry.name);
        const owned = try copyBytes(allocator, budget, value);
        try explicit.put(allocator, key, owned);
        try effective.put(allocator, key, owned);
    }
    return .{ .declared = try flatten(allocator, budget, explicit), .effective = try flatten(allocator, budget, effective) };
}

fn flatten(allocator: Allocator, budget: *usize, map: EnvironmentMap) Error![]Env {
    try charge(budget, map.count() * @sizeOf(Env));
    const entries = try allocator.alloc(Env, map.count());
    for (entries, map.keys(), map.values()) |*entry, name, value| entry.* = .{ .name = name, .value = value };
    return entries;
}

fn render(allocator: Allocator, args: []const []const u8, shell: bool, budget: *usize) Error![]const u8 {
    var bytes: std.ArrayList(u8) = .empty;
    for (args, 0..) |arg, i| {
        if (i != 0) try push(allocator, &bytes, budget, " ");
        if (shell or safeToken(arg)) {
            try push(allocator, &bytes, budget, arg);
            continue;
        }
        try push(allocator, &bytes, budget, "'");
        var parts = std.mem.splitScalar(u8, arg, '\'');
        try push(allocator, &bytes, budget, parts.next().?);
        while (parts.next()) |part| {
            try push(allocator, &bytes, budget, "'\\''");
            try push(allocator, &bytes, budget, part);
        }
        try push(allocator, &bytes, budget, "'");
    }
    return bytes.items;
}

fn safeToken(token: []const u8) bool {
    if (token.len == 0) return false;
    for (token) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and std.mem.findScalar(u8, "_@%+=:,./-", byte) == null) return false;
    }
    return true;
}

fn charge(remaining: *usize, size: usize) Error!void {
    if (size > remaining.*) return error.ProcessLimit;
    remaining.* -= size;
}

fn copyBytes(allocator: Allocator, budget: *usize, input: []const u8) Error![]const u8 {
    try charge(budget, input.len);
    return allocator.dupe(u8, input);
}

fn copyText(allocator: Allocator, budget: *usize, input: []const u8) Error![]const u8 {
    if (std.mem.findScalar(u8, input, 0) != null) return error.InvalidCommand;
    return copyBytes(allocator, budget, input);
}

fn push(allocator: Allocator, bytes: *std.ArrayList(u8), budget: *usize, input: []const u8) Error!void {
    try charge(budget, input.len);
    try bytes.appendSlice(allocator, input);
}

fn isPipe(mode: OutputMode) bool {
    return mode == .pipe or mode == .overlapped;
}

fn live(state: State) bool {
    return switch (state) {
        .queued, .running, .aborting => true,
        else => false,
    };
}

fn timeoutMillis(timeout: Io.Timeout) error{InvalidResource}!?u64 {
    const duration = switch (timeout) {
        .none => return null,
        .duration => |value| value.raw.nanoseconds,
        .deadline => return error.InvalidResource,
    };
    if (duration < 0) return error.InvalidResource;
    const rounded = @divFloor(@as(i128, duration) + std.time.ns_per_ms - 1, std.time.ns_per_ms);
    return std.math.cast(u64, rounded) orelse error.InvalidResource;
}

fn normalize(err: Error) kernel.HostError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled, error.ProcessAborted => error.Canceled,
        error.ProcessLimit, error.ProcessTimedOut => error.ResourceLimit,
        error.InvalidCommand, error.InvalidEnvironment, error.InvalidWorkingDirectory, error.UnsupportedProcessOption => error.InvalidResource,
        else => error.HostUnavailable,
    };
}

test {
    _ = @import("test_process_conformance.zig");
}
