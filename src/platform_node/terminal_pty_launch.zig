//! Two-phase trusted PTY launch with explicit owner custody.
const std = @import("std");
const builtin = @import("builtin");
const capability = @import("../capability.zig");
const kernel = @import("../kernel.zig");
const filesystem = @import("filesystem.zig");
const metadata = @import("metadata.zig");
const trusted = @import("trusted_process.zig");
const ledger = @import("process_ledger.zig");
const terminal = @import("terminal.zig");
const pty = @import("terminal_pty.zig");
const posix = @import("terminal_pty_posix.zig");
const native = @import("terminal_pty_launch_linux.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Term = std.process.Child.Term;
pub const Error = native.Error || terminal.Error;
pub const supported = builtin.os.tag == .linux;

pub const Command = struct {
    argv: []const []const u8,
    cwd: []const u8 = ".",
    /// Covers preparation and activation. The owner controls the running lifetime.
    timeout: Io.Timeout,
};

pub const Host = struct {
    root: *const filesystem.LocalFileSystem,
    ceiling: *const capability.CapabilitySet,
    grants: kernel.GrantStore,
    program: trusted.Program,
    owner: pty.creation.OwnerGrant,
    birth: ledger.Claim,
    viewer: terminal.Authorizer,

    fn commandHost(host: Host) trusted.TrustedProcess {
        return .{
            .root = host.root,
            .ceiling = host.ceiling,
            .grants = host.grants,
            .program = host.program,
        };
    }

    fn authorize(host: Host, allocator: Allocator, io: Io, target: kernel.Target) Error!Io.Dir {
        _ = try host.root.directoryForSync(allocator, io, target);
        const process = host.commandHost();
        try process.authorize(allocator, io, .@"proc:spawn", host.program.argv[0]);
        try process.authorize(allocator, io, .@"fs:read", target.resource);
        return host.root.directoryForSync(allocator, io, target);
    }
};

/// Borrows immutable host configuration until deinit. Callbacks and operations
/// share one serialized owner scope. The host must reserve explicit reaping
/// of this direct child to the returned session and retain the native thread
/// that prepared it. The program is trusted host code with a direct-child lifetime.
pub const Session = struct {
    allocator: Allocator,
    host: Host,
    target: ?kernel.Target,
    pair: pty.creation.Pair,
    child: native.Prepared,
    existing: pty.Existing,
    deadline: Io.Clock.Timestamp,
    result: ?Term = null,
    phase: enum { prepared, activated, stopped } = .prepared,

    pub fn request(session: *const Session) terminal.Request {
        return .{ .id = session.existing.id, .child = session.existing.child, .size = session.pair.request.size };
    }

    /// May attach before activation to observe the first byte from the target.
    pub fn driver(session: *Session) terminal.Driver {
        return session.existing.driver();
    }

    /// Rechecks the owning session, exact executable grant and pinned cwd.
    /// Any failure consumes the activation gate; a retry must never continue
    /// a session whose target may have started. The owned handle remains live
    /// for stop/reap on every activation outcome.
    pub fn activate(session: *Session, io: Io) Error!void {
        if (comptime !supported) return error.ProcessPreparationUnavailable;
        if (session.phase != .prepared) return error.InvalidResource;
        defer session.releaseGate(io);
        errdefer session.phase = .stopped;
        try native.checkDeadline(io, session.deadline);
        const target = session.target orelse return error.InvalidResource;
        try session.host.owner.check(session.host.owner.context, session.allocator, io, session.pair.request);
        _ = try session.host.authorize(session.allocator, io, target);
        const state = try checkOwner(session, io, session.existing.id, session.existing.child, session.existing.master);
        if (state != .active) return error.ChildIdentityMismatch;
        try session.child.activate(io, session.deadline);
        session.phase = .activated;
    }

    /// Reaps only this kernel-owned child, independently of the terminal data.
    /// The viewer can still drain already buffered bytes after this returns.
    pub fn poll(session: *Session, io: Io) Error!?Term {
        if (comptime !supported) return error.ProcessPreparationUnavailable;
        if (session.result) |result| return result;
        session.result = try session.child.observe(io, true);
        if (session.result != null) {
            session.phase = .stopped;
            session.releaseGate(io);
        }
        return session.result;
    }

    /// Close the activation gate, signal only the retained pidfd and wait for
    /// its exact receipt. A failed wait retains the child for a later attempt.
    pub fn stop(session: *Session, io: Io) Error!Term {
        if (comptime !supported) return error.ProcessPreparationUnavailable;
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        session.releaseGate(io);
        session.phase = .stopped;
        if (try session.poll(io)) |result| return result;
        try session.child.kill();
        const until: Io.Clock.Timestamp = .fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(2) });
        while (true) {
            if (try session.poll(io)) |result| return result;
            const remaining = until.durationFromNow(io).raw.nanoseconds;
            if (remaining <= 0) return error.CleanupFailed;
            try io.sleep(.fromNanoseconds(@min(remaining, 5 * std.time.ns_per_ms)), .awake);
        }
    }

    /// Detach all viewers first. The pointer stays owned by the caller on
    /// failure so custody can be retained until a verified exit.
    pub fn deinit(session: *Session, io: Io) Error!void {
        if (session.existing.in_use.load(.acquire)) return error.ResourceLimit;
        _ = try session.stop(io);
        session.child.pidfd.close(io);
        session.pair.deinit(io);
        session.allocator.destroy(session);
    }

    fn releaseGate(session: *Session, io: Io) void {
        session.child.closeChannel(io);
        if (session.target) |target| target.release(target.context, io);
        session.target = null;
    }

    fn checkOwner(
        context: ?*anyopaque,
        io: Io,
        id: terminal.SessionId,
        identity: terminal.Identity,
        master: Io.File,
    ) terminal.Error!pty.OwnerState {
        if (comptime !supported) return error.DriverFailed;
        const session: *Session = @ptrCast(@alignCast(context orelse return error.ChildIdentityMismatch));
        if (!std.mem.eql(u8, &id, &session.existing.id) or !std.meta.eql(identity, session.existing.child))
            return error.ChildIdentityMismatch;
        try posix.verifyMaster(master.handle);
        if (!try sameMaster(io, session.existing.master, master)) return error.ChildIdentityMismatch;
        if (session.result != null or (session.child.observe(io, false) catch |err| return mapProof(err)) != null) return .ended;
        if (session.phase == .stopped) return error.ChildIdentityMismatch;
        session.child.verifyTerminal(master) catch |err| {
            // A Linux session leader can lose the tty during exit before it
            // becomes waitable. Only a receipt from the exact pidfd permits
            // replay after that disassociation.
            const until: Io.Clock.Timestamp = .fromNow(io, .{ .clock = .awake, .raw = .fromMilliseconds(50) });
            while (true) {
                if ((session.child.observe(io, false) catch |failure| return mapProof(failure)) != null) return .ended;
                const remaining = until.durationFromNow(io).raw.nanoseconds;
                if (remaining <= 0) break;
                try io.sleep(.fromNanoseconds(@min(remaining, std.time.ns_per_ms)), .awake);
            }
            return mapProof(err);
        };
        return .active;
    }
};

/// Creates a private terminal and an inert direct child. The kernel pins the
/// child at creation, and the parent confirms its controlling session and
/// foreground group before exposing a driver or any activation capability.
pub fn prepare(
    allocator: Allocator,
    io: Io,
    host: Host,
    request: pty.creation.Request,
    command: Command,
) Error!*Session {
    if (comptime !supported) return error.ProcessPreparationUnavailable;
    if (command.cwd.len >= Io.Dir.max_path_bytes) return error.ResourceLimit;
    if (command.cwd.len == 0 or std.mem.findScalar(u8, command.cwd, 0) != null) return error.InvalidResource;
    try host.commandHost().validate(.{
        .argv = command.argv,
        .timeout = command.timeout,
        .stdout_limit = 0,
        .stderr_limit = 0,
    });
    const duration = command.timeout.toDurationFromNow(io) orelse return error.InvalidResource;
    if (duration.raw.nanoseconds <= 0) return error.TimedOut;
    if (duration.raw.nanoseconds > 300 * std.time.ns_per_s) return error.ResourceLimit;
    const deadline: Io.Clock.Timestamp = .fromNow(io, .{ .clock = .awake, .raw = duration.raw });
    const resolved = try std.fs.path.resolve(allocator, &.{ host.root.rootPath(), command.cwd });
    defer allocator.free(resolved);
    const target = try host.root.resolveForRead(allocator, io, resolved);
    errdefer target.release(target.context, io);
    _ = try host.authorize(allocator, io, target);
    const executable = try trusted.pinExecutable(io, host.program.argv[0]);
    defer executable.close(io);
    var environment = try trusted.copyEnvironment(allocator, host.program.environment);
    defer environment.deinit();

    const session = try allocator.create(Session);
    errdefer allocator.destroy(session);
    var pair = try pty.creation.create(allocator, io, host.owner, request);
    errdefer pair.deinit(io);
    const directory = try host.root.directoryForSync(allocator, io, target);
    try native.checkDeadline(io, deadline);
    const master = try pair.master();
    const slave = try pair.slave();
    var child = try native.spawn(allocator, io, executable, directory, slave, host.program.argv, &environment);
    const identity = proveChild(allocator, io, host.birth, child, master, deadline) catch |err| {
        try child.abortSetup(io);
        return err;
    };
    // The child has installed all three terminal descriptors. The host copy
    // must close now so it cannot mask endpoint loss and natural EOF.
    slave.close(io);
    pair.slave_file = null;
    session.* = .{
        .allocator = allocator,
        .host = host,
        .target = target,
        .pair = pair,
        .child = child,
        .existing = .{
            .master = master,
            .id = request.id,
            .child = identity,
            .owner = .{ .context = session, .check = Session.checkOwner },
            .authorizer = host.viewer,
            .drain_after_end = true,
        },
        .deadline = deadline,
    };
    return session;
}

fn proveChild(allocator: Allocator, io: Io, claim: ledger.Claim, child: native.Prepared, master: Io.File, deadline: Io.Clock.Timestamp) Error!terminal.Identity {
    try child.awaitReady(io, deadline);
    if (try child.observe(io, false) != null) return error.ChildIdentityMismatch;
    try child.verifyTerminal(master);
    const borrowed: std.process.Child = .{
        .id = child.pid,
        .thread_handle = {},
        .stdin = null,
        .stdout = null,
        .stderr = null,
        .request_resource_usage_statistics = false,
    };
    const birth = claim.birth(claim.context, allocator, io, &borrowed) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.ProcessIdentityUnavailable,
    };
    if (std.mem.allEqual(u8, &birth, 0)) return error.ProcessIdentityUnavailable;
    try native.checkDeadline(io, deadline);
    if (try child.observe(io, false) != null) return error.ChildIdentityMismatch;
    try child.verifyTerminal(master);
    return .{ .pid = child.pid, .birth = birth };
}

fn sameMaster(io: Io, expected: Io.File, actual: Io.File) terminal.Error!bool {
    const linux = std.os.linux;
    const expected_device = metadata.describeFile(io, expected) catch |err| return mapProof(err);
    const actual_device = metadata.describeFile(io, actual) catch |err| return mapProof(err);
    if (!std.meta.eql(expected_device.identity, actual_device.identity) or expected_device.rdev != actual_device.rdev) return false;
    var expected_number: c_uint = 0;
    var actual_number: c_uint = 0;
    // The original pair is still held open; its devpts index cannot be reused.
    return linux.errno(linux.ioctl(expected.handle, linux.T.IOCGPTN, @intFromPtr(&expected_number))) == .SUCCESS and
        linux.errno(linux.ioctl(actual.handle, linux.T.IOCGPTN, @intFromPtr(&actual_number))) == .SUCCESS and
        expected_number == actual_number;
}

fn mapProof(err: native.Error) terminal.Error {
    return switch (err) {
        error.Canceled => error.Canceled,
        error.ChildIdentityMismatch => error.ChildIdentityMismatch,
        else => error.DriverFailed,
    };
}
