//! Scoped access to a caller-granted POSIX PTY master.
const std = @import("std");
const builtin = @import("builtin");
const terminal = @import("terminal.zig");
const native = @import("terminal_pty_posix.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = terminal.Error;
const protocol = terminal.protocol;

pub const creation = @import("terminal_pty_create.zig");
pub const launch = @import("terminal_pty_launch.zig");

pub const OwnerState = enum { active, ended };

pub const OwnerProof = struct {
    context: ?*anyopaque,
    /// Proves that this master belongs to the exact authorized child. A
    /// replacement, reused terminal or unverifiable identity must fail.
    check: *const fn (?*anyopaque, Io, terminal.SessionId, terminal.Identity, Io.File) Error!OwnerState,
};

/// Configuration and the borrowed master must outlive the viewer attachment.
/// The owning host retains control of that child and its PTY; this driver never
/// opens device paths, initiates commands, or changes the line discipline.
pub const Existing = struct {
    master: Io.File,
    id: terminal.SessionId,
    child: terminal.Identity,
    owner: OwnerProof,
    authorizer: terminal.Authorizer,
    in_use: std.atomic.Value(bool) = .init(false),
    // The local launch owner retains the exact master beyond child exit.
    drain_after_end: bool = false,

    pub fn driver(existing: *Existing) terminal.Driver {
        return .{ .context = existing, .open = open };
    }

    fn open(context: ?*anyopaque, allocator: Allocator, io: Io, request: terminal.Request, access: terminal.Access) Error!terminal.Handle {
        if (comptime !native.supported) return error.DriverFailed;
        const existing: *Existing = @ptrCast(@alignCast(context orelse return error.InvalidSession));
        if (!request.size.valid() or !terminal.isSessionId(request.id) or request.child.pid == 0 or
            std.mem.allEqual(u8, &request.child.birth, 0) or !sameSession(existing, request.id, request.child))
            return error.InvalidSession;
        const permitted = try existing.grant(io);
        if (permitted == .deny or (access == .write and permitted != .write)) return error.PermissionDenied;
        // A terminal master is a single stream. A second consumer needs an
        // upstream multiplexer; two duplicates would split the bytes.
        if (existing.in_use.cmpxchgStrong(false, true, .acquire, .monotonic) != null) return error.ResourceLimit;
        errdefer existing.in_use.store(false, .release);
        try native.verifyMaster(existing.master.handle);
        const copy = try native.duplicate(existing.master.handle);
        errdefer copy.close(io);
        try native.verifyMaster(copy.handle);
        if (try existing.owner.check(existing.owner.context, io, request.id, request.child, copy) != .active)
            return error.ChildIdentityMismatch;
        const attachment = try allocator.create(Viewer);
        attachment.* = .{ .allocator = allocator, .existing = existing, .pty = copy, .access = access };
        return .{
            .identity = request.child,
            .context = attachment,
            .verify = Viewer.verify,
            .read = Viewer.read,
            .write = Viewer.write,
            .resize = Viewer.resize,
            .detach = Viewer.detach,
        };
    }

    fn grant(existing: *const Existing, io: Io) Error!terminal.Grant {
        try io.checkCancel();
        return existing.authorizer.check(existing.authorizer.context, io, existing.id, existing.child);
    }

    fn sameSession(existing: *const Existing, id: terminal.SessionId, child: terminal.Identity) bool {
        return std.mem.eql(u8, &existing.id, &id) and sameChild(existing.child, child);
    }
};

const Viewer = struct {
    allocator: Allocator,
    existing: *Existing,
    pty: Io.File,
    access: terminal.Access,

    fn from(context: *anyopaque) *Viewer {
        return @ptrCast(@alignCast(context));
    }

    fn verify(context: *anyopaque, io: Io, id: terminal.SessionId, child: terminal.Identity) Error!bool {
        const viewer = from(context);
        if (!viewer.existing.sameSession(id, child)) return false;
        _ = try viewer.owned(io);
        return true;
    }

    fn owned(viewer: *const Viewer, io: Io) Error!OwnerState {
        try io.checkCancel();
        const existing = viewer.existing;
        try native.verifyMaster(viewer.pty.handle);
        return existing.owner.check(existing.owner.context, io, existing.id, existing.child, viewer.pty);
    }

    fn mayRead(viewer: *const Viewer, io: Io) Error!OwnerState {
        if (try viewer.existing.grant(io) == .deny) return error.PermissionDenied;
        const state = try viewer.owned(io);
        if (try viewer.existing.grant(io) == .deny) return error.PermissionDenied;
        return state;
    }

    fn mayWrite(viewer: *const Viewer, io: Io, lease: terminal.Lease) Error!void {
        if (viewer.access != .write) return error.PermissionDenied;
        if (try viewer.owned(io) != .active) return error.ChildIdentityMismatch;
        const grant = try viewer.existing.grant(io);
        if (grant != .write or !std.mem.eql(u8, &grant.write, &lease)) return error.PermissionDenied;
    }

    fn read(context: *anyopaque, io: Io, buffer: []u8, timeout: Io.Timeout) Error!terminal.Read {
        if (buffer.len == 0 or buffer.len > protocol.max_frame_bytes) return error.ResourceLimit;
        const viewer = from(context);
        const until = native.deadline(io, timeout, 250);
        while (true) {
            if (try viewer.mayRead(io) == .ended and !viewer.existing.drain_after_end) return .{ .ended = .closed };
            if (!try native.ready(io, viewer.pty.handle, .output, until)) {
                if (try viewer.mayRead(io) == .ended) return .{ .ended = .closed };
                return .pending;
            }
            if (try viewer.mayRead(io) == .ended and !viewer.existing.drain_after_end) return .{ .ended = .closed };
            switch (try native.read(viewer.pty.handle, buffer)) {
                .again => continue,
                .end => {
                    if (try viewer.mayRead(io) == .ended) return .{ .ended = .closed };
                    if (!viewer.existing.drain_after_end) return error.DriverFailed;
                    // Last-slave close is observable before the owned child
                    // has an exit receipt. Keep the terminal scope live.
                    const remaining = until.durationFromNow(io).raw.nanoseconds;
                    if (remaining <= 0) return .pending;
                    try io.sleep(.fromNanoseconds(@min(remaining, std.time.ns_per_ms)), .awake);
                },
                .bytes => |count| {
                    errdefer @memset(buffer[0..count], 0);
                    _ = try viewer.mayRead(io);
                    return .{ .bytes = count };
                },
            }
        }
    }

    fn write(context: *anyopaque, io: Io, lease: terminal.Lease, bytes: []const u8, timeout: Io.Timeout) Error!void {
        if (bytes.len > protocol.max_frame_bytes) return error.FrameTooBig;
        const viewer = from(context);
        try viewer.mayWrite(io, lease);
        const until = native.deadline(io, timeout, 1000);
        var position: usize = 0;
        while (position < bytes.len) {
            if (!try native.ready(io, viewer.pty.handle, .input, until)) return error.TimedOut;
            try viewer.mayWrite(io, lease);
            switch (try native.write(viewer.pty.handle, bytes[position..])) {
                .bytes => |count| position += count,
                .again => continue,
                .end => return error.DriverFailed,
            }
        }
    }

    fn resize(context: *anyopaque, io: Io, lease: terminal.Lease, size: terminal.Size, timeout: Io.Timeout) Error!void {
        if (!size.valid()) return error.UnsupportedControl;
        const viewer = from(context);
        const until = native.deadline(io, timeout, 1000);
        try viewer.mayWrite(io, lease);
        // TIOCSWINSZ can notify the tty's foreground group. Only resize the
        // group led by the authorized child.
        if (try native.foreground(viewer.pty.handle) != viewer.existing.child.pid) return error.ChildIdentityMismatch;
        try io.checkCancel();
        if (until.durationFromNow(io).raw.nanoseconds <= 0) return error.TimedOut;
        try native.resize(viewer.pty.handle, size);
    }

    fn detach(context: *anyopaque, io: Io) Error!void {
        const viewer = from(context);
        viewer.pty.close(io);
        const existing = viewer.existing;
        viewer.allocator.destroy(viewer);
        existing.in_use.store(false, .release);
    }
};

/// A Linux pidfd pins the child's kernel identity. A non-consuming wait
/// confirms direct-child ownership, and TIOCGSID binds that child to the
/// supplied terminal. Retain the host's usual waiter for final reaping.
pub const DirectLinuxChild = struct {
    pidfd: Io.File,
    id: terminal.SessionId,
    identity: terminal.Identity,

    pub fn capture(io: Io, request: terminal.Request, master: Io.File, child: *const std.process.Child) Error!DirectLinuxChild {
        if (comptime builtin.os.tag != .linux) return error.DriverFailed;
        const linux = std.os.linux;
        const pid = child.id orelse return error.ChildIdentityMismatch;
        if (pid <= 0 or pid != request.child.pid or std.mem.allEqual(u8, &request.child.birth, 0) or
            !terminal.isSessionId(request.id)) return error.ChildIdentityMismatch;
        try io.checkCancel();
        const result = linux.pidfd_open(pid, 0);
        switch (linux.errno(result)) {
            .SUCCESS => {},
            .SRCH, .CHILD => return error.ChildIdentityMismatch,
            .MFILE, .NFILE, .NOMEM => return error.ResourceLimit,
            else => return error.DriverFailed,
        }
        var direct: DirectLinuxChild = .{
            .pidfd = .{ .handle = @intCast(result), .flags = .{ .nonblocking = false } },
            .id = request.id,
            .identity = request.child,
        };
        errdefer direct.deinit(io);
        try native.verifyMaster(master.handle);
        if (try check(&direct, io, request.id, request.child, master) != .active) return error.ChildIdentityMismatch;
        return direct;
    }

    pub fn deinit(direct: *DirectLinuxChild, io: Io) void {
        direct.pidfd.close(io);
        direct.* = undefined;
    }

    pub fn proof(direct: *DirectLinuxChild) OwnerProof {
        return .{ .context = direct, .check = check };
    }

    fn check(context: ?*anyopaque, io: Io, id: terminal.SessionId, identity: terminal.Identity, pty: Io.File) Error!OwnerState {
        if (comptime builtin.os.tag != .linux) return error.DriverFailed;
        const linux = std.os.linux;
        const direct: *const DirectLinuxChild = @ptrCast(@alignCast(context orelse return error.ChildIdentityMismatch));
        if (!std.mem.eql(u8, &direct.id, &id) or !sameChild(direct.identity, identity)) return error.ChildIdentityMismatch;
        while (true) {
            try io.checkCancel();
            var info = std.mem.zeroes(linux.siginfo_t);
            const status = linux.waitid(.PIDFD, direct.pidfd.handle, &info, linux.W.NOHANG | linux.W.NOWAIT | linux.W.EXITED, null);
            switch (linux.errno(status)) {
                .SUCCESS => {
                    if (info.code != 0) return .ended;
                    var session: linux.pid_t = 0;
                    if (native.control(pty.handle, linux.T.IOCGSID, @intFromPtr(&session)) != .SUCCESS or session != identity.pid)
                        return error.ChildIdentityMismatch;
                    return .active;
                },
                .INTR => continue,
                .CHILD, .SRCH => return error.ChildIdentityMismatch,
                else => return error.DriverFailed,
            }
        }
    }
};

fn sameChild(left: terminal.Identity, right: terminal.Identity) bool {
    return left.pid == right.pid and std.mem.eql(u8, &left.birth, &right.birth);
}

test {
    _ = creation;
    _ = launch;
}
