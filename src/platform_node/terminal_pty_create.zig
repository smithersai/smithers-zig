//! Trusted host allocation of an empty PTY pair for a pending terminal owner.
const std = @import("std");
const terminal = @import("terminal.zig");
const posix = @import("terminal_pty_posix.zig");
const native = @import("terminal_pty_create_posix.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Error = terminal.Error;
pub const SlaveIdentity = native.SlaveIdentity;

pub const Request = struct {
    id: terminal.SessionId,
    size: terminal.Size,
};

pub const OwnerGrant = struct {
    context: ?*anyopaque,
    /// Bound to the authenticated host owner and its pending session. The
    /// check authorizes allocation only. Viewer and child proofs are separate.
    check: *const fn (?*anyopaque, Allocator, Io, Request) Error!void,
};

/// Owns one master and one slave. Retain the master through any future
/// viewer attachment. Transfer or close the host slave after an authorized
/// consumer inherits it so the extra copy cannot keep the terminal alive.
pub const Pair = struct {
    request: Request,
    slave_identity: SlaveIdentity,
    master_file: ?Io.File,
    slave_file: ?Io.File,

    /// Borrowed nonblocking master compatible with terminal_pty.Existing.
    pub fn master(pair: *const Pair) Error!Io.File {
        return pair.master_file orelse error.InvalidSession;
    }

    /// Borrowed blocking slave. It is not a controlling terminal.
    pub fn slave(pair: *const Pair) Error!Io.File {
        return pair.slave_file orelse error.InvalidSession;
    }

    /// Transfers ownership of the slave to the trusted host caller.
    pub fn takeSlave(pair: *Pair) Error!Io.File {
        const file = try pair.slave();
        pair.slave_file = null;
        return file;
    }

    pub fn deinit(pair: *Pair, io: Io) void {
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        if (pair.slave_file) |file| file.close(io);
        pair.slave_file = null;
        if (pair.master_file) |file| file.close(io);
        pair.master_file = null;
    }
};

/// Allocation, initial size and ownership transfer only. The caller is
/// responsible for all process startup and later child-identity verification.
pub fn create(allocator: Allocator, io: Io, owner: OwnerGrant, request: Request) Error!Pair {
    if (comptime !posix.supported) return error.DriverFailed;
    if (!terminal.isSessionId(request.id)) return error.InvalidSession;
    if (!request.size.valid()) return error.UnsupportedControl;
    try io.checkCancel();
    try owner.check(owner.context, allocator, io, request);
    const acquired = try native.acquire(io);
    var pair: Pair = .{
        .request = request,
        .master_file = acquired.master,
        .slave_file = acquired.slave,
        .slave_identity = acquired.identity,
    };
    errdefer pair.deinit(io);
    try posix.resize(acquired.master.handle, request.size);
    try io.checkCancel();
    try owner.check(owner.context, allocator, io, request);
    try io.checkCancel();
    return pair;
}

test {
    _ = native;
    _ = @import("terminal_pty_create_conformance.zig");
}
