//! Vnode invalidation for an already pinned, authorized macOS directory.
const std = @import("std");
const builtin = @import("builtin");
const kernel = @import("../kernel.zig");
const metadata = @import("metadata.zig");
const events = @import("directory_watch_events.zig");

const Io = std.Io;
const File = Io.File;
const Error = kernel.HostError || error{WatchUnavailable};
const c = std.c;
const notifications = c.NOTE.WRITE | c.NOTE.EXTEND | c.NOTE.ATTRIB | c.NOTE.LINK |
    c.NOTE.DELETE | c.NOTE.RENAME | c.NOTE.REVOKE;

pub const supported = builtin.os.tag == .macos;

pub const Mark = struct {
    stream: File,
    id: usize,
};

pub fn register(io: Io, root: Io.Dir, expected: metadata.Identity) Error!Mark {
    if (comptime !supported) return error.WatchUnavailable;
    const held: File = .{ .handle = root.handle, .flags = .{ .nonblocking = false } };
    const info = try metadata.describeFile(io, held);
    if (info.kind != .directory or !std.meta.eql(info.identity, expected)) return error.WatchUnavailable;
    try io.checkCancel();
    const fd = c.kqueue();
    if (fd < 0) return classify(std.posix.errno(fd));
    const stream: File = .{ .handle = fd, .flags = .{ .nonblocking = false } };
    errdefer stream.close(io);
    while (true) {
        const result = c.fcntl(fd, c.F.SETFD, @as(c_int, c.FD_CLOEXEC));
        switch (std.posix.errno(result)) {
            .SUCCESS => break,
            .INTR => try io.checkCancel(),
            else => |reason| return classify(reason),
        }
    }

    // A receipt proves the kernel accepted this descriptor/filter pair
    // without consuming an already queued vnode notification.
    const id: usize = @intCast(root.handle);
    const change: [1]c.Kevent = .{.{
        .ident = id,
        .filter = c.EVFILT.VNODE,
        .flags = c.EV.ADD | c.EV.CLEAR | c.EV.RECEIPT,
        .fflags = notifications,
        .data = 0,
        .udata = 0,
    }};
    const zero: c.timespec = .{ .sec = 0, .nsec = 0 };
    var receipt: [1]c.Kevent = undefined;
    while (true) {
        try io.checkCancel();
        const count = c.kevent(fd, &change, 1, &receipt, 1, &zero);
        switch (std.posix.errno(count)) {
            .SUCCESS => {
                if (count != 1) return error.WatchUnavailable;
                break;
            },
            .INTR => continue,
            else => |reason| return classify(reason),
        }
    }
    if (receipt[0].ident != id or receipt[0].filter != c.EVFILT.VNODE or
        receipt[0].flags & c.EV.ERROR == 0 or receipt[0].data != 0) return error.WatchUnavailable;
    return .{ .stream = stream, .id = id };
}

pub fn next(_: std.mem.Allocator, io: Io, mark: Mark, timeout: Io.Timeout) Error!events.Result {
    if (comptime !supported) return error.WatchUnavailable;
    const maximum: Io.Duration = .fromMilliseconds(250);
    const duration = if (timeout.toDurationFromNow(io)) |requested|
        Io.Duration.fromNanoseconds(@min(maximum.nanoseconds, requested.raw.nanoseconds))
    else
        maximum;
    const until: Io.Clock.Timestamp = .fromNow(io, .{ .clock = .awake, .raw = duration });
    while (true) {
        try io.checkCancel();
        const remaining = until.durationFromNow(io).raw.nanoseconds;
        if (remaining <= 0) return .pending;
        const slice: c.timespec = .{ .sec = 0, .nsec = @intCast(@min(5 * std.time.ns_per_ms, remaining)) };
        var result: [1]c.Kevent = undefined;
        const count = c.kevent(mark.stream.handle, &.{}, 0, &result, 1, &slice);
        switch (std.posix.errno(count)) {
            .SUCCESS => if (count != 0) return invalidation(result[0], mark.id),
            .INTR => continue,
            else => return error.WatchUnavailable,
        }
    }
}

fn invalidation(event: c.Kevent, id: usize) Error!events.Result {
    if (event.ident != id or event.filter != c.EVFILT.VNODE or event.udata != 0)
        return .{ .lost = .malformed_batch };
    if (event.flags & c.EV.ERROR != 0) return error.WatchUnavailable;
    if (event.flags & c.EV.EOF != 0 or event.fflags & notifications != 0)
        return .{ .lost = .invalidated };
    return .{ .lost = .malformed_batch };
}

fn classify(reason: std.posix.E) Error {
    return switch (reason) {
        .NOMEM => error.OutOfMemory,
        .ACCES, .PERM => error.PermissionDenied,
        .MFILE, .NFILE, .NOSPC => error.ResourceLimit,
        else => error.WatchUnavailable,
    };
}
