//! Viewer-scoped bridge to a terminal whose child is already owned by the host.
const std = @import("std");
const process_ledger = @import("process_ledger.zig");
const transcript_module = @import("terminal_transcript.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const protocol = @import("terminal_protocol.zig");
pub const multiplexer = @import("terminal_multiplexer.zig");
pub const websocket = @import("terminal_websocket.zig");
pub const Access = protocol.Access;
pub const Size = protocol.Size;
pub const EndReason = protocol.EndReason;
pub const TranscriptPage = transcript_module.Page;

const max_transcript_bytes = 4 * 1024 * 1024;

pub const Error = Allocator.Error || Io.Cancelable || error{
    InvalidSession,
    PermissionDenied,
    ChildIdentityMismatch,
    FrameTooBig,
    UnsupportedControl,
    ResourceLimit,
    InvalidCursor,
    TimedOut,
    DriverFailed,
    CleanupFailed,
    TerminalViewerSessionEnded,
    TerminalViewerAccessChanged,
    TerminalViewerUnverified,
};

pub const Identity = struct {
    pid: u31,
    birth: process_ledger.Birth,

    fn equals(identity: Identity, expected: Identity) bool {
        return identity.pid == expected.pid and std.mem.eql(u8, &identity.birth, &expected.birth);
    }
};

pub const SessionId = [36]u8;
pub const Lease = [16]u8;

pub const Grant = union(enum) {
    deny,
    read,
    write: Lease,
};

pub const Authorizer = struct {
    context: ?*anyopaque,
    /// This port is bound to the authenticated viewer. A writer must present a
    /// new lease on every ownership change, including reauthorization.
    check: *const fn (?*anyopaque, Io, SessionId, Identity) Error!Grant,
};

pub const Request = struct {
    id: SessionId,
    /// Trusted owner registry data, including a birth token that survives PID reuse.
    child: Identity,
    size: Size,
};

pub const Read = union(enum) { bytes: usize, pending, ended: EndReason };

pub const Handle = struct {
    context: *anyopaque,
    identity: Identity,
    /// Revalidates the held attachment against its exact terminal and child.
    verify: *const fn (*anyopaque, Io, SessionId, Identity) Error!bool,
    read: *const fn (*anyopaque, Io, []u8, Io.Timeout) Error!Read,
    /// Both operations must honor the lease at delivery. A failed write may
    /// be partial, so the bridge offers each frame at most once.
    write: *const fn (*anyopaque, Io, Lease, []const u8, Io.Timeout) Error!void,
    resize: *const fn (*anyopaque, Io, Lease, Size, Io.Timeout) Error!void,
    /// Release this viewer's attachment only. The retained terminal is owner-scoped.
    detach: *const fn (*anyopaque, Io) Error!void,
};

pub const Driver = struct {
    context: ?*anyopaque,
    /// Attaches to an existing child. The driver owns cleanup if open fails.
    /// Acquisition does not send input or alter the retained terminal size.
    open: *const fn (?*anyopaque, Allocator, Io, Request, Access) Error!Handle,
};

pub const Event = union(enum) {
    control: protocol.ServerControl,
    bytes: []const u8,
    close: protocol.CloseCode,
    pending,
};

pub const Frame = union(enum) { binary: []const u8, text: []const u8, unsupported };
pub const InputResult = enum { accepted, dropped, closed };
pub const DecodedInput = union(enum) { bytes: []const u8, resize: Size };

pub fn decodeInput(allocator: Allocator, frame: Frame) Error!DecodedInput {
    return switch (frame) {
        .unsupported => error.UnsupportedControl,
        .binary => |bytes| if (bytes.len <= protocol.max_frame_bytes) .{ .bytes = bytes } else error.FrameTooBig,
        .text => |text| .{ .resize = try protocol.decodeResize(allocator, text) },
    };
}

pub const InputGuard = struct {
    context: *anyopaque,
    /// Recheck the transport viewer and its ingress lease at delivery.
    check: *const fn (*anyopaque, Io) Error!bool,
};

pub const Report = struct {
    bytes_in: u64 = 0,
    bytes_out: u64 = 0,
    bytes_dropped: u64 = 0,
    close_code: ?protocol.CloseCode = null,
    cleanup_error: ?Error = null,
};

/// One serialized viewer scope. Input and output borrow caller buffers.
pub const Attachment = struct {
    request: Request,
    authorizer: Authorizer,
    access: Access,
    handle: ?Handle,
    transcript: transcript_module.Transcript,
    phase: enum { ready, active, ended, closing, closed } = .ready,
    end: ?EndReason = null,
    report: Report = .{},

    pub fn open(allocator: Allocator, io: Io, driver: Driver, authorizer: Authorizer, request: Request, capacity: usize) Error!Attachment {
        if (!isSessionId(request.id) or !request.size.valid() or request.child.pid == 0 or
            std.mem.allEqual(u8, &request.child.birth, 0)) return error.InvalidSession;
        if (capacity > max_transcript_bytes) return error.ResourceLimit;
        try io.checkCancel();
        const grant = try authorizer.check(authorizer.context, io, request.id, request.child);
        const access: Access = switch (grant) {
            .deny => return error.PermissionDenied,
            .read => .read,
            .write => .write,
        };
        var transcript = try transcript_module.Transcript.init(allocator, capacity);
        errdefer transcript.deinit(allocator);
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        var attachment: Attachment = .{
            .request = request,
            .authorizer = authorizer,
            .access = access,
            .handle = try driver.open(driver.context, allocator, io, request, access),
            .transcript = transcript,
        };
        errdefer attachment.release(io);
        try attachment.verify(io);
        if (try attachment.current(io) == .deny) return error.PermissionDenied;
        return attachment;
    }

    pub fn deinit(attachment: *Attachment, allocator: Allocator, io: Io) Report {
        attachment.release(io);
        attachment.transcript.deinit(allocator);
        const report = attachment.report;
        attachment.* = undefined;
        return report;
    }

    /// Read at most one frame. The output event borrows the supplied buffer.
    pub fn next(attachment: *Attachment, io: Io, buffer: []u8, timeout: Io.Timeout) Error!?Event {
        if (attachment.phase != .ready and attachment.phase != .active) return attachment.transition();
        const grant = try attachment.checkReadable(io);
        if (grant == .deny) return attachment.transition();
        if (attachment.phase == .ready) {
            attachment.phase = .active;
            return .{ .control = .{ .ready = if (grant == .write) .write else .read } };
        }
        if (buffer.len == 0) return error.ResourceLimit;
        const target = attachment.handle orelse return error.DriverFailed;
        const chunk = buffer[0..@min(buffer.len, protocol.max_frame_bytes)];
        const read = target.read(target.context, io, chunk, timeout) catch |err| {
            @memset(chunk, 0);
            return attachment.fail(io, err);
        };
        const after = attachment.checkReadable(io) catch |err| {
            @memset(chunk, 0);
            return err;
        };
        if (after == .deny) {
            @memset(chunk, 0);
            return attachment.transition();
        }
        switch (read) {
            .pending => return .pending,
            .ended => |reason| {
                attachment.finish(io, reason, .ended);
                return attachment.transition();
            },
            .bytes => |count| {
                if (count == 0 or count > chunk.len) {
                    @memset(chunk, 0);
                    return attachment.fail(io, error.DriverFailed);
                }
                const bytes = chunk[0..count];
                attachment.transcript.append(bytes) catch |err| return attachment.fail(io, err);
                attachment.report.bytes_out +|= count;
                return .{ .bytes = bytes };
            },
        }
    }

    /// Validate frames even for readers. Only the same writer lease admitted
    /// at ingress may act after driver revalidation.
    pub fn input(attachment: *Attachment, allocator: Allocator, io: Io, frame: Frame, timeout: Io.Timeout) Error!InputResult {
        if (attachment.phase == .ready) return .dropped;
        if (attachment.phase != .active) return .closed;
        const permit = attachment.current(io) catch |err| return attachment.fail(io, err);
        if (permit == .deny) {
            attachment.finish(io, .revoked, .no_access);
            return .closed;
        }
        const decoded = decodeInput(allocator, frame) catch |err| switch (err) {
            error.FrameTooBig => return attachment.refuseFrame(io, .too_big),
            error.UnsupportedControl => return attachment.refuseFrame(io, .unsupported),
            else => return attachment.fail(io, err),
        };
        return attachment.deliverInput(io, decoded, timeout, permit, null);
    }

    /// Send validated input for a separately authorized transport viewer. A
    /// stale viewer lease drops the frame without closing the owner bridge.
    pub fn guardedInput(attachment: *Attachment, io: Io, decoded: DecodedInput, timeout: Io.Timeout, guard: InputGuard) Error!InputResult {
        if (attachment.phase == .ready) return .dropped;
        if (attachment.phase != .active) return .closed;
        switch (decoded) {
            .bytes => |bytes| if (bytes.len > protocol.max_frame_bytes) return error.FrameTooBig,
            .resize => |size| if (!size.valid()) return error.UnsupportedControl,
        }
        return attachment.deliverInput(io, decoded, timeout, try attachment.current(io), guard);
    }

    fn deliverInput(attachment: *Attachment, io: Io, decoded: DecodedInput, timeout: Io.Timeout, permit: Grant, guard: ?InputGuard) Error!InputResult {
        const confirmed = try attachment.checkReadable(io);
        if (confirmed == .deny) return .closed;
        if (permit != .write or confirmed != .write or !std.mem.eql(u8, &permit.write, &confirmed.write)) {
            if (decoded == .bytes) attachment.report.bytes_dropped +|= decoded.bytes.len;
            return .dropped;
        }
        if (guard) |current_guard| {
            if (!try current_guard.check(current_guard.context, io)) return .dropped;
        }
        const target = attachment.handle orelse return error.DriverFailed;
        switch (decoded) {
            .resize => |size| target.resize(target.context, io, confirmed.write, size, timeout) catch |err| return attachment.fail(io, err),
            .bytes => |bytes| {
                target.write(target.context, io, confirmed.write, bytes, timeout) catch |err| return attachment.fail(io, err);
                attachment.report.bytes_in +|= bytes.len;
            },
        }
        return .accepted;
    }

    /// Replays bytes from this exact attachment. The owner can retain access
    /// after normal exit while the attachment remains in scope.
    pub fn replay(attachment: *Attachment, io: Io, after: u64, output: []u8) Error!TranscriptPage {
        if (try attachment.checkReadable(io) == .deny) return error.PermissionDenied;
        return attachment.transcript.page(after, output[0..@min(output.len, protocol.max_frame_bytes)]);
    }

    pub fn disconnect(attachment: *Attachment, io: Io) void {
        attachment.release(io);
        attachment.phase = .closed;
    }

    pub fn current(attachment: Attachment, io: Io) Error!Grant {
        try io.checkCancel();
        const grant = try attachment.authorizer.check(attachment.authorizer.context, io, attachment.request.id, attachment.request.child);
        return if (grant == .write and attachment.access == .read) .read else grant;
    }

    fn checkReadable(attachment: *Attachment, io: Io) Error!Grant {
        const prior = attachment.current(io) catch |err| return attachment.fail(io, err);
        if (prior == .deny) {
            attachment.finish(io, .revoked, .no_access);
            return .deny;
        }
        if (attachment.handle != null) attachment.verify(io) catch |err| return attachment.fail(io, err);
        const now = attachment.current(io) catch |err| return attachment.fail(io, err);
        if (now == .deny) attachment.finish(io, .revoked, .no_access);
        return now;
    }

    fn verify(attachment: Attachment, io: Io) Error!void {
        const handle = attachment.handle orelse return;
        if (!handle.identity.equals(attachment.request.child) or
            !try handle.verify(handle.context, io, attachment.request.id, attachment.request.child)) return error.ChildIdentityMismatch;
    }

    fn transition(attachment: *Attachment) ?Event {
        return switch (attachment.phase) {
            .ready, .active => .pending,
            .ended => ended: {
                attachment.phase = .closing;
                break :ended .{ .control = .{ .ended = attachment.end orelse .closed } };
            },
            .closing => closing: {
                attachment.phase = .closed;
                break :closing if (attachment.report.close_code) |code| .{ .close = code } else null;
            },
            .closed => null,
        };
    }

    fn refuseFrame(attachment: *Attachment, io: Io, code: protocol.CloseCode) InputResult {
        attachment.finish(io, null, code);
        return .closed;
    }

    fn fail(attachment: *Attachment, io: Io, err: Error) Error {
        const code: protocol.CloseCode = switch (err) {
            error.ChildIdentityMismatch, error.PermissionDenied => .no_access,
            else => .failed,
        };
        attachment.finish(io, null, code);
        return err;
    }

    fn finish(attachment: *Attachment, io: Io, reason: ?EndReason, code: protocol.CloseCode) void {
        if (attachment.phase != .ready and attachment.phase != .active) return;
        attachment.end = reason;
        attachment.report.close_code = code;
        attachment.phase = if (reason == null) .closing else .ended;
        attachment.release(io);
    }

    fn release(attachment: *Attachment, io: Io) void {
        const handle = attachment.handle orelse return;
        attachment.handle = null;
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        handle.detach(handle.context, io) catch |err| {
            attachment.report.cleanup_error = err;
        };
    }
};

pub fn isSessionId(id: SessionId) bool {
    for (id, 0..) |byte, index| {
        switch (index) {
            8, 13, 18, 23 => if (byte != '-') return false,
            else => if (byte < '0' or (byte > '9' and byte < 'a') or byte > 'f') return false,
        }
    }
    return true;
}
