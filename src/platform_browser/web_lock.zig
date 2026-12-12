//! Scoped exclusive browser lock acquisition over a trusted host manager.
const std = @import("std");

pub const Mode = enum { wait, steal, if_available };
pub const HostError = std.Io.Cancelable || error{ LockManagerRefused, LockManagerUnavailable };
pub const Error = HostError || error{InvalidLockName};

pub const Ticket = struct {
    context: ?*anyopaque,
    /// Resolves when a steal displaces this holder, even if it arrived before this wait.
    await_lost: *const fn (?*anyopaque, std.Io) std.Io.Cancelable!void,
    /// Optional snapshot of remembered loss for cooperative host loops.
    poll_lost: ?*const fn (?*anyopaque) bool = null,
    /// Release exactly this acquisition. Releasing a stolen ticket cannot affect its successor.
    release: *const fn (?*anyopaque, std.Io) void,
};

pub const Manager = struct {
    context: ?*anyopaque,
    /// Wait withdraws on cancellation. Try mode returns null on existing or queued holders.
    request: *const fn (?*anyopaque, std.Io, []const u8, Mode) HostError!?Ticket,
};

pub const Held = struct {
    io: std.Io,
    ticket: ?Ticket,

    pub fn lost(held: *const Held) Error!void {
        const ticket = held.ticket orelse return error.LockManagerRefused;
        return ticket.await_lost(ticket.context, held.io);
    }

    pub fn pollLost(held: *const Held) ?bool {
        const ticket = held.ticket orelse return true;
        const poll = ticket.poll_lost orelse return null;
        return poll(ticket.context);
    }

    /// The caller must first join any wait on the same Held value.
    pub fn deinit(held: *Held) void {
        const ticket = held.ticket orelse return;
        held.ticket = null;
        const protection = held.io.swapCancelProtection(.blocked);
        defer _ = held.io.swapCancelProtection(protection);
        ticket.release(ticket.context, held.io);
    }
};

pub const Service = struct {
    io: std.Io,
    manager: Manager,

    pub fn hold(service: Service, name: []const u8, steal: bool) Error!Held {
        return (try service.request(name, if (steal) .steal else .wait)) orelse error.LockManagerRefused;
    }

    pub fn tryHold(service: Service, name: []const u8) Error!?Held {
        return service.request(name, .if_available);
    }

    pub fn withHeld(
        service: Service,
        name: []const u8,
        steal: bool,
        context: anytype,
        comptime T: type,
        comptime use: fn (@TypeOf(context), *const Held) anyerror!T,
    ) anyerror!T {
        var held = try service.hold(name, steal);
        defer held.deinit();
        return use(context, &held);
    }

    fn request(service: Service, name: []const u8, mode: Mode) Error!?Held {
        if (name.len == 0 or name.len > 4096 or !std.unicode.utf8ValidateSlice(name) or
            std.mem.findScalar(u8, name, 0) != null) return error.InvalidLockName;
        const manager = service.manager;
        const ticket = if (mode == .steal) blk: {
            // Once a steal has started the host cannot withdraw it. A
            // cancelled caller gives the granted lock back immediately.
            const protection = service.io.swapCancelProtection(.blocked);
            defer _ = service.io.swapCancelProtection(protection);
            break :blk try manager.request(manager.context, service.io, name, mode);
        } else try manager.request(manager.context, service.io, name, mode);

        var held: Held = .{ .io = service.io, .ticket = ticket };
        errdefer held.deinit();
        try service.io.checkCancel();
        return if (ticket == null) null else held;
    }
};
