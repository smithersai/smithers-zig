//! One owner-scoped terminal attachment shared by bounded viewer scopes.
const std = @import("std");
const terminal = @import("terminal.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Error = terminal.Error;
pub const transcript_capacity = 512 * 1024;
pub const max_viewers = 64;

pub const Principal = [16]u8;
pub const Incarnation = [16]u8;
pub const Owner = struct {
    principal: Principal,
    /// The host supplies a fresh identity for each new replay buffer.
    incarnation: Incarnation,
};
pub const View = struct {
    terminal_id: terminal.SessionId,
    incarnation: Incarnation,
    slot: u8,
    generation: u64,
};

pub const Cursor = struct {
    terminal_id: terminal.SessionId,
    incarnation: Incarnation,
    child: terminal.Identity,
    offset: u64,
};

pub const Start = union(enum) { beginning, live, resume_at: Cursor };

pub const Admission = struct {
    /// Bound by the transport to the authenticated viewer before admission.
    principal: Principal,
    authorizer: terminal.Authorizer,
};

pub const Options = struct {
    capacity: usize = transcript_capacity,
    viewers: u8 = max_viewers,
};

pub const End = struct { reason: terminal.EndReason, code: terminal.protocol.CloseCode };

pub const Event = union(enum) {
    ready: struct { access: terminal.Access, cursor: Cursor },
    output: struct { offset: u64, next: u64, bytes: []const u8 },
    gap: struct { after: u64, next: u64 },
    ended: End,
    close: terminal.protocol.CloseCode,
    pending,
};

pub const Input = union(enum) { accepted, dropped, close: terminal.protocol.CloseCode };
pub const Pump = union(enum) { output: usize, ended: End, pending };

const Slot = struct {
    generation: u64,
    admission: Admission,
    access: terminal.Access,
    received: u64,
    offered: ?u64 = null,
    ready: bool = false,
};

/// The host holds this scope independently of every viewer. One pump reads the
/// physical stream. The transport pulls output into its own buffer, and
/// acknowledges each delivered range before pulling another. Authorizers
/// and the driver run under this scope's lock and may not reenter it.
pub const Session = struct {
    allocator: Allocator,
    attachment: terminal.Attachment,
    owner: Owner,
    slots: []?Slot,
    mutex: Io.Mutex = .init,
    generation: u64 = 0,
    writer: ?u8 = null,
    ended: ?End = null,

    pub fn init(
        allocator: Allocator,
        io: Io,
        driver: terminal.Driver,
        bridge: terminal.Authorizer,
        request: terminal.Request,
        owner: Owner,
        options: Options,
    ) Error!Session {
        if (std.mem.allEqual(u8, &owner.principal, 0) or std.mem.allEqual(u8, &owner.incarnation, 0)) return error.InvalidSession;
        if (options.viewers == 0 or options.viewers > max_viewers or
            options.capacity == 0 or options.capacity > transcript_capacity) return error.ResourceLimit;
        const slots = try allocator.alloc(?Slot, options.viewers);
        errdefer allocator.free(slots);
        @memset(slots, null);
        var attachment = try terminal.Attachment.open(allocator, io, driver, bridge, request, options.capacity);
        errdefer _ = attachment.deinit(allocator, io);
        const ready = (try attachment.next(io, &.{}, .none)) orelse return error.DriverFailed;
        if (ready != .control or ready.control != .ready) return error.DriverFailed;
        return .{ .allocator = allocator, .attachment = attachment, .owner = owner, .slots = slots };
    }

    /// Viewers must release their scopes first. The host retains child custody
    /// through the driver owner, which it can then stop or reap separately.
    pub fn deinit(session: *Session, io: Io) Error!terminal.Report {
        session.mutex.lockUncancelable(io);
        defer session.mutex.unlock(io);
        for (session.slots) |slot| if (slot != null) return error.ResourceLimit;
        const report = session.attachment.deinit(session.allocator, io);
        session.allocator.free(session.slots);
        session.slots = &.{};
        return report;
    }

    pub fn attach(session: *Session, io: Io, id: terminal.SessionId, admission: Admission, start: Start) Error!View {
        try session.mutex.lock(io);
        defer session.mutex.unlock(io);
        const request = session.attachment.request;
        if (!std.mem.eql(u8, &id, &request.id) or std.mem.allEqual(u8, &admission.principal, 0)) return error.InvalidSession;
        const permit = try grant(io, request, admission);
        if (permit == .deny) return error.PermissionDenied;
        const offset = switch (start) {
            .beginning => 0,
            .live => session.attachment.transcript.end,
            .resume_at => |cursor| checked: {
                if (!std.mem.eql(u8, &cursor.terminal_id, &id) or !std.mem.eql(u8, &cursor.incarnation, &session.owner.incarnation) or
                    !std.meta.eql(cursor.child, request.child) or
                    cursor.offset > session.attachment.transcript.end) return error.InvalidCursor;
                break :checked cursor.offset;
            },
        };
        for (session.slots, 0..) |*slot, index| {
            if (slot.* != null) continue;
            const generation = std.math.add(u64, session.generation, 1) catch return error.ResourceLimit;
            session.generation = generation;
            const view: View = .{ .terminal_id = id, .incarnation = session.owner.incarnation, .slot = @intCast(index), .generation = generation };
            const writes = session.ended == null and session.writer == null and
                permit == .write and std.mem.eql(u8, &admission.principal, &session.owner.principal) and
                (try session.attachment.current(io)) == .write;
            slot.* = .{
                .admission = admission,
                .generation = generation,
                .access = if (writes) .write else .read,
                .received = offset,
            };
            if (writes) session.writer = view.slot;
            return view;
        }
        return error.ResourceLimit;
    }

    pub fn detach(session: *Session, io: Io, view: View) void {
        session.mutex.lockUncancelable(io);
        defer session.mutex.unlock(io);
        if (session.lookup(view) == null) return;
        session.remove(view);
    }

    /// Read a frame from the owner-side bridge even when no watchers are
    /// connected. The host schedules this with its own scopes and clock.
    pub fn pump(session: *Session, io: Io, scratch: []u8, timeout: Io.Timeout) Error!Pump {
        try session.mutex.lock(io);
        defer session.mutex.unlock(io);
        if (session.ended) |ended| return .{ .ended = ended };
        if (scratch.len == 0) return error.ResourceLimit;
        const event = (session.attachment.next(io, scratch, boundedTimeout(io, timeout, 100)) catch |err| {
            session.bridgeFailure(io);
            return err;
        }) orelse {
            session.bridgeFailure(io);
            return .{ .ended = session.ended.? };
        };
        return switch (event) {
            .bytes => |bytes| .{ .output = bytes.len },
            .pending => .pending,
            .control => |control| switch (control) {
                .ready => failed: {
                    session.bridgeFailure(io);
                    break :failed error.DriverFailed;
                },
                .ended => |reason| .{ .ended = session.finish(io, reason, session.attachment.report.close_code orelse .ended) },
            },
            .close => |code| .{ .ended = session.finish(io, if (code == .no_access) .revoked else .lost, code) },
        };
    }

    /// The owner can freeze the final replay boundary, for example after
    /// moving compute. A viewer disconnect never invokes this operation.
    pub fn end(session: *Session, io: Io, reason: terminal.EndReason) void {
        session.mutex.lockUncancelable(io);
        defer session.mutex.unlock(io);
        _ = session.finish(io, reason, .ended);
    }

    /// Pull at most one frame. Byte slices borrow the caller's scratch buffer.
    /// The transport must apply a gap before acknowledging its new offset.
    pub fn next(session: *Session, io: Io, view: View, output: []u8) Error!Event {
        try session.mutex.lock(io);
        defer session.mutex.unlock(io);
        const slot_ptr = session.lookup(view) orelse return error.InvalidSession;
        if ((try session.current(io, view, slot_ptr)) == .deny) {
            session.remove(view);
            return .{ .close = .no_access };
        }
        if (!slot_ptr.ready) {
            slot_ptr.ready = true;
            return .{ .ready = .{ .access = slot_ptr.access, .cursor = session.makeCursor(slot_ptr.received) } };
        }
        if (slot_ptr.offered != null) return .pending;
        const cursor = slot_ptr.received;
        if (cursor < session.attachment.transcript.end) {
            if (output.len == 0) return error.ResourceLimit;
            const page = session.attachment.replay(io, cursor, output) catch |err| {
                if (session.attachment.phase == .closing or session.attachment.phase == .closed or session.attachment.phase == .ended)
                    session.bridgeFailure(io);
                @memset(output[0..@min(output.len, terminal.protocol.max_frame_bytes)], 0);
                return err;
            };
            if ((session.current(io, view, slot_ptr) catch |err| {
                @memset(output[0..page.data.len], 0);
                return err;
            }) == .deny) {
                @memset(output[0..page.data.len], 0);
                session.remove(view);
                return .{ .close = .no_access };
            }
            if (page.gap) {
                // Re-read at the newly acknowledged offset. A slow viewer
                // never blocks the producer or receives bytes before the gap.
                @memset(output[0..page.data.len], 0);
                slot_ptr.offered = page.offset;
                return .{ .gap = .{ .after = cursor, .next = page.offset } };
            }
            if (page.data.len == 0) return error.DriverFailed;
            slot_ptr.offered = page.next;
            return .{ .output = .{ .offset = page.offset, .next = page.next, .bytes = page.data } };
        }
        if (session.ended) |ended| {
            session.remove(view);
            return .{ .ended = ended };
        }
        return .pending;
    }

    /// Commits exactly an offered delivery boundary, or repeats the last ack.
    /// The returned checkpoint is bound to the terminal and child generation.
    pub fn acknowledge(session: *Session, io: Io, view: View, offset: u64) Error!Cursor {
        try session.mutex.lock(io);
        defer session.mutex.unlock(io);
        const slot_ptr = session.lookup(view) orelse return error.InvalidSession;
        if ((try session.current(io, view, slot_ptr)) == .deny) {
            session.remove(view);
            return error.PermissionDenied;
        }
        if (offset != slot_ptr.received) {
            if (slot_ptr.offered == null or slot_ptr.offered.? != offset) return error.InvalidCursor;
            slot_ptr.received = offset;
            slot_ptr.offered = null;
        }
        return session.makeCursor(slot_ptr.received);
    }

    /// Input and resize are synchronous, carry no replay cursor, and are
    /// attempted at most once under the owner's current writer lease.
    pub fn input(session: *Session, io: Io, view: View, frame: terminal.Frame, timeout: Io.Timeout) Error!Input {
        try session.mutex.lock(io);
        defer session.mutex.unlock(io);
        const slot_ptr = session.lookup(view) orelse return error.InvalidSession;
        if (!slot_ptr.ready) return .dropped;
        const permit = try session.current(io, view, slot_ptr);
        if (permit == .deny) {
            session.remove(view);
            return .{ .close = .no_access };
        }
        const decoded = terminal.decodeInput(session.allocator, frame) catch |err| {
            const code: terminal.protocol.CloseCode = switch (err) {
                error.FrameTooBig => .too_big,
                error.UnsupportedControl => .unsupported,
                else => return err,
            };
            session.remove(view);
            return .{ .close = code };
        };
        if (session.ended != null or slot_ptr.access != .write or permit != .write) return .dropped;
        var delivery: Delivery = .{ .session = session, .view = view, .slot = slot_ptr, .lease = permit.write };
        const result = session.attachment.guardedInput(io, decoded, boundedTimeout(io, timeout, 1000), .{
            .context = &delivery,
            .check = Delivery.check,
        }) catch |err| {
            if (session.attachment.report.close_code != null) session.bridgeFailure(io);
            return err;
        };
        if (delivery.revoked) {
            session.remove(view);
            return .{ .close = .no_access };
        }
        return switch (result) {
            .accepted => .accepted,
            .dropped => .dropped,
            .closed => closed: {
                session.bridgeFailure(io);
                session.remove(view);
                break :closed .{ .close = session.ended.?.code };
            },
        };
    }

    fn makeCursor(session: *const Session, offset: u64) Cursor {
        return .{
            .terminal_id = session.attachment.request.id,
            .incarnation = session.owner.incarnation,
            .child = session.attachment.request.child,
            .offset = offset,
        };
    }

    fn lookup(session: *Session, view: View) ?*Slot {
        if (view.slot >= session.slots.len) return null;
        if (!std.mem.eql(u8, &view.terminal_id, &session.attachment.request.id) or
            !std.mem.eql(u8, &view.incarnation, &session.owner.incarnation)) return null;
        if (session.slots[view.slot]) |*value| {
            if (value.generation == view.generation) return value;
        }
        return null;
    }

    fn current(session: *Session, io: Io, view: View, slot_ptr: *Slot) Error!terminal.Grant {
        const permit = try grant(io, session.attachment.request, slot_ptr.admission);
        if (slot_ptr.access == .write and (permit != .write or session.ended != null or (try session.attachment.current(io)) != .write)) {
            slot_ptr.access = .read;
            if (session.writer == view.slot) session.writer = null;
        }
        return permit;
    }

    fn remove(session: *Session, view: View) void {
        if (session.writer == view.slot) session.writer = null;
        session.slots[view.slot] = null;
    }

    fn finish(session: *Session, io: Io, reason: terminal.EndReason, code: terminal.protocol.CloseCode) End {
        if (session.ended) |ended| return ended;
        const ended: End = .{ .reason = reason, .code = code };
        session.ended = ended;
        session.writer = null;
        session.attachment.disconnect(io);
        return ended;
    }

    fn bridgeFailure(session: *Session, io: Io) void {
        const code = session.attachment.report.close_code orelse .failed;
        _ = session.finish(io, if (code == .no_access) .revoked else .lost, code);
    }
};

const Delivery = struct {
    session: *Session,
    view: View,
    slot: *Slot,
    lease: terminal.Lease,
    revoked: bool = false,

    fn check(context: *anyopaque, io: Io) Error!bool {
        const delivery: *Delivery = @ptrCast(@alignCast(context));
        const permit = try delivery.session.current(io, delivery.view, delivery.slot);
        delivery.revoked = permit == .deny;
        return permit == .write and delivery.slot.access == .write and std.mem.eql(u8, &delivery.lease, &permit.write);
    }
};

fn grant(io: Io, request: terminal.Request, admission: Admission) Error!terminal.Grant {
    try io.checkCancel();
    const auth = admission.authorizer;
    return auth.check(auth.context, io, request.id, request.child) catch |err| switch (err) {
        error.PermissionDenied => .deny,
        else => err,
    };
}

fn boundedTimeout(io: Io, timeout: Io.Timeout, limit_ms: u32) Io.Timeout {
    const limit: Io.Duration = .fromMilliseconds(limit_ms);
    const duration = if (timeout.toDurationFromNow(io)) |distance|
        Io.Duration.fromNanoseconds(@min(limit.nanoseconds, distance.raw.nanoseconds))
    else
        limit;
    return .{ .deadline = .fromNow(io, .{ .clock = .awake, .raw = duration }) };
}
