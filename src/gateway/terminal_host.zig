//! The owner-side driver of published terminals and their viewer leases.
const std = @import("std");
const terminal = @import("../platform_node/terminal.zig");
const mux = terminal.multiplexer;
const registry = @import("terminal_registry.zig");
const route = @import("terminal_upgrade.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Error = registry.Error;

pub const Options = struct {
    registry: registry.Options,
    /// A natural exit can drain its admitted sockets before custody ends.
    drain_ms: u32 = 30_000,
    owner_poll_ms: u32 = 5,
    retry_ms: u32 = 100,
    renewals_per_step: usize = 16,
};

pub const Owned = struct {
    registration: registry.Registration,
    release: Release,

    pub const Release = struct {
        context: ?*anyopaque,
        /// Called after verified owner shutdown and registry removal. On
        /// failure custody remains here for an idempotent cleanup retry.
        /// The host port owns the deadline for its cleanup operation.
        run: *const fn (?*anyopaque, Allocator, Io, registry.Binding) Error!void,
    };
};

pub const State = enum { running, draining, stopping, awaiting_viewers, releasing };
pub const Disposal = enum { pending, released };
pub const OwnerEvent = struct {
    id: terminal.SessionId,
    progress: union(enum) { pending, output: usize, ended: mux.End, released },
};
pub const Step = struct { renewals: usize, owner: ?OwnerEvent = null };

/// The host serializes controller operations on one owner lane. Gateway
/// threads use only the borrowed Endpoint until their scopes are joined.
pub const Runtime = struct {
    allocator: Allocator,
    registry: registry.Registry,
    options: Options,
    entries: std.ArrayList(Entry) = .empty,
    next_owner: usize = 0,
    closing: bool = false,

    pub fn init(allocator: Allocator, auth: registry.Auth, clock: registry.Clock, options: Options) Error!Runtime {
        if (options.owner_poll_ms == 0 or options.owner_poll_ms > 100 or options.retry_ms == 0 or options.renewals_per_step > 64 or
            options.drain_ms > 30_000)
            return error.ResourceLimit;
        return .{
            .allocator = allocator,
            .registry = try registry.Registry.init(allocator, auth, clock, options.registry),
            .options = options,
        };
    }

    /// Complete shutdown and join all endpoint handlers before release.
    pub fn deinit(runtime: *Runtime, io: Io) Error!void {
        if (runtime.entries.items.len != 0) return error.TerminalBusy;
        runtime.registry.closeAdmissions(io);
        try runtime.registry.deinit(io);
        runtime.entries.deinit(runtime.allocator);
    }

    pub fn endpoint(runtime: *Runtime) route.Endpoint {
        return runtime.registry.endpoint();
    }

    /// Transfer custody only on registered. Existing and error leave the
    /// supplied owner with the caller.
    pub fn register(runtime: *Runtime, io: Io, owned: Owned) Error!registry.Register {
        if (runtime.closing) return error.TerminalBusy;
        const binding = owned.registration.binding;
        if (runtime.find(binding.terminal_id)) |index| {
            if (runtime.entries.items[index].phase != .running) return error.TerminalBusy;
        }
        try runtime.entries.ensureUnusedCapacity(runtime.allocator, 1);
        const result = try runtime.registry.register(io, owned.registration);
        if (result == .registered) runtime.entries.appendAssumeCapacity(.{ .owned = owned });
        return result;
    }

    pub fn state(runtime: *const Runtime, binding: registry.Binding) Error!State {
        return runtime.entries.items[try runtime.findExact(binding)].phase;
    }

    pub fn revokeViewers(runtime: *Runtime, io: Io, scope: registry.ViewScope, why: registry.Revocation) Error!usize {
        return runtime.registry.revokeViewers(io, scope, why);
    }

    /// Stop an exact terminal now. Outstanding viewers can release
    /// asynchronously; step finishes collection when they have left.
    pub fn retire(runtime: *Runtime, io: Io, binding: registry.Binding, reason: terminal.EndReason) Error!Disposal {
        const index = try runtime.findExact(binding);
        try markStopping(&runtime.entries.items[index], reason);
        return runtime.dispose(io, index);
    }

    /// Continue physical output even with no viewers and advance one owner
    /// per call. The returned bytes count carries no terminal contents.
    pub fn step(runtime: *Runtime, io: Io, scratch: []u8) Error!Step {
        try io.checkCancel();
        const renewals = try runtime.registry.renewDue(io, runtime.options.renewals_per_step);
        const len = runtime.entries.items.len;
        if (len == 0) return .{ .renewals = renewals };
        const index = runtime.next_owner % len;
        runtime.next_owner = (index + 1) % len;
        const entry = &runtime.entries.items[index];
        const id = entry.owned.registration.binding.terminal_id;
        const progress: Progress = switch (entry.phase) {
            .running => try runtime.pump(io, index, scratch),
            .draining => try runtime.drain(io, index),
            .stopping, .awaiting_viewers, .releasing => resumed: {
                if (runtime.now(io) < entry.next_attempt) break :resumed .pending;
                break :resumed if (try runtime.dispose(io, index) == .released) .released else .pending;
            },
        };
        return .{ .renewals = renewals, .owner = .{ .id = id, .progress = progress } };
    }

    /// Earliest clock deadline for housekeeping. Schedule a step at this
    /// time or independently when the chosen I/O can read new output.
    pub fn nextWakeAt(runtime: *Runtime, io: Io) Io.Cancelable!?u64 {
        var earliest = try runtime.registry.nextRenewalAt(io);
        const now_ms = runtime.now(io);
        for (runtime.entries.items) |entry| {
            const wake = if (entry.phase == .running)
                now_ms +| runtime.options.owner_poll_ms
            else
                @max(now_ms, entry.next_attempt);
            earliest = @min(earliest orelse wake, wake);
        }
        if (runtime.closing and earliest == null and !runtime.registry.quiescent(io)) return now_ms +| runtime.options.retry_ms;
        return earliest;
    }

    /// Fence each published owner and retain all incomplete cleanup for later
    /// calls. This can finish before existing viewers release their scopes.
    pub fn shutdown(runtime: *Runtime, io: Io, reason: terminal.EndReason) Error!Disposal {
        return runtime.shutdownWithin(io, reason, null);
    }

    fn shutdownWithin(runtime: *Runtime, io: Io, reason: terminal.EndReason, until: ?Io.Clock.Timestamp) Error!Disposal {
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        runtime.prepareShutdown(io, reason);
        var index: usize = 0;
        var failure: ?Error = null;
        while (index < runtime.entries.items.len) {
            if (until) |deadline| {
                if (deadline.durationFromNow(io).raw.nanoseconds <= 0) break;
            }
            const disposition = runtime.dispose(io, index) catch |err| failed: {
                if (failure == null) failure = err;
                break :failed .pending;
            };
            if (disposition == .pending) index += 1;
        }
        if (failure) |err| return err;
        return if (runtime.registry.quiescent(io) and runtime.entries.items.len == 0) .released else .pending;
    }

    /// Wait for already-admitted scopes to release. The deadline is checked
    /// between owners. An in-progress cleanup retains its own port bound.
    pub fn shutdownAndJoin(runtime: *Runtime, io: Io, reason: terminal.EndReason, until: Io.Clock.Timestamp) Error!void {
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        runtime.prepareShutdown(io, reason);
        while (true) {
            if (until.durationFromNow(io).raw.nanoseconds <= 0) return error.TimedOut;
            if (try runtime.shutdownWithin(io, reason, until) == .released) return;
            const remaining = until.durationFromNow(io).raw.nanoseconds;
            if (remaining <= 0) return error.TimedOut;
            const pause = @min(remaining, @as(i96, runtime.options.retry_ms) * std.time.ns_per_ms);
            try io.sleep(.fromNanoseconds(pause), .awake);
        }
    }

    fn prepareShutdown(runtime: *Runtime, io: Io, reason: terminal.EndReason) void {
        runtime.closing = true;
        runtime.registry.closeAdmissions(io);
        for (runtime.entries.items) |*entry| {
            if (entry.phase != .running and entry.phase != .draining) continue;
            entry.reason = reason;
            entry.phase = .stopping;
        }
    }

    const Progress = @FieldType(OwnerEvent, "progress");

    fn pump(runtime: *Runtime, io: Io, index: usize, scratch: []u8) Error!Progress {
        const entry = &runtime.entries.items[index];
        if (scratch.len == 0) return error.ResourceLimit;
        const session = entry.owned.registration.session;
        const timeout: Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(runtime.options.owner_poll_ms) } };
        const output = session.pump(io, scratch, timeout) catch |err| {
            if (err == error.Canceled) return err;
            const reason: terminal.EndReason = if (err == error.PermissionDenied or err == error.ChildIdentityMismatch) .revoked else .lost;
            try markStopping(entry, reason);
            _ = try runtime.dispose(io, index);
            return err;
        };
        return switch (output) {
            .pending => .pending,
            .output => |count| .{ .output = count },
            .ended => |end| observed: {
                if (end.reason != .closed or end.code != .ended) {
                    try markStopping(entry, end.reason);
                    _ = try runtime.dispose(io, index);
                    break :observed .{ .ended = end };
                }
                const now_ms = runtime.now(io);
                try runtime.registry.closeViewerAdmissions(io, entry.owned.registration.binding);
                entry.phase = .draining;
                entry.reason = .closed;
                entry.next_attempt = now_ms;
                entry.drain_until = now_ms +| runtime.options.drain_ms;
                break :observed .{ .ended = end };
            },
        };
    }

    fn drain(runtime: *Runtime, io: Io, index: usize) Error!Progress {
        const entry = &runtime.entries.items[index];
        const now_ms = runtime.now(io);
        if (now_ms < entry.next_attempt) return .pending;
        if (now_ms < entry.drain_until and (try runtime.registry.references(io, entry.owned.registration.binding)) != 0) {
            entry.next_attempt = @min(entry.drain_until, now_ms +| runtime.options.retry_ms);
            return .pending;
        }
        entry.phase = .stopping;
        return if (try runtime.dispose(io, index) == .released) .released else .pending;
    }

    fn dispose(runtime: *Runtime, io: Io, index: usize) Error!Disposal {
        const entry = &runtime.entries.items[index];
        const binding = entry.owned.registration.binding;
        if (entry.phase == .stopping) {
            runtime.registry.retire(io, binding, entry.reason) catch |err| {
                entry.next_attempt = runtime.now(io) +| runtime.options.retry_ms;
                return err;
            };
            entry.phase = .awaiting_viewers;
        }
        if (entry.phase == .awaiting_viewers) {
            runtime.registry.remove(io, binding) catch |err| {
                entry.next_attempt = runtime.now(io) +| runtime.options.retry_ms;
                return if (err == error.TerminalBusy) .pending else err;
            };
            entry.phase = .releasing;
        }
        if (entry.phase != .releasing) return error.InvalidTerminalOwner;
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        const release = entry.owned.release;
        release.run(release.context, runtime.allocator, io, binding) catch |err| {
            entry.next_attempt = runtime.now(io) +| runtime.options.retry_ms;
            return err;
        };
        _ = runtime.entries.orderedRemove(index);
        // Continue at the next original owner after removing this one.
        if (index < runtime.next_owner) runtime.next_owner -= 1;
        return .released;
    }

    fn find(runtime: *const Runtime, id: terminal.SessionId) ?usize {
        for (runtime.entries.items, 0..) |entry, index| {
            if (std.mem.eql(u8, &entry.owned.registration.binding.terminal_id, &id)) return index;
        }
        return null;
    }

    fn findExact(runtime: *const Runtime, binding: registry.Binding) Error!usize {
        const index = runtime.find(binding.terminal_id) orelse return error.InvalidTerminalOwner;
        if (!std.meta.eql(binding, runtime.entries.items[index].owned.registration.binding)) return error.InvalidTerminalOwner;
        return index;
    }

    fn now(runtime: *const Runtime, io: Io) u64 {
        return runtime.registry.clock.now(runtime.registry.clock.context, io);
    }
};

const Entry = struct {
    owned: Owned,
    phase: State = .running,
    reason: terminal.EndReason = .closed,
    drain_until: u64 = 0,
    next_attempt: u64 = 0,
};

fn markStopping(entry: *Entry, reason: terminal.EndReason) Error!void {
    if (entry.phase != .running and entry.phase != .draining) {
        if (entry.reason != reason) return error.InvalidTerminalOwner;
        return;
    }
    entry.reason = reason;
    entry.phase = .stopping;
}
