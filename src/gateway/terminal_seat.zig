//! An explicit loopback-only listener for one trusted terminal owner.
const std = @import("std");
const gateway = @import("../gateway.zig");
const http = @import("http.zig");
const terminal = @import("../platform_node/terminal.zig");
const host = @import("terminal_host.zig");
const registry = @import("terminal_registry.zig");
const auth = @import("terminal_seat_policy.zig");
const crypto = @import("../crypto.zig");
pub const policy = auth;

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const max_lifetime_ms: u64 = 3_600_000;

pub const Error = host.Error || auth.Error || error{ SeatBindFailed, SeatListenerStopped, SeatAlreadyRun, InvalidPayload };
pub const End = enum { owner_ended, expired };

pub const Options = struct {
    port: u16 = 0,
    /// Each shutdown attempt remains bounded independently of request scopes.
    shutdown_timeout_ms: u32 = 3000,
};

/// The dedicated HTTP listener exposes a single pre-authorized terminal and
/// inert health metadata. The owner stays adopted until cleanup is confirmed.
pub const Seat = struct {
    allocator: Allocator,
    server: http.Server,
    runtime: host.Runtime,
    policy: auth.Policy,
    options: Options,
    ran: bool = false,

    /// Transfers owned only when listening and registration both succeed.
    pub fn open(
        allocator: Allocator,
        io: Io,
        clock: registry.Clock,
        digest: crypto.Digest,
        configuration: auth.Configuration,
        owned: host.Owned,
        options: Options,
    ) Error!*Seat {
        const now = clock.now(clock.context, io);
        if (configuration.expires_at_ms <= now or configuration.expires_at_ms - now > max_lifetime_ms or
            options.shutdown_timeout_ms == 0 or options.shutdown_timeout_ms > 10_000)
            return error.InvalidSeatCredential;
        if (!std.meta.eql(configuration.binding, owned.registration.binding)) return error.InvalidTerminalOwner;
        const seat = try allocator.create(Seat);
        errdefer allocator.destroy(seat);
        seat.policy = try auth.Policy.init(io, clock, digest, configuration);
        errdefer seat.policy.deinit();
        seat.runtime = try host.Runtime.init(allocator, seat.policy.service(), clock, .{
            .registry = .{ .role_fresh_ms = registry.lease_ms, .max_terminals = 1, .max_leases = 8 },
        });
        errdefer seat.runtime.deinit(io) catch |err| report(err);
        seat.allocator = allocator;
        seat.options = options;
        seat.ran = false;
        const composition = switch (try gateway.Gateway.init(.{ .host = "127.0.0.1", .port = options.port }, .{
            .workspace_hash = "loopback-terminal-seat",
            .gateway_id = "terminal-seat",
            .protocol_version = "1",
            .version = "1",
        }, .{ .context = null, .dispatch = refuse })) {
            .ready => |instance| instance,
            .refused => return error.SeatBindFailed,
        };
        seat.server = switch (try http.Server.listen(io, composition, .{
            .terminal = seat.runtime.endpoint(),
            .request_timeout = .fromSeconds(90),
        })) {
            .ready => |listener| listener,
            .refused => return error.SeatBindFailed,
        };
        errdefer seat.server.close(io);
        if ((try seat.runtime.register(io, owned)) != .registered) return error.TerminalAlreadyRegistered;
        return seat;
    }

    pub fn address(seat: *const Seat) Io.net.IpAddress {
        return seat.server.address();
    }

    /// The controller and listener are joined before releasing the owner.
    /// Keep the trusted launch scope alive while this one-shot call runs.
    pub fn run(seat: *Seat, io: Io) !End {
        if (seat.ran) return error.SeatAlreadyRun;
        seat.ran = true;
        const outcome = seat.race(io);
        const reason: terminal.EndReason = if (outcome) |end|
            if (end == .owner_ended) .closed else .revoked
        else |err| if (err == error.Canceled) .closed else .lost;
        try seat.stop(io, reason);
        return outcome;
    }

    /// On cleanup failure the seat remains owned and may be retried.
    pub fn deinit(seat: *Seat, io: Io) Error!void {
        try seat.stop(io, .closed);
        try seat.runtime.deinit(io);
        seat.server.close(io);
        seat.policy.deinit();
        seat.allocator.destroy(seat);
    }

    fn race(seat: *Seat, io: Io) !End {
        const Result = union(enum) { controller: Error!End, listener: anyerror!void };
        var results: [2]Result = undefined;
        var group: Io.Select(Result) = .init(io, &results);
        defer group.cancelDiscard();
        try group.concurrent(.listener, http.Server.run, .{ &seat.server, seat.allocator, io, 4 });
        try group.concurrent(.controller, pump, .{ seat, io });
        return switch (try group.await()) {
            .controller => |result| result,
            .listener => |result| if (result) |_| error.SeatListenerStopped else |err| err,
        };
    }

    fn pump(seat: *Seat, io: Io) Error!End {
        var scratch: [4096]u8 = undefined;
        const clock = seat.policy.clock;
        while (true) {
            if (clock.now(clock.context, io) >= seat.policy.expires_at_ms) return .expired;
            const progress = try seat.runtime.step(io, &scratch);
            const owner = progress.owner orelse return .owner_ended;
            if (owner.progress == .released) return .owner_ended;
            const wake = try seat.runtime.nextWakeAt(io) orelse return error.InvalidTerminalOwner;
            const now = clock.now(clock.context, io);
            const delay = @max(1, @min(25, @min(wake, seat.policy.expires_at_ms) -| now));
            try io.sleep(.fromMilliseconds(@intCast(delay)), .awake);
        }
    }

    fn stop(seat: *Seat, io: Io, reason: terminal.EndReason) Error!void {
        const until: Io.Clock.Timestamp = .fromNow(io, .{
            .clock = .awake,
            .raw = .fromMilliseconds(seat.options.shutdown_timeout_ms),
        });
        try seat.runtime.shutdownAndJoin(io, reason, until);
    }
};

fn refuse(_: ?*anyopaque, _: Allocator, io: Io, _: gateway.Routed, listener: gateway.Listener) !void {
    return listener.send(listener.context, io, .{ .status = .not_found });
}

fn report(err: Error) void {
    std.log.err("terminal seat cleanup: {t}", .{err});
}
