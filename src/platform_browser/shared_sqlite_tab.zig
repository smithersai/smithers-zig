//! A SharedSqlite exchange over one bounded broadcast port and tab lock.
const std = @import("std");
const tab = @import("tab_channel.zig");
const web_lock = @import("web_lock.zig");
const wire = @import("sql_wire.zig");
const sqlite = @import("shared_sqlite.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Error = tab.Error || web_lock.Error || error{ InvalidConfiguration, ClientLockBusy };

pub const Pump = struct {
    context: ?*anyopaque,
    /// Runs available dispatch work before a tab waits for its answer.
    run: *const fn (?*anyopaque, Io, ?Io.Clock.Timestamp) sqlite.ExchangeError!void,
    recheck_ms: u32 = 50,
};

pub const Link = struct {
    allocator: Allocator,
    client: []u8,
    port: *tab.Port,
    inbox: *tab.Subscription,
    held: web_lock.Held,
    gate: Io.Mutex = .init,
    stopped: bool = false,
    /// Set for the first health request before the client is published.
    deadline: ?Io.Clock.Timestamp = null,
    pump: ?Pump = null,
    /// An endless stream of unrelated frames must not hold this request.
    event_limit: u32 = 8192,

    pub fn open(
        allocator: Allocator,
        io: Io,
        transport: tab.Transport,
        locks: web_lock.Service,
        engine: []const u8,
        client: []const u8,
        limits: tab.Limits,
        observer: ?tab.Observer,
    ) Error!Link {
        return openWith(allocator, io, transport, locks, engine, client, limits, observer, false);
    }

    pub fn openFresh(
        allocator: Allocator,
        io: Io,
        transport: tab.Transport,
        locks: web_lock.Service,
        engine: []const u8,
        client: []const u8,
        limits: tab.Limits,
        observer: ?tab.Observer,
    ) Error!Link {
        return openWith(allocator, io, transport, locks, engine, client, limits, observer, true);
    }

    fn openWith(
        allocator: Allocator,
        io: Io,
        transport: tab.Transport,
        locks: web_lock.Service,
        engine: []const u8,
        client: []const u8,
        limits: tab.Limits,
        observer: ?tab.Observer,
        fresh: bool,
    ) Error!Link {
        if (!wire.validName(engine) or !wire.validName(client) or std.mem.findScalar(u8, client, '/') != null)
            return error.InvalidConfiguration;
        const owned_client = try allocator.dupe(u8, client);
        errdefer allocator.free(owned_client);
        const channel_name = try std.mem.concat(allocator, u8, &.{ engine, "/sql" });
        defer allocator.free(channel_name);
        const lock_name = try std.mem.concat(allocator, u8, &.{ channel_name, "/", client });
        defer allocator.free(lock_name);
        var held = if (fresh) (try locks.tryHold(lock_name)) orelse return error.ClientLockBusy else try locks.hold(lock_name, false);
        errdefer held.deinit();
        const port = try tab.Port.open(allocator, io, transport, channel_name, limits, observer);
        errdefer port.close();
        const inbox = try port.subscribe();
        return .{ .allocator = allocator, .client = owned_client, .port = port, .inbox = inbox, .held = held };
    }

    pub fn service(link: *Link) sqlite.Exchange {
        return .{ .context = link, .request = exchange, .abandon = abandon };
    }

    /// The scope owner may stop an outstanding receive before joining it.
    pub fn stop(link: *Link) void {
        link.gate.lockUncancelable(link.port.io);
        defer link.gate.unlock(link.port.io);
        if (link.stopped) return;
        link.stopped = true;
        link.inbox.close();
    }

    /// Use after joining requests and releasing the SharedSqlite client.
    pub fn deinit(link: *Link) void {
        link.held.deinit();
        link.inbox.destroy();
        link.port.close();
        link.allocator.free(link.client);
        link.* = undefined;
    }

    fn exchange(context: ?*anyopaque, allocator: Allocator, io: Io, expected: wire.Address, bytes: []const u8) sqlite.ExchangeError![]u8 {
        const link: *Link = @ptrCast(@alignCast(context orelse return error.TransportUnavailable));
        if (!std.mem.eql(u8, link.client, expected.client)) return error.InvalidSqlProtocol;
        try wire.requireExecuteAddress(allocator, bytes, link.port.limits.message_bytes, expected);
        try link.post(bytes);
        var events: u32 = 0;
        while (events < link.event_limit) {
            if (link.pump) |pump| try pump.run(pump.context, io, link.deadline);
            if (link.deadline) |deadline| {
                if (deadline.durationFromNow(io).raw.nanoseconds <= 0) return error.LeaderTimeout;
            }
            const timeout = link.nextWait(io);
            var incoming = link.inbox.takeWithin(timeout) catch |err| switch (err) {
                error.Timeout => if (link.pump != null) continue else return error.LeaderTimeout,
                else => |failure| return transportError(failure),
            };
            defer incoming.deinit();
            events += 1;
            var message = wire.decode(allocator, incoming.bytes, link.port.limits.message_bytes) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => continue,
            };
            defer message.deinit();
            const address = message.reply.addressed() orelse {
                try link.post(bytes);
                continue;
            };
            if (address.id == expected.id and std.mem.eql(u8, address.client, expected.client))
                return allocator.dupe(u8, incoming.bytes);
        }
        return error.TransportUnavailable;
    }

    fn nextWait(link: *const Link, io: Io) Io.Timeout {
        const pump = link.pump orelse return if (link.deadline) |deadline| .{ .deadline = deadline } else .none;
        const recheck = Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromMilliseconds(@max(1, pump.recheck_ms)) });
        if (link.deadline) |deadline| if (deadline.raw.nanoseconds < recheck.raw.nanoseconds) return .{ .deadline = deadline };
        return .{ .deadline = recheck };
    }

    fn post(link: *Link, bytes: []const u8) sqlite.ExchangeError!void {
        try link.gate.lock(link.port.io);
        defer link.gate.unlock(link.port.io);
        if (link.stopped) return error.TransportUnavailable;
        link.port.post(bytes) catch |err| return transportError(err);
    }

    fn abandon(context: ?*anyopaque, _: Io) void {
        const link: *Link = @ptrCast(@alignCast(context orelse return));
        link.stop();
        link.held.deinit();
    }
};

fn transportError(err: tab.Error) sqlite.ExchangeError {
    return switch (err) {
        error.OutOfMemory, error.Canceled, error.TabChannelOverflow => |propagate| propagate,
        error.MessageTooLarge => error.SqlFrameTooLarge,
        else => error.TransportUnavailable,
    };
}
