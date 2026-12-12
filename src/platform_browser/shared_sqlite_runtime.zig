//! Scoped SharedSqlite follower and cooperatively elected database leader.
const std = @import("std");
const guard = @import("shared_sqlite_guard.zig");
const leader = @import("shared_sqlite_leader.zig");
const client = @import("shared_sqlite.zig");
const link = @import("shared_sqlite_tab.zig");
const channel = @import("tab_channel.zig");
const locks = @import("web_lock.zig");
const wire = @import("sql_wire.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Deadline = Io.Clock.Timestamp;
pub const default_startup_ms = 30_000;
pub const DatabaseError = Allocator.Error || Io.Cancelable || error{ DatabaseUnavailable, DatabaseBusy, LeaderTimeout };
pub const Error = DatabaseError || leader.Error || link.Error || client.Error || error{
    AlreadyStarting,
    RuntimeNotReady,
    RuntimeClosed,
    StartupRefused,
    LockObservationUnavailable,
    LeadershipLost,
    PendingOverflow,
    ElectionExhausted,
};

pub const Database = struct {
    context: ?*anyopaque,
    sql: guard.Port,
    /// Releases the exclusive handle and rolls back any still-open SQL work.
    /// The runtime keeps its election until this callback returns.
    close: *const fn (?*anyopaque, Io) void,
};

pub const DatabaseProvider = struct {
    context: ?*anyopaque,
    /// Called under the engine's WebLock. Honor the deadline while acquiring
    /// the database and return its separately owned lifetime lease.
    open: *const fn (?*anyopaque, Allocator, Io, []const u8, []const u8, Deadline) DatabaseError!Database,
};

pub const Notice = enum { storage_open, receipt_preparation, receipt_cleanup, leadership_ended };
pub const Observer = struct {
    context: ?*anyopaque,
    /// Runs inside the runtime's servicing turn and cannot reenter it.
    report: *const fn (?*anyopaque, Notice, Error) void,
};

pub const Host = struct {
    transport: channel.Transport,
    lock_service: locks.Service,
    clock: leader.Clock,
    database: ?DatabaseProvider = null,
    channel_observer: ?channel.Observer = null,
    observer: ?Observer = null,
};

pub const Options = struct {
    engine: []const u8,
    /// A fresh client name, supplied by the host. It also distinguishes this
    /// candidate's successive election generations.
    client_id: []const u8,
    startup_ms: u32 = default_startup_ms,
    recheck_ms: u32 = 50,
    frames_per_poll: u16 = 64,
    reaps_per_poll: u16 = 8,
    max_pending: usize = 256,
    pending_bytes: usize = 4 * 1024 * 1024,
    channel_limits: channel.Limits = .{},
    leader_limits: leader.Limits = .{},
    follower_limits: client.Limits = .{},
};

pub const Progress = struct {
    leading: bool = false,
    received: usize = 0,
    replied: usize = 0,
    pending: usize = 0,
    reaped: usize = 0,
};

const Hosted = struct {
    database: Database,
    leader: leader.Leader,
    port: *channel.Port,
    inbox: *channel.Subscription,
    pending: std.ArrayList(channel.Message) = .empty,
    pending_bytes: usize = 0,
    reap_cursor: ?[]u8 = null,
    prepared: bool = true,
};

pub const Runtime = struct {
    allocator: Allocator,
    io: Io,
    host: Host,
    options: Options,
    engine: []u8,
    link: link.Link,
    follower: client.Client,
    hosted: ?Hosted = null,
    generation: u64 = 0,
    owner_gate: Io.Mutex = .init,
    lifetime_gate: Io.Mutex = .init,
    idle: Io.Condition = .init,
    stage: enum { opening, probing, ready, failed, closing } = .opening,
    active: usize = 0,

    /// Acquires this tab's answerable lock and channel. The SQL health check
    /// runs separately in start so a host can arrange its cooperative drive.
    pub fn open(allocator: Allocator, io: Io, host: Host, options: Options) Error!*Runtime {
        if (!wire.validName(options.engine) or !wire.validName(options.client_id) or options.client_id.len > 1000 or
            options.startup_ms == 0 or options.recheck_ms == 0 or options.frames_per_poll < 2 or
            options.reaps_per_poll == 0 or options.max_pending == 0 or options.pending_bytes < options.channel_limits.message_bytes or
            options.follower_limits.frame_bytes > options.channel_limits.message_bytes or
            options.leader_limits.frame_bytes > options.channel_limits.message_bytes)
            return error.InvalidConfiguration;
        const runtime = try allocator.create(Runtime);
        errdefer allocator.destroy(runtime);
        const engine = try allocator.dupe(u8, options.engine);
        errdefer allocator.free(engine);
        runtime.* = .{
            .allocator = allocator,
            .io = io,
            .host = host,
            .options = options,
            .engine = engine,
            .link = try link.Link.openFresh(allocator, io, host.transport, host.lock_service, engine, options.client_id, options.channel_limits, host.channel_observer),
            .follower = undefined,
        };
        errdefer runtime.link.deinit();
        runtime.options.engine = engine;
        runtime.options.client_id = runtime.link.client;
        if (host.database != null) runtime.link.pump = .{ .context = runtime, .run = pump, .recheck_ms = options.recheck_ms };
        runtime.follower = try client.Client.init(allocator, io, runtime.link.service(), runtime.link.client, options.follower_limits);
        return runtime;
    }

    /// Waits for the first leader to answer SELECT 1 within the startup budget.
    /// A failed probe releases the tab lifetime lock and any owned database.
    pub fn start(runtime: *Runtime) Error!void {
        {
            try runtime.lifetime_gate.lock(runtime.io);
            defer runtime.lifetime_gate.unlock(runtime.io);
            switch (runtime.stage) {
                .opening => runtime.stage = .probing,
                .probing => return error.AlreadyStarting,
                .ready => return,
                .failed, .closing => return error.RuntimeClosed,
            }
            runtime.active += 1;
        }
        defer runtime.leave();
        errdefer runtime.failStart();
        runtime.link.deadline = runtime.newDeadline();
        defer runtime.link.deadline = null;
        var reply = try runtime.follower.execute(.{ .sql = "SELECT 1" });
        defer reply.deinit();
        if (reply.reply != .executed or reply.reply.executed.open) return error.StartupRefused;
        runtime.lifetime_gate.lockUncancelable(runtime.io);
        defer runtime.lifetime_gate.unlock(runtime.io);
        if (runtime.stage == .closing) return error.RuntimeClosed;
        runtime.stage = .ready;
    }

    pub fn execute(runtime: *Runtime, statement: client.Statement) Error!wire.Message {
        try runtime.enter(true);
        defer runtime.leave();
        return runtime.follower.execute(statement);
    }

    pub fn executeBatch(runtime: *Runtime, statements: []const client.Statement) Error!client.BatchReply {
        try runtime.enter(true);
        defer runtime.leave();
        return runtime.follower.executeBatch(statements);
    }

    /// An idle candidate's host calls poll on a transport notification or
    /// timer. An active follower also polls while its own request is pending.
    pub fn poll(runtime: *Runtime) Error!Progress {
        try runtime.enter(false);
        defer runtime.leave();
        return runtime.drive(null);
    }

    /// Wakes any unanswered probe or statement, joins active calls, and
    /// releases the database before surrendering the election.
    pub fn close(runtime: *Runtime) void {
        const io = runtime.io;
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        runtime.lifetime_gate.lockUncancelable(io);
        runtime.stage = .closing;
        runtime.lifetime_gate.unlock(io);
        runtime.link.stop();
        runtime.lifetime_gate.lockUncancelable(io);
        while (runtime.active != 0) runtime.idle.waitUncancelable(io, &runtime.lifetime_gate);
        runtime.lifetime_gate.unlock(io);
        runtime.follower.deinit();
        runtime.link.deinit();
        runtime.retire();
        const allocator = runtime.allocator;
        allocator.free(runtime.engine);
        allocator.destroy(runtime);
    }

    fn failStart(runtime: *Runtime) void {
        runtime.lifetime_gate.lockUncancelable(runtime.io);
        if (runtime.stage != .closing) runtime.stage = .failed;
        runtime.lifetime_gate.unlock(runtime.io);
        runtime.link.stop();
        runtime.follower.disconnect();
        runtime.owner_gate.lockUncancelable(runtime.io);
        defer runtime.owner_gate.unlock(runtime.io);
        runtime.retire();
    }

    fn enter(runtime: *Runtime, ready: bool) Error!void {
        try runtime.lifetime_gate.lock(runtime.io);
        defer runtime.lifetime_gate.unlock(runtime.io);
        if (runtime.stage == .failed or runtime.stage == .closing) return error.RuntimeClosed;
        if (ready and runtime.stage != .ready) return error.RuntimeNotReady;
        runtime.active += 1;
    }

    fn leave(runtime: *Runtime) void {
        runtime.lifetime_gate.lockUncancelable(runtime.io);
        defer runtime.lifetime_gate.unlock(runtime.io);
        runtime.active -= 1;
        if (runtime.active == 0) runtime.idle.broadcast(runtime.io);
    }

    fn newDeadline(runtime: *const Runtime) Deadline {
        return Deadline.fromNow(runtime.io, .{ .clock = .awake, .raw = .fromMilliseconds(runtime.options.startup_ms) });
    }

    fn pump(context: ?*anyopaque, _: Io, deadline: ?Deadline) client.ExchangeError!void {
        const runtime: *Runtime = @ptrCast(@alignCast(context orelse return error.TransportUnavailable));
        _ = runtime.drive(deadline) catch |err| switch (err) {
            error.Canceled, error.OutOfMemory, error.LeaderTimeout => |host| return host,
            error.RuntimeClosed, error.LockObservationUnavailable, error.InvalidConfiguration, error.ElectionExhausted => return error.TransportUnavailable,
            else => return,
        };
    }

    fn drive(runtime: *Runtime, deadline: ?Deadline) Error!Progress {
        try runtime.owner_gate.lock(runtime.io);
        defer runtime.owner_gate.unlock(runtime.io);
        runtime.lifetime_gate.lockUncancelable(runtime.io);
        const closing = runtime.stage == .closing or runtime.stage == .failed;
        runtime.lifetime_gate.unlock(runtime.io);
        if (closing) return error.RuntimeClosed;

        if (runtime.hosted) |*scope| {
            if (scope.leader.election.pollLost() orelse true) {
                runtime.notice(.leadership_ended, error.LeadershipLost);
                runtime.retire();
                return .{};
            }
        } else if (runtime.host.database) |provider| {
            runtime.hosted = try runtime.elect(provider, deadline orelse runtime.newDeadline());
        }
        if (runtime.hosted == null) return .{};
        return runtime.service(&runtime.hosted.?) catch |err| {
            runtime.notice(.leadership_ended, err);
            runtime.retire();
            return err;
        };
    }

    fn elect(runtime: *Runtime, provider: DatabaseProvider, deadline: Deadline) Error!?Hosted {
        const io = runtime.io;
        const allocator = runtime.allocator;
        if (deadline.durationFromNow(io).raw.nanoseconds <= 0) return error.LeaderTimeout;
        var election = (try runtime.host.lock_service.tryHold(runtime.engine)) orelse return null;
        defer election.deinit();
        if (election.pollLost() orelse return error.LockObservationUnavailable) return null;
        const database = provider.open(provider.context, allocator, io, runtime.engine, client.filename, deadline) catch |err| {
            runtime.notice(.storage_open, err);
            return err;
        };
        var database_owned = true;
        defer if (database_owned) closeDatabase(database, io);
        if (election.pollLost() orelse true) return null;
        if (deadline.durationFromNow(io).raw.nanoseconds <= 0) return error.LeaderTimeout;
        const gen = std.math.add(u64, runtime.generation, 1) catch return error.ElectionExhausted;
        const name = try std.fmt.allocPrint(allocator, "{s}/{d}", .{ runtime.link.client, gen });
        defer allocator.free(name);
        const label = try std.mem.concat(allocator, u8, &.{ runtime.engine, "/sql" });
        defer allocator.free(label);
        const port = try channel.Port.open(allocator, io, runtime.host.transport, label, runtime.options.channel_limits, runtime.host.channel_observer);
        errdefer port.close();
        const inbox = try port.subscribe();
        errdefer inbox.destroy();

        var actor = try leader.Leader.initHeld(allocator, io, database.sql, runtime.host.lock_service, runtime.host.clock, runtime.engine, name, runtime.options.leader_limits, &election);
        errdefer {
            closeDatabase(database, io);
            database_owned = false;
            actor.releaseAfterClose();
        }
        var prepared = true;
        actor.prepare() catch |err| {
            if (err == error.Canceled) return error.Canceled;
            if (err == error.OutOfMemory) return error.OutOfMemory;
            runtime.notice(.receipt_preparation, err);
            prepared = false;
        };
        if (actor.election.pollLost() orelse true) return error.LeadershipLost;
        try port.post(leader.ready);
        runtime.generation = gen;
        database_owned = false;
        return .{ .database = database, .leader = actor, .port = port, .inbox = inbox, .prepared = prepared };
    }

    fn service(runtime: *Runtime, scope: *Hosted) Error!Progress {
        var progress: Progress = .{ .leading = true };
        progress.reaped = try runtime.reap(scope);
        const budget = runtime.options.frames_per_poll;
        var examined: usize = 0;
        var index: usize = 0;
        while (index < scope.pending.items.len and examined < budget / 2) : (examined += 1) {
            var message = scope.pending.items[index];
            if (try runtime.dispatch(scope, message.bytes, &progress)) {
                scope.pending_bytes -= message.bytes.len;
                _ = scope.pending.orderedRemove(index);
                message.deinit();
            } else index += 1;
        }
        while (examined < budget) : (examined += 1) {
            var message = (try scope.inbox.tryTake()) orelse break;
            var kept = false;
            defer if (!kept) message.deinit();
            progress.received += 1;
            if (try runtime.dispatch(scope, message.bytes, &progress)) continue;
            for (scope.pending.items) |old| {
                if (std.mem.eql(u8, old.bytes, message.bytes)) break;
            } else {
                if (scope.pending.items.len == runtime.options.max_pending or
                    message.bytes.len > runtime.options.pending_bytes - scope.pending_bytes) return error.PendingOverflow;
                try scope.pending.append(runtime.allocator, message);
                scope.pending_bytes += message.bytes.len;
                kept = true;
            }
        }
        progress.pending = scope.pending.items.len;
        return progress;
    }

    /// True consumes the frame. A session that cannot use the connection yet
    /// keeps its request while the active owner's later COMMIT can pass.
    fn dispatch(runtime: *Runtime, scope: *Hosted, bytes: []const u8, progress: *Progress) Error!bool {
        if (scope.leader.election.pollLost() orelse true) return error.LeadershipLost;
        const response = scope.leader.tryReceive(runtime.allocator, bytes) catch |err| switch (err) {
            error.TransactionBusy => return false,
            error.InvalidSqlProtocol, error.SqlFrameTooLarge => return true,
            else => |failure| return failure,
        };
        if (response) |reply| {
            defer runtime.allocator.free(reply);
            if (scope.leader.election.pollLost() orelse true) return error.LeadershipLost;
            try scope.port.post(reply);
            progress.replied += 1;
        }
        return true;
    }

    fn reap(runtime: *Runtime, scope: *Hosted) Error!usize {
        var count: usize = 0;
        for (0..runtime.options.reaps_per_poll) |_| {
            if (scope.leader.election.pollLost() orelse true) return error.LeadershipLost;
            const next = scope.leader.nextReapClient(runtime.allocator, scope.reap_cursor, scope.prepared) catch |err| retry: {
                if (!scope.prepared or err == error.Canceled or err == error.OutOfMemory or err == error.LeaderPoisoned) return err;
                runtime.notice(.receipt_cleanup, err);
                scope.prepared = false;
                break :retry try scope.leader.nextReapClient(runtime.allocator, scope.reap_cursor, false);
            };
            const candidate = next orelse {
                runtime.clearCursor(scope);
                break;
            };
            var retained = false;
            defer if (!retained) runtime.allocator.free(candidate.client);
            const removed = scope.leader.reap(candidate.client) catch |err| refused: {
                if (err == error.Canceled or err == error.OutOfMemory or err == error.RollbackFailed or err == error.LeaderPoisoned) return err;
                runtime.notice(.receipt_cleanup, err);
                break :refused false;
            };
            if (removed) count += 1;
            if (candidate.active) {
                if (!removed) break;
                continue;
            }
            runtime.clearCursor(scope);
            scope.reap_cursor = candidate.client;
            retained = true;
        }
        return count;
    }

    fn clearCursor(runtime: *const Runtime, scope: *Hosted) void {
        if (scope.reap_cursor) |cursor| runtime.allocator.free(cursor);
        scope.reap_cursor = null;
    }

    fn retire(runtime: *Runtime) void {
        const scope = if (runtime.hosted) |*active| active else return;
        scope.inbox.destroy();
        scope.port.close();
        for (scope.pending.items) |*message| message.deinit();
        scope.pending.deinit(runtime.allocator);
        runtime.clearCursor(scope);
        closeDatabase(scope.database, runtime.io);
        scope.leader.releaseAfterClose();
        runtime.hosted = null;
    }

    fn notice(runtime: *const Runtime, event: Notice, err: Error) void {
        if (runtime.host.observer) |observer| observer.report(observer.context, event, err);
    }
};

fn closeDatabase(database: Database, io: Io) void {
    const protection = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(protection);
    database.close(database.context, io);
}
