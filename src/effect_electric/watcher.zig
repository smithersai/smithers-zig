//! Scoped direct Electric long-poll turn over guarded HTTP and SQLite.
const std = @import("std");
const batch = @import("batch.zig");
const bounded = @import("../bounded_json.zig");
const client = @import("client.zig");
const evidence = @import("watch_evidence.zig");
const http = @import("http.zig");
const query = @import("query.zig");
const retry = @import("retry.zig");
const sqlite = @import("sqlite.zig");
const subset = @import("subset_request.zig");
const sse = @import("sse.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Text = []const u8;
pub const Match = evidence.Match;
pub const Error = sqlite.Error || client.Error || error{
    Closed,
    Busy,
    Paused,
    StreamAborted,
    AwaitTimeout,
    InvalidMatch,
    InvalidPause,
    ShapeChanged,
    ReceiptEvidenceCorrupt,
    EpochExhausted,
};

pub const Services = struct {
    store: *const sqlite.Store,
    transport: http.Transport,
    clock: retry.Clock = .standard,
};

pub const Settings = struct {
    shape: subset.Shape,
    authorization: ?http.Sensitive = null,
    body_bytes: usize = batch.default_body_bytes,
    policy: retry.Policy = .{ .max_retries = 2 },
    /// Direct Electric upstreams can opt into negotiated live event streams.
    live_sse: ?sse.Limits = null,
};

pub const Outcome = union(enum) {
    installed: batch.Info,
    staged: batch.Info,
    reset,
    superseded,
    quiet_stream,
    stopped: client.Stop,
};

pub const Receipt = struct {
    outcome: Outcome,
    revision: ?u64 = null,
    /// Electric's short-stream backoff is advisory for one-shot callers.
    next_delay_ms: u32 = 0,
};

pub const Observers = struct {
    sync: ?client.Observer = null,
    settled: ?Settlement = null,

    pub const Settlement = struct {
        context: ?*anyopaque,
        publish: *const fn (?*anyopaque, Receipt) void,
    };
};

pub const Pause = struct { epoch: u64, owner: *const Watcher };

/// One owner per scoped collection. The host supplies the same Io used by
/// SQLite and retains the configured shape and guarded HTTP transport. A host
/// running turn in a Future owns cancellation and joins that Future before
/// destroying the watcher. Retiring an epoch fences publication immediately.
pub const Watcher = struct {
    allocator: Allocator,
    io: Io,
    services: Services,
    settings: Settings,
    gate: Io.Mutex = .init,
    changed: Io.Condition = .init,
    recent: evidence.Window,
    epoch: u64 = 0,
    wait_epoch: u64 = 0,
    waits: [evidence.max_waiters]?*evidence.Waiter = @splat(null),
    in_flight: bool = false,
    paused: bool = false,
    closed: bool = false,
    stopped: ?client.Stop = null,
    ready_revision: ?u64 = null,
    recovery: ?Recovery = null,
    sse_blocked: bool = false,
    sse_shorts: u8 = 0,

    pub fn init(allocator: Allocator, io: Io, services: Services, settings: Settings) Error!Watcher {
        subset.validateShape(settings.shape) catch return error.InvalidConfiguration;
        const retries = settings.policy.max_retries orelse return error.InvalidConfiguration;
        if (retries > 8 or settings.policy.max_ms > retry.max_retry_after_ms or settings.body_bytes == 0 or
            settings.body_bytes > services.store.limits.batch_bytes) return error.InvalidConfiguration;
        if (settings.live_sse) |limits| if (!limits.valid()) return error.InvalidConfiguration;
        if ((settings.shape.log == .changes_only) != (services.store.limits.on_demand != null))
            return error.InvalidConfiguration;
        return .{ .allocator = allocator, .io = io, .services = services, .settings = settings, .recent = .{ .allocator = allocator } };
    }

    /// Settle one bounded receipt. Restart always catches up first from the
    /// durable frontier, and a progressive catch-up may only stage its receipt.
    pub fn turn(self: *Watcher, request_id: Text) Error!Outcome {
        return (try self.turnObserved(request_id, null)).outcome;
    }

    /// Emits per-attempt sync diagnostics. The returned revision identifies
    /// this turn's own SQL settlement even if some other writer has advanced.
    pub fn turnObserved(self: *Watcher, request_id: Text, observer: ?client.Observer) Error!Receipt {
        return self.drive(request_id, .{ .sync = observer });
    }

    /// Calls the settlement observer once per durable transaction, even when
    /// another complete batch follows on the same live stream.
    pub fn drive(self: *Watcher, request_id: Text, observers: Observers) Error!Receipt {
        if (request_id.len == 0 or request_id.len > 128 or !http.validText(request_id))
            return error.InvalidConfiguration;
        var arena: std.heap.ArenaAllocator = .init(self.allocator);
        defer arena.deinit();
        var run = try self.begin(arena.allocator(), request_id);
        defer {
            self.gate.lockUncancelable(self.io);
            self.in_flight = false;
            self.gate.unlock(self.io);
        }
        defer run.receipt.clear();
        run.observers = observers;
        if (run.halted) |reason| return .{ .outcome = .{ .stopped = reason } };
        const driver: client.Driver = .{
            .io = self.io,
            .transport = .{ .context = &run, .request = Run.request },
            .store = .{ .context = &run, .load = Run.load, .commit = Run.commit },
            .clock = self.services.clock,
            .policy = self.settings.policy,
            .observer = .{ .context = &run, .publish = Run.observe },
            .live_sse = run.sse_limits,
            .body_limit = self.settings.body_bytes,
            .conflict = .status,
            .initial_offset = if (self.settings.shape.log == .changes_only) "now" else "-1",
        };
        const result = driver.turn(self.allocator, run.live) catch |err| {
            if (run.retired) return .{ .outcome = .superseded };
            if (run.failure) |failure| return failure;
            if (err == error.Canceled or err == error.OutOfMemory) return err;
            return if (self.stale(run.epoch)) .{ .outcome = .superseded } else err;
        };

        switch (result) {
            .applied, .reset => {
                var receipt = run.committed orelse return error.SyncFailed;
                receipt.next_delay_ms = run.sse_delay_ms;
                return receipt;
            },
            .superseded => return .{ .outcome = .superseded },
            .quiet_stream => return .{ .outcome = .quiet_stream, .next_delay_ms = run.sse_delay_ms },
            .stopped => |reason| {
                self.gate.lockUncancelable(self.io);
                defer self.gate.unlock(self.io);
                if (self.epoch != run.epoch or self.closed) return .{ .outcome = .superseded };
                self.stopped = reason;
                self.changed.broadcast(self.io);
                return .{ .outcome = .{ .stopped = reason } };
            },
        }
    }

    fn begin(self: *Watcher, allocator: Allocator, request_id: Text) Error!Run {
        try self.gate.lock(self.io);
        defer self.gate.unlock(self.io);
        if (self.closed) return error.Closed;
        if (self.paused) return error.Paused;
        if (self.in_flight) return error.Busy;
        const saved = try self.frontier(allocator);
        var hints: Hints = .{};
        if (self.recovery) |recovery| {
            if (saved.position == null and saved.revision == recovery.revision) {
                hints = try recovery.hints.copy(allocator);
            } else self.clearRecovery();
        }
        self.in_flight = true;
        return .{
            .owner = self,
            .epoch = self.epoch,
            .initial = saved,
            .live = saved.position != null and self.ready_revision == saved.revision,
            .sse_limits = if (self.sse_blocked) null else self.settings.live_sse,
            .halted = self.stopped,
            .request_id = request_id,
            .memory = allocator,
            .hints = hints,
            .receipt = .{ .allocator = self.allocator, .waiters = &self.waits },
        };
    }

    /// The host may cancel/join an old turn immediately or let its bounded I/O
    /// settle. A resumed scope has to catch up from its installed frontier.
    pub fn reconnect(self: *Watcher) Error!void {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        if (self.closed) return error.Closed;
        if (self.paused) return error.Paused;
        try self.retire(true);
    }

    /// Retire the halted scope while retaining exclusive pause ownership.
    pub fn reconnectPaused(self: *Watcher, lease: Pause) Error!Pause {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        if (self.closed) return error.Closed;
        if (!self.paused or lease.owner != self or lease.epoch != self.epoch) return error.InvalidPause;
        try self.retire(true);
        return .{ .epoch = self.epoch, .owner = self };
    }

    /// Exclusively suppress root fetches while a host-owned subset operation
    /// uses the current frontier. Any old turn loses publication authority.
    pub fn pause(self: *Watcher) Error!Pause {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        if (self.closed) return error.Closed;
        if (self.paused) return error.Paused;
        try self.retire(false);
        self.paused = true;
        return .{ .epoch = self.epoch, .owner = self };
    }

    pub fn unpause(self: *Watcher, lease: Pause) Error!void {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        if (self.closed) return error.Closed;
        if (!self.paused or lease.owner != self or lease.epoch != self.epoch) return error.InvalidPause;
        self.paused = false;
    }

    /// Reset the rows and resume frontier by CAS. The old handler is retired
    /// even if another writer won this reset's durable revision.
    pub fn evict(self: *Watcher) Error!bool {
        try self.gate.lock(self.io);
        defer self.gate.unlock(self.io);
        if (self.closed) return error.Closed;
        if (self.paused) return error.Paused;
        try self.retire(true);
        var arena: std.heap.ArenaAllocator = .init(self.allocator);
        defer arena.deinit();
        const current = try self.frontier(arena.allocator());
        return self.services.store.commit(self.io, current.revision, .reset);
    }

    pub fn close(self: *Watcher) void {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        self.closed = true;
        self.clearRecovery();
        self.recent.clear();
        self.changed.broadcast(self.io);
    }

    /// A busy result leaves the watcher closed. Join owners and call again.
    pub fn deinit(self: *Watcher) Error!void {
        self.close();
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        if (self.in_flight) return error.Busy;
        for (self.waits) |waiter| if (waiter != null) return error.Busy;
    }

    /// Wait for installed change or PostgreSQL snapshot evidence. The bounded recent
    /// window is session-local and owned by this watcher.
    pub fn awaitTxId(self: *Watcher, txid: u64, timeout: Io.Clock.Duration) Error!void {
        return self.awaitEvidence(.{ .txid = txid }, timeout);
    }

    /// Match the operation and supplied columns on the admitted change before
    /// any merge into its previous stored row.
    pub fn awaitMatch(self: *Watcher, wanted: Match, timeout: Io.Clock.Duration) Error!void {
        if (wanted.value != .object) return error.InvalidMatch;
        var admitted = try bounded.admit(self.allocator, wanted.value, .{
            .max_bytes = 4096,
            .max_depth = 8,
            .max_members = 64,
            .max_nodes = 256,
        }, .{});
        defer admitted.deinit();
        if (admitted != .ok) return error.InvalidMatch;
        return self.awaitEvidence(.{ .match = .{ .operation = wanted.operation, .value = admitted.ok.value } }, timeout);
    }

    fn awaitEvidence(self: *Watcher, search: evidence.Search, timeout: Io.Clock.Duration) Error!void {
        const deadline: Io.Timeout = .{ .deadline = .fromNow(self.io, timeout) };
        try self.gate.lock(self.io);
        defer self.gate.unlock(self.io);
        if (self.closed) return error.Closed;
        if (try self.recent.contains(self.allocator, search)) return;
        const slot = for (&self.waits) |*entry| {
            if (entry.* == null) break entry;
        } else return error.Busy;
        var waiter: evidence.Waiter = .{ .search = search };
        slot.* = &waiter;
        defer slot.* = null;
        const generation = self.wait_epoch;
        while (true) {
            if (self.closed or self.wait_epoch != generation) return error.StreamAborted;
            if (waiter.matched) return;
            if (self.stopped != null) return error.SyncFailed;
            self.changed.waitTimeout(self.io, &self.gate, deadline) catch |err| switch (err) {
                error.Timeout => return error.AwaitTimeout,
                error.Canceled => return error.Canceled,
            };
        }
    }

    fn retire(self: *Watcher, clear_evidence: bool) Error!void {
        self.epoch = std.math.add(u64, self.epoch, 1) catch return error.EpochExhausted;
        self.ready_revision = null;
        if (clear_evidence) {
            self.stopped = null;
            self.sse_blocked = false;
            self.sse_shorts = 0;
            self.clearRecovery();
            self.wait_epoch = self.epoch;
            self.recent.clear();
        }
        self.changed.broadcast(self.io);
    }

    fn clearRecovery(self: *Watcher) void {
        if (self.recovery) |old| http.release(old.arena);
        self.recovery = null;
    }

    fn stale(self: *Watcher, epoch: u64) bool {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        return self.closed or self.epoch != epoch;
    }

    fn frontier(self: *Watcher, allocator: Allocator) sqlite.Error!client.Snapshot {
        const store = self.services.store;
        return if (store.limits.progressive != null) store.rootFrontier(allocator, self.io) else store.snapshot(allocator, self.io);
    }
};

const Hints = struct {
    replacement: ?Text = null,
    expired: ?Text = null,
    buster: ?Text = null,

    fn copy(self: Hints, memory: Allocator) Allocator.Error!Hints {
        return .{
            .replacement = if (self.replacement) |value| try memory.dupe(u8, value) else null,
            .expired = if (self.expired) |value| try memory.dupe(u8, value) else null,
            .buster = if (self.buster) |value| try memory.dupe(u8, value) else null,
        };
    }
};

const Recovery = struct {
    arena: *std.heap.ArenaAllocator,
    revision: u64,
    hints: Hints,

    fn init(owner: *Watcher, revision: u64, replacement: ?Text, expired: ?Text) Allocator.Error!Recovery {
        const arena = try http.own(owner.allocator);
        errdefer http.release(arena);
        const memory = arena.allocator();
        var hints = try (Hints{ .replacement = replacement, .expired = expired }).copy(memory);
        hints.buster = try subset.cacheBuster(memory, owner.io, owner.services.clock);
        return .{ .arena = arena, .revision = revision, .hints = hints };
    }
};

const Run = struct {
    owner: *Watcher,
    epoch: u64,
    initial: client.Snapshot,
    live: bool,
    sse_limits: ?sse.Limits,
    sse_started_ms: ?i64 = null,
    sse_delay_ms: u32 = 0,
    http_bodyless: bool = false,
    halted: ?client.Stop,
    request_id: Text,
    memory: Allocator,
    hints: Hints,
    replacement: ?Text = null,
    observers: Observers = .{},
    receipt: evidence.Window,
    loaded: bool = false,
    retired: bool = false,
    failure: ?Error = null,
    committed: ?Receipt = null,

    fn observe(context: ?*anyopaque, event: client.Event) void {
        const run: *Run = @ptrCast(@alignCast(context.?));
        switch (event) {
            .applied, .reset => if (run.observers.settled) |observer| {
                if (run.committed) |committed| observer.publish(observer.context, committed);
            },
            .stream_end => |reason| run.streamEnd(reason),
            else => {},
        }
        if (run.observers.sync) |observer| {
            if (!run.owner.stale(run.epoch)) observer.publish(observer.context, event);
        }
    }

    fn streamEnd(run: *Run, reason: sse.End) void {
        const owner = run.owner;
        const clock = owner.services.clock;
        const start = run.sse_started_ms orelse return;
        const now = clock.now(clock.context, owner.io);
        const fraction = clock.random(clock.context, owner.io);
        owner.gate.lockUncancelable(owner.io);
        defer owner.gate.unlock(owner.io);
        if (owner.closed or owner.epoch != run.epoch) return;
        if (reason == .bounded or now -| start >= 1000) {
            owner.sse_shorts = 0;
            return;
        }
        owner.sse_shorts += 1;
        if (owner.sse_shorts == 3) {
            owner.sse_blocked = true;
            return;
        }
        const draw = if (std.math.isFinite(fraction)) std.math.clamp(fraction, 0, 1) else 0.5;
        const maximum = @as(u32, 100) << @as(u5, @intCast(owner.sse_shorts));
        run.sse_delay_ms = @intFromFloat(draw * @as(f64, @floatFromInt(maximum)));
    }

    fn request(context: ?*anyopaque, allocator: Allocator, io: Io, poll: client.Poll) http.Error!http.Response {
        const run: *Run = @ptrCast(@alignCast(context.?));
        const owner = run.owner;
        try run.checkRequest();
        var pairs: std.ArrayList(query.Pair) = .empty;
        defer pairs.deinit(allocator);
        const shape = owner.settings.shape;
        try pairs.appendSlice(allocator, shape.parameters);
        try pairs.append(allocator, .{ .key = "log", .value = @tagName(shape.log) });
        try pairs.append(allocator, .{ .key = "offset", .value = poll.offset });
        if (poll.handle orelse run.hints.replacement) |handle| try pairs.append(allocator, .{ .key = "handle", .value = handle });
        if (run.hints.expired) |expired| try pairs.append(allocator, .{ .key = "expired_handle", .value = expired });
        if (run.hints.buster) |buster| try pairs.append(allocator, .{ .key = "cache-buster", .value = buster });
        if (poll.phase == .live) {
            try pairs.append(allocator, .{ .key = "live", .value = "true" });
            try pairs.append(allocator, .{ .key = "cursor", .value = poll.cursor orelse "" });
        }
        if (poll.event_stream) {
            try pairs.append(allocator, .{ .key = "experimental_live_sse", .value = "true" });
            try pairs.append(allocator, .{ .key = "live_sse", .value = "true" });
        }
        const url = query.url(allocator, shape.origin, pairs.items) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.RequestFailed,
        };
        defer subset.wipeUrl(allocator, url);
        try run.checkRequest();
        const transport = owner.services.transport;
        const clock = owner.services.clock;
        run.sse_started_ms = if (poll.event_stream) clock.now(clock.context, io) else null;
        const response = try transport.send(transport.context, allocator, io, .{
            .url = .{ .bytes = url },
            .authorization = owner.settings.authorization,
            .request_id = run.request_id,
            .accept = if (poll.event_stream) .event_stream else .unspecified,
        });
        run.http_bodyless = response.status == 204;
        run.replacement = null;
        if (response.status == 409) {
            if (http.header(response.headers, "electric-handle")) |handle| {
                if (handle.len > 0 and handle.len <= 4096 and http.validText(handle)) {
                    run.replacement = run.memory.dupe(u8, handle) catch |err| {
                        http.finish(response.body, io, .canceled);
                        return err;
                    };
                }
            }
        }
        return response;
    }

    fn checkRequest(run: *Run) Io.Cancelable!void {
        try run.owner.io.checkCancel();
        if (run.owner.stale(run.epoch)) {
            run.retired = true;
            return error.Canceled;
        }
    }

    fn load(context: ?*anyopaque, allocator: Allocator, io: Io) client.Error!client.Snapshot {
        const run: *Run = @ptrCast(@alignCast(context.?));
        if (!run.loaded) {
            run.loaded = true;
            return run.initial;
        }
        if (run.owner.stale(run.epoch)) return error.SyncFailed;
        try io.checkCancel();
        return run.owner.frontier(allocator) catch |err| return run.refuse(err);
    }

    fn commit(context: ?*anyopaque, io: Io, revision: u64, update: client.Update) client.Error!bool {
        const run: *Run = @ptrCast(@alignCast(context.?));
        const owner = run.owner;
        try owner.gate.lock(io);
        defer owner.gate.unlock(io);
        if (owner.closed or owner.epoch != run.epoch) return false;
        const store = owner.services.store;
        switch (update) {
            .reset => {
                const expired = if (run.initial.position) |pos| pos.handle else run.hints.expired;
                const recovery = try Recovery.init(owner, revision + 1, run.replacement, expired);
                var adopted = false;
                defer if (!adopted) http.release(recovery.arena);
                if (!(store.commit(io, revision, .reset) catch |err| return run.refuse(err))) return false;
                owner.clearRecovery();
                owner.sse_blocked = false;
                owner.sse_shorts = 0;
                owner.recovery = recovery;
                adopted = true;
                owner.ready_revision = null;
                owner.recent.clear();
                owner.changed.broadcast(io);
                run.committed = .{ .outcome = .reset, .revision = revision + 1 };
            },
            .apply => |incoming| {
                var receipt = incoming;
                if (run.hints.expired) |expired| {
                    if (http.equal(expired, receipt.position.handle)) return run.refuse(error.ShapeChanged);
                }
                if (run.initial.position) |prior| {
                    if (!http.equal(prior.handle, receipt.position.handle)) return run.refuse(error.ShapeChanged);
                    if (receipt.position.cursor == null) receipt.position.cursor = prior.cursor;
                }
                const outcome: Outcome = if (store.limits.progressive != null)
                    switch (store.advanceObserved(io, revision, receipt, &run.receipt) catch |err| return run.refuse(err)) {
                        .installed => |info| .{ .installed = info },
                        .staged => |info| .{ .staged = info },
                        .stale => return false,
                    }
                else blk: {
                    if (!(store.commitObserved(io, revision, .{ .apply = receipt }, &run.receipt) catch |err| return run.refuse(err))) return false;
                    break :blk .{ .installed = receipt.info };
                };
                owner.clearRecovery();
                if (run.http_bodyless) owner.sse_blocked = true;
                if (outcome == .installed) {
                    if (outcome.installed.up_to_date or run.live) owner.ready_revision = revision + 1;
                    owner.recent.take(&run.receipt);
                    owner.changed.broadcast(io);
                }
                run.committed = .{ .outcome = outcome, .revision = revision + 1 };
            },
        }
        return true;
    }

    fn refuse(run: *Run, err: Error) client.Error {
        run.failure = err;
        return switch (err) {
            error.Canceled => error.Canceled,
            error.OutOfMemory => error.OutOfMemory,
            else => error.SyncFailed,
        };
    }
};
