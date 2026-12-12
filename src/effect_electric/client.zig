//! Retry whole shape turns and commit decoded changes with their resume cursor.
const std = @import("std");
const http = @import("http.zig");
const retry = @import("retry.zig");
const batch = @import("batch.zig");
const sse = @import("sse.zig");

const Allocator = http.Allocator;
const Text = http.Text;
pub const Error = Allocator.Error || std.Io.Cancelable || error{ SyncFailed, InvalidConfiguration };
pub const sync_failed_tag = "SyncFailed";
pub const await_timeout_tag = "AwaitTimeout";
pub const resume_key = "electric:resume";

pub const Position = struct { handle: Text, offset: Text, cursor: ?Text = null };

pub const Snapshot = struct {
    revision: u64,
    position: ?Position = null,
};

pub const Phase = enum { first, catch_up, live };
pub const Poll = struct {
    phase: Phase,
    offset: Text,
    handle: ?Text = null,
    cursor: ?Text = null,
    priority: enum { normal, low },
    event_stream: bool = false,
    cache: enum { no_store } = .no_store,
};

pub const Source = struct {
    context: ?*anyopaque,
    request: *const fn (?*anyopaque, Allocator, std.Io, Poll) http.Error!http.Response,
};

pub const Update = union(enum) {
    apply: struct {
        position: Position,
        messages: []const batch.Json,
        info: batch.Info,
        first: bool,
    },
    reset,
};

pub const Store = struct {
    context: ?*anyopaque,
    /// Position strings are snapshots owned by the supplied allocator.
    load: *const fn (?*anyopaque, Allocator, std.Io) Error!Snapshot,
    /// Installs the whole batch and its cursor, or clears both on reset.
    /// Compare revision in the same durable transaction. A stale write returns
    /// false without running any of its changes.
    commit: *const fn (?*anyopaque, std.Io, u64, Update) Error!bool,
};

pub const Stop = struct {
    reason: enum { request_failed, status, unreadable, body_too_large },
    status: ?u16 = null,
};

pub const Event = union(enum) {
    sent: Phase,
    succeeded: Phase,
    failed: retry.RequestFailed,
    stream_end: sse.End,
    stopped: Stop,
    applied: batch.Info,
    reset,
};

pub const Observer = struct {
    context: ?*anyopaque,
    publish: *const fn (?*anyopaque, Event) void,
};

pub const Outcome = union(enum) { applied: batch.Info, reset, superseded, quiet_stream, stopped: Stop };

pub const Driver = struct {
    io: std.Io,
    transport: Source,
    store: Store,
    clock: retry.Clock = .standard,
    policy: retry.Policy = .{},
    observer: ?Observer = null,
    body_limit: usize = batch.default_body_bytes,
    initial_offset: Text = "-1",
    live_sse: ?sse.Limits = null,
    /// Direct Electric 1.5 emits a synthetic must-refetch on a complete 409.
    conflict: enum { control_body, status } = .control_body,

    pub fn turn(driver: Driver, allocator: Allocator, live: bool) Error!Outcome {
        if (driver.body_limit == 0 or !validCursor(driver.initial_offset)) return error.InvalidConfiguration;
        if (driver.live_sse) |limits| if (!limits.valid()) return error.InvalidConfiguration;
        var state_arena = std.heap.ArenaAllocator.init(allocator);
        defer state_arena.deinit();
        const current = try driver.store.load(driver.store.context, state_arena.allocator(), driver.io);
        if (current.position) |position| {
            if (!validCursor(position.handle) or !validCursor(position.offset) or
                (position.cursor != null and !validCursor(position.cursor.?))) return error.SyncFailed;
        }
        const request: Poll = if (current.position) |position| .{
            .phase = if (live) .live else .catch_up,
            .offset = position.offset,
            .handle = position.handle,
            .cursor = if (live) position.cursor else null,
            .priority = if (live) .low else .normal,
            .event_stream = live and driver.live_sse != null and sse.Offset.parse(position.offset) != null,
        } else .{ .phase = .first, .offset = driver.initial_offset, .priority = .normal };
        var failures: usize = 0;

        while (true) {
            try driver.io.checkCancel();
            var arena = std.heap.ArenaAllocator.init(allocator);
            defer arena.deinit();
            const work = arena.allocator();
            if (failures > 0) {
                const latest = try driver.store.load(driver.store.context, work, driver.io);
                if (latest.revision != current.revision) return .superseded;
            }
            switch (try driver.attempt(work, current, request)) {
                .retry => |failure| {
                    driver.emit(.{ .failed = failure });
                    const fraction = driver.clock.random(driver.clock.context, driver.io);
                    const delay = driver.policy.delay(failures, fraction, failure) orelse
                        return driver.stop(.{ .reason = .request_failed, .status = failure.status });
                    failures +|= 1;
                    try driver.clock.sleep(driver.clock.context, driver.io, delay);
                },
                .done => |result| return result,
            }
        }
    }

    pub fn evict(driver: Driver, allocator: Allocator) Error!bool {
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();
        const current = try driver.store.load(driver.store.context, arena.allocator(), driver.io);
        const committed = try driver.store.commit(driver.store.context, driver.io, current.revision, .reset);
        if (committed) driver.emit(.reset);
        return committed;
    }

    const Attempt = union(enum) { retry: retry.RequestFailed, done: Outcome };

    fn attempt(driver: Driver, allocator: Allocator, current: Snapshot, request: Poll) Error!Attempt {
        const io = driver.io;
        driver.emit(.{ .sent = request.phase });
        const response = driver.transport.request(driver.transport.context, allocator, io, request) catch |failure|
            switch (failure) {
                error.Canceled => return error.Canceled,
                error.OutOfMemory => return error.OutOfMemory,
                else => return .{ .retry = .{} },
            };
        if (retry.retryableStatus(response.status)) {
            const hint = retry.retryAfter(http.header(response.headers, "retry-after"), driver.clock.now(driver.clock.context, io));
            http.finish(response.body, io, .canceled);
            return .{ .retry = .{ .status = response.status, .retry_after_ms = hint } };
        }
        const resetting = response.status == 409;
        if (!resetting and (response.status < 200 or response.status >= 300)) {
            http.finish(response.body, io, .canceled);
            return .{ .done = driver.stop(.{ .status = response.status, .reason = .status }) };
        }

        const position = if (resetting) null else ownPosition(allocator, response, request.phase) catch {
            http.finish(response.body, io, .canceled);
            return error.OutOfMemory;
        };
        if (!resetting and position == null) {
            http.finish(response.body, io, .canceled);
            return .{ .done = driver.stop(.{ .status = response.status, .reason = .unreadable }) };
        }
        if (response.status == 204) {
            http.finish(response.body, io, if (response.body == null) .complete else .canceled);
            if (response.body != null) return .{ .done = driver.stop(.{ .status = 204, .reason = .unreadable }) };
            driver.emit(.{ .succeeded = request.phase });
            return .{ .done = try driver.apply(current, position.?, &.{}, .{ .up_to_date = true }) };
        }
        if (request.event_stream and !resetting) {
            return .{ .done = try driver.consumeStream(allocator, current, position.?, response) };
        }
        const bytes = http.collect(allocator, io, response.body, driver.body_limit) catch |failure| switch (failure) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Canceled => return error.Canceled,
            error.BodyTooLarge => return .{ .done = driver.stop(.{ .status = response.status, .reason = .body_too_large }) },
            else => return .{ .retry = .{} },
        };
        if (resetting and driver.conflict == .status) return .{ .done = try driver.reset(current) };
        var data = batch.parse(allocator, bytes, driver.body_limit) catch |failure| switch (failure) {
            error.OutOfMemory => return error.OutOfMemory,
            error.BodyTooLarge => return .{ .done = driver.stop(.{ .status = response.status, .reason = .body_too_large }) },
            error.Unreadable => return .{ .done = driver.stop(.{ .status = response.status, .reason = .unreadable }) },
        };
        defer data.deinit();
        if (!resetting) driver.emit(.{ .succeeded = request.phase });
        if (data.info.must_refetch) return .{ .done = try driver.reset(current) };
        if (resetting) return .{ .done = driver.stop(.{ .status = response.status, .reason = .unreadable }) };
        return .{ .done = try driver.apply(current, position.?, data.messages(), data.info) };
    }

    fn consumeStream(driver: Driver, allocator: Allocator, base: Snapshot, head: Position, response: http.Response) Error!Outcome {
        const io = driver.io;
        var completion: http.Finish = .canceled;
        defer http.finish(response.body, io, completion);
        const mime = uniqueHeader(response.headers, "content-type") orelse "";
        const body = response.body orelse return driver.endStream(.invalid_media, .quiet_stream);
        if (response.status != 200 or !sse.eventStream(mime)) return driver.endStream(.invalid_media, .quiet_stream);
        for ([_]Text{ "electric-handle", "electric-offset", "electric-cursor" }) |name| {
            if (uniqueHeader(response.headers, name) == null) return driver.endStream(.unreadable, .quiet_stream);
        }
        const options = driver.live_sse orelse return error.InvalidConfiguration;
        var reader: sse.Reader = .{
            .allocator = allocator,
            .io = io,
            .body = body,
            .remaining = driver.body_limit,
            .event_limit = @min(driver.body_limit, options.event_bytes),
            .batch_limit = driver.body_limit,
        };
        defer reader.deinit();

        var current = base;
        const original = base.position orelse return error.SyncFailed;
        // The previously committed frontier owns the starting offset. The
        // response metadata cannot advance it before an admitted frame.
        if (!http.equal(original.handle, head.handle)) return driver.endStream(.unreadable, .quiet_stream);
        var frontier = sse.Offset.parse(original.offset) orelse return error.SyncFailed;
        var outcome: Outcome = .quiet_stream;
        for (0..options.batches) |_| {
            var arena: std.heap.ArenaAllocator = .init(allocator);
            defer arena.deinit();
            const memory = arena.allocator();
            const result = reader.next(memory) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                error.OutOfMemory => return error.OutOfMemory,
                error.StreamLimit => return driver.endStream(if (outcome == .quiet_stream) .unreadable else .bounded, outcome),
                error.BodyFailed, error.RequestFailed, error.RequestDenied => return driver.endStream(.disconnected, outcome),
                error.Unreadable, error.BodyTooLarge => return driver.endStream(.unreadable, outcome),
            };
            var data = result orelse {
                completion = .complete;
                return driver.endStream(.eof, outcome);
            };
            defer data.deinit();
            const info = data.batch.info;
            if (info.must_refetch) return driver.reset(current);
            const lsn = data.lsn orelse return driver.endStream(.unreadable, outcome);
            if (lsn < frontier.lsn or (lsn == frontier.lsn and (frontier.part != 0 or info.changes != 0)))
                return driver.endStream(.unreadable, outcome);
            const offset = try std.fmt.allocPrint(memory, "{d}_0", .{lsn});
            driver.emit(.{ .succeeded = .live });
            outcome = try driver.apply(current, .{ .handle = head.handle, .cursor = head.cursor, .offset = offset }, data.batch.messages(), info);
            if (outcome == .superseded) return outcome;
            current.revision += 1;
            frontier = .{ .lsn = lsn, .part = 0 };
        }
        return driver.endStream(.bounded, outcome);
    }

    fn endStream(driver: Driver, reason: sse.End, outcome: Outcome) Outcome {
        driver.emit(.{ .stream_end = reason });
        return outcome;
    }

    fn reset(driver: Driver, current: Snapshot) Error!Outcome {
        const stored = try driver.store.commit(driver.store.context, driver.io, current.revision, .reset);
        if (stored) driver.emit(.reset);
        return if (stored) .reset else .superseded;
    }

    fn apply(driver: Driver, snapshot: Snapshot, position: Position, messages: []const batch.Json, info: batch.Info) Error!Outcome {
        const stored = try driver.store.commit(driver.store.context, driver.io, snapshot.revision, .{ .apply = .{
            .position = position,
            .messages = messages,
            .info = info,
            .first = snapshot.position == null,
        } });
        if (!stored) return .superseded;
        driver.emit(.{ .applied = info });
        return .{ .applied = info };
    }

    fn emit(driver: Driver, event: Event) void {
        if (driver.observer) |observer| observer.publish(observer.context, event);
    }

    fn stop(driver: Driver, refusal: Stop) Outcome {
        driver.emit(.{ .stopped = refusal });
        return .{ .stopped = refusal };
    }
};

fn uniqueHeader(headers: []const http.Header, name: Text) ?Text {
    var result: ?Text = null;
    for (headers) |field| {
        if (!std.ascii.eqlIgnoreCase(field.name, name)) continue;
        if (result != null) return null;
        result = field.value;
    }
    return result;
}

fn validCursor(value: Text) bool {
    return value.len > 0 and value.len <= 4096 and http.validText(value);
}

fn ownPosition(allocator: Allocator, response: http.Response, phase: Phase) Allocator.Error!?Position {
    const handle = http.header(response.headers, "electric-handle") orelse return null;
    const offset = http.header(response.headers, "electric-offset") orelse return null;
    if (!validCursor(handle) or !validCursor(offset)) return null;
    const cursor = http.header(response.headers, "electric-cursor");
    if (cursor) |value| if (!validCursor(value)) return null;
    if (phase == .live) {
        if (cursor == null) return null;
    } else if (http.header(response.headers, "electric-schema") == null) return null;
    return .{
        .handle = try allocator.dupe(u8, handle),
        .offset = try allocator.dupe(u8, offset),
        .cursor = if (cursor) |value| try allocator.dupe(u8, value) else null,
    };
}
