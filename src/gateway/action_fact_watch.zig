//! Run-scoped transcript snapshots and change frames over Control Watch.
const std = @import("std");
const model = @import("model.zig");
const facts = @import("action_fact_events.zig");
const producer = @import("../journal/action_fact_projection.zig");
const encoding = @import("action_fact_events_key.zig");
const rows = @import("action_fact_watch_rows.zig");
const watch = @import("../control/watch.zig");
const protocol = @import("../control/protocol.zig");
const subscription = @import("../rpc/subscription.zig");
const canonical = @import("../canonical.zig");
const json = @import("../rpc/json.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
const Fault = model.GatewayError;
pub const http = @import("action_fact_watch_http.zig");
pub const testing = @import("action_fact_watch_conformance.zig");
pub const max_events = 10_000;
pub const max_event_bytes = 16 * 1024;
pub const max_projection_bytes = 4 * 1024 * 1024;
pub const Error = Allocator.Error || Io.Cancelable || error{
    InvalidPayload,
    ResourceLimit,
    RunNotFound,
    RunUnavailable,
};

pub const Service = struct {
    source: watch.Service,

    pub fn open(
        service: Service,
        allocator: Allocator,
        access: protocol.Access,
        request: subscription.ReadRequest,
        follow: bool,
    ) Error!Session {
        if (follow) try request.validate() else try request.validateSnapshot();
        if (request.selector.projection != .transcript) return error.RunUnavailable;
        const run = request.selector.run_id orelse return error.InvalidPayload;
        try service.requireRun(allocator, access, run);

        var result: Session = .{
            .allocator = allocator,
            .arena = .init(allocator),
            .selector = undefined,
        };
        errdefer result.deinit();
        result.selector = .{ .projection = .transcript, .run_id = try result.arena.allocator().dupe(u8, run) };
        const requested: ?facts.Position = if (request.after) |after|
            .{ .sequence = @intCast(after.position.value), .offset = @intCast(after.position.offset) }
        else
            null;
        var stream = try openStream(service.source, allocator, access, .{ .run_id = run, .follow = false });
        defer stream.deinit();
        var position: ?facts.Position = null;
        while (true) {
            switch (try stream.next(.none)) {
                .done => break,
                .timeout => return error.RunUnavailable,
                .fail => |fault| return watchFailure(fault),
                .event => |event| {
                    const next = try advance(position, event);
                    if (requested) |checkpoint| if (next.order(checkpoint) == .gt) break;
                    try result.retain(event);
                    position = next;
                    if (requested) |checkpoint| if (next.order(checkpoint) == .eq) break;
                },
            }
        }
        result.position = position;
        if (!follow) return result;

        if (requested) |checkpoint| if (position == null or position.?.order(checkpoint) != .eq) {
            if (checkpoint.sequence != 0 or checkpoint.offset != 0) return error.InvalidPayload;
        };
        if (position) |checkpoint| {
            result.follower = facts.Follower.initAfter(allocator, result.events.items, checkpoint) catch |err| return foldError(err);
        }
        result.turns = (try result.snapshot()).turnsAndDeinit();
        result.watch_stream = try openStream(service.source, allocator, access, .{
            .run_id = run,
            .follow = true,
            .after_sequence = if (position != null and position.?.sequence != 0) @as(u64, position.?.sequence) - 1 else null,
        });
        return result;
    }

    fn requireRun(service: Service, allocator: Allocator, access: protocol.Access, run: []const u8) Error!void {
        const units = json.utf16Length(run) orelse 0;
        if (units == 0 or units > 1024 or std.mem.indexOfScalar(u8, run, 0) != null) return error.InvalidPayload;
        if (!access.sees_all_runs and std.mem.startsWith(u8, run, "plan:")) return error.RunNotFound;
        const actor = access.principal.actor;
        const owner: ?protocol.Launcher = if (access.sees_all_runs) null else .{ .id = actor.id, .kind = actor.kind };
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const catalog = service.source.catalog;
        const maybe = catalog.find(catalog.context, arena.allocator(), service.source.source.io, run, owner) catch |err| switch (err) {
            error.PersistenceFailed => return error.RunUnavailable,
            else => |host| return host,
        };
        const found = maybe orelse return error.RunNotFound;
        if (!std.mem.eql(u8, found.key.runId, run)) return error.RunNotFound;
        if (owner) |rule| if (!rule.admits(found.launched_by)) return error.RunNotFound;
    }
};

pub const Snapshot = struct {
    arena: std.heap.ArenaAllocator,
    cursor: subscription.Cursor,
    items: []const Json,
    turns: u53,

    pub fn deinit(snapshot: *Snapshot) void {
        snapshot.arena.deinit();
        snapshot.* = undefined;
    }

    fn turnsAndDeinit(snapshot: Snapshot) u53 {
        var copy = snapshot;
        defer copy.deinit();
        return copy.turns;
    }

    pub fn value(snapshot: Snapshot, arena: Allocator) Error!Json {
        return record(arena, .{
            .selector = snapshot.cursor.selector,
            .cursor = snapshot.cursor,
            .rows = snapshot.items,
        });
    }
};

pub const Change = union(enum) {
    reset: Snapshot,
    delta: Delta,
    timeout,
    done,

    pub fn deinit(change: *Change) void {
        switch (change.*) {
            .reset => |*value| value.deinit(),
            .delta => |*value| value.arena.deinit(),
            .timeout, .done => {},
        }
        change.* = undefined;
    }
};

pub const Delta = struct {
    arena: std.heap.ArenaAllocator,
    frame: subscription.Frame,
};

pub const Session = struct {
    allocator: Allocator,
    arena: std.heap.ArenaAllocator,
    selector: subscription.Selector,
    events: std.ArrayList(facts.Event) = .empty,
    encoded_bytes: usize = 0,
    position: ?facts.Position = null,
    turns: u53 = 0,
    follower: ?facts.Follower = null,
    watch_stream: ?watch.Stream = null,

    pub fn deinit(session: *Session) void {
        session.closeFollow();
        session.arena.deinit();
        session.* = undefined;
    }

    fn closeFollow(session: *Session) void {
        if (session.watch_stream) |*stream| stream.deinit();
        session.watch_stream = null;
        if (session.follower) |*follower| follower.deinit();
        session.follower = null;
    }

    fn cursor(session: Session) subscription.Cursor {
        const position = session.position orelse facts.Position{ .sequence = 0 };
        return .{ .selector = session.selector, .position = .{ .value = position.sequence, .offset = position.offset } };
    }

    pub fn snapshot(session: *const Session) Error!Snapshot {
        var unique = facts.uniqueCallEvents(session.allocator, session.events.items) catch |err| return foldError(err);
        defer unique.deinit();
        var arena: std.heap.ArenaAllocator = .init(session.allocator);
        errdefer arena.deinit();
        const scratch = arena.allocator();
        var output: std.ArrayList(Json) = .empty;
        var turns: u53 = 0;
        for (unique.events) |event| {
            const row = (rows.append(scratch, event, &turns) catch |err| return foldError(err)) orelse continue;
            try output.append(scratch, try record(scratch, row));
        }
        var detached = session.cursor();
        detached.selector.run_id = try scratch.dupe(u8, session.selector.run_id.?);
        try checkSize(scratch, .{ .selector = detached.selector, .cursor = detached, .rows = output.items }, max_projection_bytes);
        return .{ .arena = arena, .cursor = detached, .items = output.items, .turns = turns };
    }

    /// Each change owns its frame data through the consumer's write.
    /// A canceled or failed read ends the local follower. A fresh request may
    /// resume from its last successfully delivered cursor.
    pub fn next(session: *Session, timeout: Io.Timeout) Error!Change {
        const change = session.readNext(timeout) catch |err| {
            session.closeFollow();
            return err;
        };
        if (change == .done) session.closeFollow();
        return change;
    }

    fn readNext(session: *Session, timeout: Io.Timeout) Error!Change {
        const stream = if (session.watch_stream) |*active| active else return .done;
        const follower = if (session.follower) |*active| active else init: {
            session.follower = .init(session.allocator);
            break :init &session.follower.?;
        };
        const deadline = timeout.toDeadline(stream.source.io);
        while (true) {
            const event = switch (try stream.next(deadline)) {
                .event => |value| value,
                .timeout => return .timeout,
                .done => return .done,
                .fail => |fault| return watchFailure(fault),
            };
            var transient: std.heap.ArenaAllocator = .init(session.allocator);
            defer transient.deinit();
            const incoming = try observation(transient.allocator(), event);
            var step = follower.push(incoming) catch |err| return foldError(err);
            defer step.deinit();
            const verdict = step.verdict orelse continue;
            try session.retainObservation(incoming);
            session.position = step.position;
            if (verdict == .rewrite) {
                const replacement = try session.snapshot();
                session.turns = replacement.turns;
                return .{ .reset = replacement };
            }
            var arena: std.heap.ArenaAllocator = .init(session.allocator);
            errdefer arena.deinit();
            const scratch = arena.allocator();
            const row = if (verdict == .keep) rows.append(scratch, verdict.keep.value, &session.turns) catch |err| return foldError(err) else null;
            const values = if (row) |item| try scratch.dupe(Json, &.{try record(scratch, item)}) else &.{};
            var owned_cursor = session.cursor();
            owned_cursor.selector.run_id = try scratch.dupe(u8, session.selector.run_id.?);
            const frame: subscription.Frame = .{ .delta = .{ .cursor = owned_cursor, .values = values } };
            try checkSize(scratch, frame, max_projection_bytes);
            return .{ .delta = .{ .arena = arena, .frame = frame } };
        }
    }

    fn retain(session: *Session, event: watch.Event) Error!void {
        var transient: std.heap.ArenaAllocator = .init(session.allocator);
        defer transient.deinit();
        try session.retainObservation(try observation(transient.allocator(), event));
    }

    fn retainObservation(session: *Session, event: facts.Event) Error!void {
        if (session.events.items.len == max_events) return error.ResourceLimit;
        const arena = session.arena.allocator();
        const size = try sizeOf(session.allocator, event);
        // Typed native results retain their entire envelope. They still share
        // the projection window and the source journal's admission budget.
        if (size > max_projection_bytes - session.encoded_bytes or
            (size > max_event_bytes and !std.mem.eql(u8, event.kind.?, producer.bridge_event))) return error.ResourceLimit;
        const payload = encoding.copy(arena, event.payload) catch |err| return foldError(err);
        const kind = try arena.dupe(u8, event.kind.?);
        try session.events.append(arena, .{
            .kind = kind,
            .run_id = session.selector.run_id,
            .sequence = event.sequence,
            .occurred_at_ms = event.occurred_at_ms,
            .payload = payload,
        });
        session.encoded_bytes += size;
    }
};

fn observation(arena: Allocator, event: watch.Event) Error!facts.Event {
    if (event.sequence > std.math.maxInt(u53) or event.occurredAt > std.math.maxInt(u53)) return error.RunUnavailable;
    const payload: Json = switch (event.payload) {
        .raw => |raw| raw,
        .lineage => |lineage| try record(arena, lineage),
        .delivery => .null,
    };
    const relevant = rows.reported(event.kind) or std.mem.eql(u8, event.kind, producer.bridge_event);
    return .{
        .kind = if (relevant) event.kind else "",
        .run_id = event.runId,
        .sequence = @intCast(event.sequence),
        .occurred_at_ms = @floatFromInt(event.occurredAt),
        .payload = if (relevant) payload else .null,
    };
}

fn nextPosition(previous: ?facts.Position, sequence: u53) Error!facts.Position {
    const last = previous orelse return .{ .sequence = sequence };
    if (sequence < last.sequence) return error.RunUnavailable;
    if (sequence > last.sequence) return .{ .sequence = sequence };
    if (last.offset == std.math.maxInt(u53)) return error.ResourceLimit;
    return .{ .sequence = sequence, .offset = last.offset + 1 };
}

fn advance(previous: ?facts.Position, event: watch.Event) Error!facts.Position {
    if (event.sequence > std.math.maxInt(u53)) return error.RunUnavailable;
    return nextPosition(previous, @intCast(event.sequence));
}

fn openStream(service: watch.Service, allocator: Allocator, access: protocol.Access, filter: watch.Filter) Error!watch.Stream {
    return switch (try service.open(allocator, access, filter)) {
        .stream => |stream| stream,
        .fail => |fault| watchFailure(fault),
    };
}

fn watchFailure(fault: watch.Fault) Error {
    return switch (fault) {
        .InvalidInput => error.InvalidPayload,
        .RunNotFound => error.RunNotFound,
        else => error.RunUnavailable,
    };
}

fn foldError(err: anyerror) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.IncompleteCheckpoint => error.InvalidPayload,
        error.OffsetOverflow => error.ResourceLimit,
        else => error.RunUnavailable,
    };
}

pub fn failure(err: Error) Fault {
    return switch (err) {
        error.InvalidPayload => .{ .code = .malformed_request, .message = "The transcript selector or cursor is invalid" },
        error.ResourceLimit => .{ .code = .resource_limit, .message = "The transcript exceeded its read or response limit" },
        error.RunNotFound => .{ .code = .run_not_found, .message = "The selected run was not found" },
        else => .{ .code = .run_unavailable, .message = "The transcript is unavailable" },
    };
}

fn sizeOf(allocator: Allocator, event: facts.Event) Error!usize {
    var counter: Io.Writer.Discarding = .init(&.{});
    canonical.write(allocator, &counter.writer, event.payload) catch |err| return foldError(err);
    return counter.fullCount() + event.kind.?.len + event.run_id.?.len + 80;
}

fn checkSize(arena: Allocator, value: anytype, maximum: usize) Error!void {
    const bytes = std.json.Stringify.valueAlloc(arena, value, .{ .emit_null_optional_fields = false }) catch return error.OutOfMemory;
    defer arena.free(bytes);
    if (bytes.len > maximum) return error.ResourceLimit;
}

pub fn record(arena: Allocator, value: anytype) Error!Json {
    return protocol.objectFrom(arena, value) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => error.RunUnavailable,
    };
}
