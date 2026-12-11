//! An authority-scoped, resumable Control Watch over the injected journal.
const std = @import("std");
const protocol = @import("protocol.zig");
const read = @import("read.zig");
const projection = @import("watch_projection.zig");
const global = @import("watch_global.zig");
const journal = @import("../journal.zig");
const wire = @import("../rpc/wire.zig");
const json = @import("../rpc/json.zig");

pub const Cursor = projection.Cursor;
pub const Event = projection.Event;
pub const HostError = std.Io.Cancelable || std.mem.Allocator.Error;
pub const default_page_size = 128;
pub const PlanInventory = global.PlanInventory;
pub const PlanPage = global.PlanPage;
pub const PlanQuery = global.PlanQuery;

pub const Filter = struct {
    run_id: ?[]const u8 = null,
    after_sequence: ?journal.Seq = null,
    after_cursor: ?Cursor = null,
    follow: bool = true,

    pub fn decode(value: wire.Json) error{InvalidPayload}!Filter {
        const object = try json.object(value);
        const follow = object.get("follow") orelse wire.Json{ .bool = true };
        if (follow != .bool) return error.InvalidPayload;
        var filter: Filter = .{ .run_id = try json.optional(object, "runId"), .follow = follow.bool };
        if (object.get("afterSequence")) |seq| filter.after_sequence = try cursorPart(seq);
        if (object.get("afterCursor")) |input| {
            const cursor = try json.object(input);
            filter.after_cursor = .{ .sequence = try cursorPart(try json.require(cursor, "sequence")) };
            if (cursor.get("offset")) |offset| filter.after_cursor.?.offset = try cursorPart(offset);
        }
        if (filter.validateCursor() != null) return error.InvalidPayload;
        return filter;
    }

    fn validateCursor(filter: Filter) ?[]const u8 {
        if (filter.after_sequence) |seq| {
            if (seq > journal.max_sequence) return "afterSequence: must be a nonnegative safe journal integer";
            if (filter.run_id == null) return "afterSequence: a watch cursor resumes one run, so it requires runId";
        }
        if (filter.after_cursor) |cursor| {
            if (filter.run_id == null) return "afterCursor: a watch cursor resumes one run, so it requires runId";
            if (filter.after_sequence != null) return "afterCursor: cannot be combined with afterSequence";
            if (!cursor.valid()) return "afterCursor: sequence and offset must be nonnegative safe journal integers";
        }
        return null;
    }

    fn sourceAfter(filter: Filter) ?journal.Seq {
        const cursor = filter.after_cursor orelse return filter.after_sequence;
        if (cursor.offset == null) return cursor.sequence;
        return if (cursor.sequence == 0) null else cursor.sequence - 1;
    }
};

fn cursorPart(value: wire.Json) error{InvalidPayload}!u64 {
    const field = try json.integer(value);
    if (field < 0 or field > journal.max_sequence) return error.InvalidPayload;
    return @intCast(field);
}

pub const Fault = union(enum) {
    InvalidInput: []const u8,
    RunNotFound: []const u8,
    Unavailable: []const u8,
    PersistenceError: ?journal.JournalErrorCode,

    pub fn encode(fault: Fault, arena: std.mem.Allocator) !wire.Json {
        return switch (fault) {
            .InvalidInput => |issue| protocol.objectFrom(arena, .{ ._tag = "/control/InvalidInput", .code = "invalid_input", .issue = issue }),
            .RunNotFound => |id| protocol.objectFrom(arena, .{ ._tag = "/control/RunNotFound", .code = "run_not_found", .runId = id }),
            .Unavailable => |feature| protocol.objectFrom(arena, .{
                ._tag = "/control/Unavailable",
                .code = "unavailable",
                .feature = feature,
                .ticket = "control-runtime-engine-integration",
            }),
            .PersistenceError => |reason| protocol.objectFrom(arena, .{
                ._tag = "/control/PersistenceError",
                .code = "persistence_failed",
                .operation = "watch",
                .message = if (reason) |code|
                    try std.fmt.allocPrint(arena, "Reading the control journal failed ({s})", .{@tagName(code)})
                else
                    "the watch lost journal entries and ended",
            }),
        };
    }
};

pub const Service = struct {
    source: journal.Journal,
    catalog: read.Catalog,
    page_size: usize = default_page_size,
    plans: ?PlanInventory = null,
    global_interval_ms: u64 = 1000,

    pub const Open = union(enum) { stream: Stream, fail: Fault };

    pub fn open(service: Service, allocator: std.mem.Allocator, access: protocol.Access, filter: Filter) HostError!Open {
        if (filter.validateCursor()) |issue| return .{ .fail = .{ .InvalidInput = issue } };
        if (service.page_size == 0 or service.page_size > journal.max_entries_limit)
            return .{ .fail = .{ .Unavailable = "watch" } };
        const id = filter.run_id orelse {
            if (service.global_interval_ms == 0 or service.global_interval_ms > protocol.max_safe_integer)
                return .{ .fail = .{ .Unavailable = "global watch interval" } };
            const label = try allocator.alloc(u8, 0);
            errdefer allocator.free(label);
            return .{ .stream = .{
                .source = service.source,
                .allocator = allocator,
                .run_id = label,
                .sees_all_runs = access.sees_all_runs,
                .state = .{ .global = try global.Stream.init(allocator, service, access, filter.follow) },
                .limit = service.page_size,
                .after = null,
                .checkpoint = null,
            } };
        };
        if (!access.sees_all_runs) {
            if (std.mem.startsWith(u8, id, "plan:")) return .{ .fail = .{ .RunNotFound = id } };
            const actor = access.principal.actor;
            const scope: protocol.Launcher = .{ .id = actor.id, .kind = actor.kind };
            var scratch: std.heap.ArenaAllocator = .init(allocator);
            defer scratch.deinit();
            const maybe = service.catalog.find(service.catalog.context, scratch.allocator(), service.source.io, id, scope) catch |err| switch (err) {
                error.PersistenceFailed => return .{ .fail = .{ .PersistenceError = null } },
                else => |host| return host,
            };
            const entry = maybe orelse return .{ .fail = .{ .RunNotFound = id } };
            if (!std.mem.eql(u8, entry.key.runId, id) or !scope.admits(entry.launched_by))
                return .{ .fail = .{ .RunNotFound = id } };
        }
        const units = json.utf16Length(id) orelse 0;
        if (units == 0 or units > 1024 or std.mem.indexOfScalar(u8, id, 0) != null)
            return .{ .fail = .{ .InvalidInput = "runId: must be 1 to 1024 well-formed, NUL-free code units" } };
        const owned = try allocator.dupe(u8, id);
        const after = filter.sourceAfter();
        const state: Stream.State = if (filter.follow) follow: {
            const follower = service.source.stream(.{ .run_id = owned, .after_sequence = after, .limit = service.page_size }, null) catch |err| {
                allocator.free(owned);
                return .{ .fail = journalFault(access.sees_all_runs, err) catch |host| return host };
            };
            break :follow .{ .follow = follower };
        } else snapshot: {
            const head = service.source.head(owned) catch |err| {
                allocator.free(owned);
                return .{ .fail = journalFault(access.sees_all_runs, err) catch |host| return host };
            };
            const through = head.max_seq orelse break :snapshot .ended;
            if (after) |start| if (start >= through) break :snapshot .ended;
            break :snapshot .{ .snapshot = through };
        };
        return .{ .stream = .{
            .source = service.source,
            .allocator = allocator,
            .run_id = owned,
            .sees_all_runs = access.sees_all_runs,
            .state = state,
            .limit = service.page_size,
            .after = after,
            .checkpoint = filter.after_cursor,
        } };
    }
};

pub const Step = union(enum) { event: Event, timeout, done, fail: Fault };

pub const Stream = struct {
    source: journal.Journal,
    allocator: std.mem.Allocator,
    run_id: []u8,
    sees_all_runs: bool,
    state: State,
    limit: usize,
    after: ?journal.Seq,
    checkpoint: ?Cursor,
    page: ?journal.EntriesPage = null,
    index: usize = 0,
    active: ?projection.Expansion = null,

    const State = union(enum) { snapshot: journal.Seq, follow: journal.Follower, global: *global.Stream, ended };

    pub fn deinit(stream: *Stream) void {
        stream.close();
        stream.allocator.free(stream.run_id);
        stream.* = undefined;
    }

    /// One consumer owns the stream. Event contents borrow it until `next` or `deinit`.
    pub fn next(stream: *Stream, timeout: std.Io.Timeout) HostError!Step {
        const deadline = timeout.toDeadline(stream.source.io);
        while (true) {
            try stream.source.io.checkCancel();
            if (stream.active) |*expansion| {
                if (expansion.next()) |event| return .{ .event = event };
                expansion.deinit();
                stream.active = null;
            }
            if (stream.page) |*page| {
                if (stream.index < page.entries.len) {
                    const entry = page.entries[stream.index];
                    if (stream.state == .snapshot and entry.seq > stream.state.snapshot) {
                        stream.close();
                        return .done;
                    }
                    if (!std.mem.eql(u8, entry.run_id, stream.run_id) or entry.seq > journal.max_sequence or
                        entry.emitted_at_ms > protocol.max_safe_integer or (stream.after != null and entry.seq <= stream.after.?)) return stream.fail(error.ReadFailed);
                    stream.active = projection.Expansion.init(stream.allocator, entry, stream.checkpoint, stream.source.max_entry_bytes) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => return stream.fail(error.DecodeFailed),
                    };
                    stream.checkpoint = null;
                    stream.after = entry.seq;
                    stream.index += 1;
                    continue;
                }
                const exhausted = stream.state == .snapshot and (!page.has_more or stream.after == stream.state.snapshot);
                page.deinit();
                stream.page = null;
                if (exhausted) stream.state = .ended;
            }
            const page = switch (stream.state) {
                .ended => return .done,
                .global => |all| return all.next(deadline),
                .snapshot => stream.source.entries(stream.allocator, .{
                    .run_id = stream.run_id,
                    .after = stream.after,
                    .limit = stream.limit,
                }) catch |err| return stream.fail(err),
                .follow => |*follower| (follower.next(stream.allocator, deadline, null) catch |err| return stream.fail(err)) orelse return .timeout,
            };
            stream.page = page;
            stream.index = 0;
            if (page.entries.len > stream.limit or (page.entries.len == 0 and (page.has_more or stream.state == .follow)))
                return stream.fail(error.ReadFailed);
        }
    }

    fn fail(stream: *Stream, err: journal.JournalError) HostError!Step {
        const reason = try journalFault(stream.sees_all_runs, err);
        stream.close();
        return .{ .fail = reason };
    }

    fn close(stream: *Stream) void {
        if (stream.active) |*expansion| expansion.deinit();
        stream.active = null;
        if (stream.page) |*page| page.deinit();
        stream.page = null;
        if (stream.state == .follow) stream.state.follow.deinit();
        if (stream.state == .global) stream.state.global.deinit();
        stream.state = .ended;
    }
};

fn journalFault(operator: bool, err: journal.JournalError) HostError!Fault {
    return switch (err) {
        error.OutOfMemory, error.Canceled => |host| host,
        error.JournalClosed => .{ .Unavailable = "watch" },
        else => .{ .PersistenceError = if (operator) journal.errorCode(err) else null },
    };
}

/// Writes one Effect RPC `Chunk`. The transport owns acknowledgement,
/// connection cancellation and flush policy between calls to `next`.
pub fn writeEvent(allocator: std.mem.Allocator, writer: *std.Io.Writer, id: wire.Id, event: Event) !void {
    return writeChunk(allocator, writer, id, event);
}

pub fn writeHeartbeat(allocator: std.mem.Allocator, writer: *std.Io.Writer, id: wire.Id, run_id: ?[]const u8, cursor: ?Cursor, time: u64) !void {
    return writeChunk(allocator, writer, id, .{
        .kind = "control.gateway.heartbeat",
        .runId = run_id,
        .sequence = if (cursor) |checkpoint| checkpoint.sequence else 0,
        .cursor = if (run_id != null) cursor else null,
        .occurredAt = @min(time, protocol.max_safe_integer),
        .payload = @as(wire.Json, .null),
    });
}

fn writeChunk(allocator: std.mem.Allocator, writer: *std.Io.Writer, id: wire.Id, event: anytype) !void {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const value = try protocol.objectFrom(scratch, event);
    try wire.writeServer(scratch, writer, .{ .chunk = .{ .id = id, .values = &.{value} } });
}

pub fn writeExit(allocator: std.mem.Allocator, writer: *std.Io.Writer, id: wire.Id, fault: ?Fault) !void {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    if (fault) |reason| {
        const reasons = [_]wire.Failure{.{ .fail = try reason.encode(scratch) }};
        return wire.writeServer(scratch, writer, .{ .exit = .{ .id = id, .exit = .{ .failure = &reasons } } });
    }
    try wire.writeServer(scratch, writer, .{ .exit = .{ .id = id, .exit = .{ .success = .null } } });
}

test "watch snapshots pin their high water and resume after a promotion member at sequence zero" {
    const Fixture = struct {
        fn find(_: *const anyopaque, _: std.mem.Allocator, _: std.Io, id: []const u8, _: ?protocol.Launcher) read.CatalogError!?read.Entry {
            if (!std.mem.eql(u8, id, "owned")) return null;
            return .{ .key = .{ .source = 0, .sequence = 1, .createdAt = 0, .runId = "owned" }, .launched_by = .{ .id = "reader", .kind = "user" } };
        }
        fn scan(_: *const anyopaque, _: std.mem.Allocator, _: std.Io, _: read.Query) read.CatalogError!read.Page {
            return error.PersistenceFailed;
        }
    };
    const allocator = std.testing.allocator;
    var store = journal.MemoryStore.init(allocator);
    defer store.deinit();
    const source: journal.Journal = .{ .io = std.testing.io, .store = store.store(), .redactor = .structural, .digest = .standard };
    const service: Service = .{ .source = source, .catalog = .{ .context = &store, .find = Fixture.find, .scan = Fixture.scan }, .page_size = 1 };
    const reader: protocol.Access = .{ .principal = .{ .actor = .{ .id = "reader", .kind = "user" }, .stamped_at = 0 } };
    var promotion = try json.parse(allocator, "{\"boundary\":\"turn\",\"ids\":[\"one\",1,\"two\"]}", .{});
    defer promotion.deinit();
    const receipt = try source.emitDurableUnfenced(allocator, .{
        .run_id = "owned",
        .source_id = "fixture",
        .event_type = "flows/notifications/Promoted",
        .payload = promotion.value,
    });
    try std.testing.expectEqual(@as(u64, 0), receipt.accepted.seq);
    var first = (try service.open(allocator, reader, .{ .run_id = "owned", .follow = false })).stream;
    defer first.deinit();
    const raw = (try first.next(.none)).event;
    try std.testing.expectEqualStrings("flows/notifications/Promoted", raw.kind);
    try std.testing.expectEqual(@as(?u64, 0), raw.cursor.offset);
    const delivered = (try first.next(.none)).event;
    try std.testing.expectEqualStrings("one", delivered.payload.delivery.messageId);
    try std.testing.expectEqual(@as(?u64, 1), delivered.cursor.offset);
    var replay = (try service.open(allocator, reader, .{ .run_id = "owned", .follow = false, .after_cursor = delivered.cursor })).stream;
    defer replay.deinit();
    _ = try source.emitDurableUnfenced(allocator, .{ .run_id = "owned", .source_id = "fixture", .event_type = "later", .payload = .null });
    const remaining = (try replay.next(.none)).event;
    try std.testing.expectEqualStrings("two", remaining.payload.delivery.messageId);
    try std.testing.expectEqual(@as(?u64, null), remaining.cursor.offset);
    var reply: std.Io.Writer.Allocating = .init(allocator);
    defer reply.deinit();
    try writeEvent(allocator, &reply.writer, .{ .text = "watch" }, remaining);
    const decoded = try wire.decodeServer(allocator, reply.written(), .{});
    defer decoded.deinit();
    const event = decoded.value.chunk.values[0].object;
    try std.testing.expectEqualStrings("control.steer.delivered", event.get("kind").?.string);
    try std.testing.expectEqualStrings("two", event.get("payload").?.object.get("messageId").?.string);
    try std.testing.expect(event.get("cursor").?.object.get("offset") == null);
    try std.testing.expectEqual(.done, try replay.next(.none));
    try std.testing.expectEqualStrings("two", (try first.next(.none)).event.payload.delivery.messageId);
    try std.testing.expectEqual(.done, try first.next(.none));

    var complete = (try service.open(allocator, reader, .{ .run_id = "owned", .follow = false, .after_cursor = .{ .sequence = 0 } })).stream;
    defer complete.deinit();
    try std.testing.expectEqualStrings("later", (try complete.next(.none)).event.kind);
    try std.testing.expectEqual(.done, try complete.next(.none));
}

test "watch follows the same durable partition and rejects scoped foreign and absent runs alike" {
    const Fixture = struct {
        fn find(_: *const anyopaque, _: std.mem.Allocator, _: std.Io, id: []const u8, _: ?protocol.Launcher) read.CatalogError!?read.Entry {
            if (!std.mem.eql(u8, id, "foreign")) return null;
            return .{ .key = .{ .source = 0, .sequence = 1, .createdAt = 0, .runId = "foreign" }, .launched_by = .{ .id = "same-reader", .kind = "service" } };
        }
        fn scan(_: *const anyopaque, _: std.mem.Allocator, _: std.Io, _: read.Query) read.CatalogError!read.Page {
            return error.PersistenceFailed;
        }
    };
    const allocator = std.testing.allocator;
    var store = journal.MemoryStore.init(allocator);
    defer store.deinit();
    const source: journal.Journal = .{ .io = std.testing.io, .store = store.store(), .redactor = .structural, .digest = .standard };
    const service: Service = .{ .source = source, .catalog = .{ .context = &store, .find = Fixture.find, .scan = Fixture.scan } };
    var access: protocol.Access = .{ .principal = .{ .actor = .{ .id = "same-reader", .kind = "user" }, .stamped_at = 0 } };
    const hidden = (try service.open(allocator, access, .{ .run_id = "foreign" })).fail;
    const missing = (try service.open(allocator, access, .{ .run_id = "missing" })).fail;
    try std.testing.expectEqual(.RunNotFound, @as(std.meta.Tag(Fault), hidden));
    try std.testing.expectEqual(.RunNotFound, @as(std.meta.Tag(Fault), missing));
    try std.testing.expectEqual(.RunNotFound, @as(std.meta.Tag(Fault), (try service.open(allocator, access, .{ .run_id = "plan:fixture" })).fail));
    const invalid = (try service.open(allocator, access, .{ .after_sequence = 1 })).fail;
    try std.testing.expectEqual(.InvalidInput, @as(std.meta.Tag(Fault), invalid));
    try std.testing.expectEqual(@as(u16, 0), store.subscribers);

    access.sees_all_runs = true;
    var stream = (try service.open(allocator, access, .{ .run_id = "foreign" })).stream;
    defer stream.deinit();
    try std.testing.expectEqual(@as(u16, 1), store.subscribers);
    var decision = try json.parse(allocator, "{\"decision\":\"handed-off\",\"nextExecutionId\":\"round-2\",\"lineageId\":\"head\",\"roundOrdinal\":1}", .{});
    defer decision.deinit();
    _ = try source.emitDurableUnfenced(allocator, .{ .run_id = "foreign", .source_id = "fixture", .event_type = "flows.engine.run-decision", .payload = decision.value });
    try std.testing.expectEqualStrings("flows.engine.run-decision", (try stream.next(.none)).event.kind);
    const delta = (try stream.next(.none)).event;
    try std.testing.expectEqualStrings("control.run.lineage", delta.kind);
    try std.testing.expectEqualStrings("foreign", delta.runId);
    try std.testing.expectEqualStrings("round-2", delta.payload.lineage.runId);
    try std.testing.expectEqual(.continuation, delta.payload.lineage.origin);
    try std.testing.expectEqual(@as(?u64, null), delta.cursor.offset);
    const expired: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(0), .clock = .awake } };
    try std.testing.expectEqual(.timeout, try stream.next(expired));
    _ = try source.emitDurableUnfenced(allocator, .{ .run_id = "foreign", .source_id = "fixture", .event_type = "committed", .payload = .null });
    try std.testing.expectEqualStrings("committed", (try stream.next(.none)).event.kind);
    stream.close();
    try std.testing.expectEqual(@as(u16, 0), store.subscribers);
    const owner: journal.OwnerId = .{ .host_id = "fixture", .pid = 1, .nonce = "fixture-owner" };
    try store.setOwner(source.io, "foreign", owner);
    var checkpoint = try source.checkpoint(allocator, .{ .run_id = "foreign", .seq = 1, .state_json = "null" }, owner, null);
    defer checkpoint.deinit();
    _ = try source.compact(.{ .run_id = "foreign" }, owner, null);
    var operator = (try service.open(allocator, access, .{ .run_id = "foreign", .follow = false })).stream;
    defer operator.deinit();
    try std.testing.expectEqual(@as(?journal.JournalErrorCode, .compacted), (try operator.next(.none)).fail.PersistenceError);
    access.sees_all_runs = false;
    access.principal.actor.kind = "service";
    var scoped = (try service.open(allocator, access, .{ .run_id = "foreign", .follow = false })).stream;
    defer scoped.deinit();
    const redacted = (try scoped.next(.none)).fail;
    try std.testing.expectEqual(@as(?journal.JournalErrorCode, null), redacted.PersistenceError);
    try std.testing.expectEqual(.done, try scoped.next(.none));
}

test "watch filter shape and typed failure use the pinned control wire fields" {
    const allocator = std.testing.allocator;
    const input = try json.parse(allocator, "{\"runId\":\"fixture\",\"afterCursor\":{\"sequence\":0,\"offset\":0},\"follow\":false,\"reader\":{\"id\":\"payload\"}}", .{});
    defer input.deinit();
    const filter = try Filter.decode(input.value);
    try std.testing.expect(!filter.follow);
    try std.testing.expectEqualStrings("fixture", filter.run_id.?);
    try std.testing.expect(filter.sourceAfter() == null);
    const invalid = try json.parse(allocator, "{\"afterCursor\":{\"sequence\":0}}", .{});
    defer invalid.deinit();
    try std.testing.expectError(error.InvalidPayload, Filter.decode(invalid.value));
    var reply: std.Io.Writer.Allocating = .init(allocator);
    defer reply.deinit();
    try writeExit(allocator, &reply.writer, .{ .text = "fixture" }, .{ .RunNotFound = "run" });
    const decoded = try wire.decodeServer(allocator, reply.written(), .{});
    defer decoded.deinit();
    const failure = decoded.value.exit.exit.failure[0].fail.object;
    try std.testing.expectEqualStrings("/control/RunNotFound", failure.get("_tag").?.string);
    try std.testing.expectEqualStrings("run", failure.get("runId").?.string);
}
