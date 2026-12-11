//! Gateway projection selector, cursor and reconnect contracts.
const std = @import("std");
const json = @import("json.zig");
const wire = @import("wire.zig");

pub const heartbeat_interval_ms = 30_000;

pub const Projection = enum {
    @"workspace-runs",
    @"run-summary",
    @"run-events",
    transcript,
    @"run-tree",
    approvals,
    @"node-output",
    @"flow-durations",
};

pub const Selector = struct {
    projection: Projection,
    run_id: ?[]const u8 = null,
    node_id: ?[]const u8 = null,
    flow_id: ?[]const u8 = null,

    pub fn decode(value: wire.Json) error{InvalidPayload}!Selector {
        const record = try json.object(value);
        const projection = std.meta.stringToEnum(Projection, try json.field(record, "_tag")) orelse
            return error.InvalidPayload;
        const selector: Selector = switch (projection) {
            .@"workspace-runs" => .{ .projection = projection, .flow_id = try json.optional(record, "flowId") },
            .@"flow-durations" => .{ .projection = projection, .flow_id = try json.field(record, "flowId") },
            .approvals => .{ .projection = projection, .run_id = try json.optional(record, "runId") },
            .@"node-output" => .{
                .projection = projection,
                .run_id = try json.field(record, "runId"),
                .node_id = try json.field(record, "nodeId"),
            },
            else => .{ .projection = projection, .run_id = try json.field(record, "runId") },
        };
        try selector.validate();
        return selector;
    }

    pub fn validate(selector: Selector) error{InvalidPayload}!void {
        const run = selector.run_id != null;
        const node = selector.node_id != null;
        const flow = selector.flow_id != null;
        const valid = switch (selector.projection) {
            .@"workspace-runs" => !run and !node and (!flow or selector.flow_id.?.len != 0),
            .@"flow-durations" => !run and !node and flow,
            .approvals => !node and !flow,
            .@"node-output" => run and node and !flow,
            else => run and !node and !flow,
        };
        if (!valid) return error.InvalidPayload;
    }

    pub fn eql(a: Selector, b: Selector) bool {
        return a.projection == b.projection and eqlOptional(a.run_id, b.run_id) and
            eqlOptional(a.node_id, b.node_id) and eqlOptional(a.flow_id, b.flow_id);
    }

    pub fn resumable(selector: Selector) bool {
        return selector.run_id != null;
    }

    pub fn jsonStringify(selector: Selector, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.beginObject();
        try field(stream, "_tag", selector.projection);
        if (selector.run_id) |run| try field(stream, "runId", run);
        if (selector.node_id) |node| try field(stream, "nodeId", node);
        if (selector.flow_id) |flow| try field(stream, "flowId", flow);
        try stream.endObject();
    }
};

pub const Position = struct {
    value: u64,
    offset: u64,

    pub fn compare(a: Position, b: Position) std.math.Order {
        return if (a.value == b.value) std.math.order(a.offset, b.offset) else std.math.order(a.value, b.value);
    }
};

pub const Cursor = struct {
    selector: Selector,
    position: Position,

    pub fn decode(value: wire.Json) error{InvalidPayload}!Cursor {
        const record = try json.object(value);
        const selector = try Selector.decode(try json.require(record, "selector"));
        if (!std.mem.eql(u8, @tagName(selector.projection), try json.field(record, "projection")))
            return error.InvalidPayload;
        if (!eqlOptional(selector.run_id, try json.nullable(record, "runId"))) return error.InvalidPayload;
        const cursor: Cursor = .{ .selector = selector, .position = .{
            .value = try json.natur(record, "value"),
            .offset = try json.natur(record, "offset"),
        } };
        try cursor.validate();
        return cursor;
    }

    pub fn validate(cursor: Cursor) error{InvalidPayload}!void {
        try cursor.selector.validate();
        if (@max(cursor.position.value, cursor.position.offset) > json.max_safe_integer) return error.InvalidPayload;
        if (!cursor.selector.resumable() and (cursor.position.value != 0 or cursor.position.offset != 0))
            return error.InvalidPayload;
    }

    pub fn jsonStringify(cursor: Cursor, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.write(.{
            .selector = cursor.selector,
            .projection = cursor.selector.projection,
            .runId = cursor.selector.run_id,
            .value = cursor.position.value,
            .offset = cursor.position.offset,
        });
    }
};

pub const ReadRequest = struct {
    selector: Selector,
    after: ?Cursor = null,

    pub fn decode(value: wire.Json) error{InvalidPayload}!ReadRequest {
        const record = try json.object(value);
        const selector = try Selector.decode(try json.require(record, "selector"));
        const cursor = if (record.get("after")) |raw| try Cursor.decode(raw) else null;
        const request: ReadRequest = .{ .selector = selector, .after = cursor };
        try request.validate();
        return request;
    }

    pub fn validate(request: ReadRequest) error{InvalidPayload}!void {
        try request.selector.validate();
        if (request.after) |cursor| {
            try cursor.validate();
            if (!request.selector.eql(cursor.selector) or !request.selector.resumable()) return error.InvalidPayload;
        }
    }

    pub fn validateSnapshot(request: ReadRequest) error{InvalidPayload}!void {
        try request.validate();
        if (request.after != null and request.selector.projection != .@"run-events") return error.InvalidPayload;
    }

    pub fn jsonStringify(request: ReadRequest, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.beginObject();
        try field(stream, "selector", request.selector);
        if (request.after) |cursor| try field(stream, "after", cursor);
        try stream.endObject();
    }
};

pub const Frame = union(enum) {
    snapshot_start: Cursor,
    row: struct { cursor: Cursor, value: wire.Json },
    snapshot_end: Cursor,
    delta: struct { cursor: Cursor, values: []const wire.Json },
    heartbeat: f64,

    pub fn decode(value: wire.Json) error{InvalidPayload}!Frame {
        const record = try json.object(value);
        const tag = try json.field(record, "_tag");
        if (std.mem.eql(u8, tag, "heartbeat")) {
            const clock = try json.require(record, "atMs");
            const now: f64 = switch (clock) {
                .integer => |n| @floatFromInt(n),
                .float => |n| n,
                else => return error.InvalidPayload,
            };
            if (!std.math.isFinite(now)) return error.InvalidPayload;
            return .{ .heartbeat = now };
        }
        const selector = try Selector.decode(try json.require(record, "selector"));
        const cursor = try Cursor.decode(try json.require(record, "cursor"));
        if (!selector.eql(cursor.selector)) return error.InvalidPayload;
        if (std.mem.eql(u8, tag, "snapshot-start")) return .{ .snapshot_start = cursor };
        if (std.mem.eql(u8, tag, "snapshot-end")) return .{ .snapshot_end = cursor };
        if (std.mem.eql(u8, tag, "row"))
            return .{ .row = .{ .cursor = cursor, .value = try json.require(record, "row") } };
        if (!std.mem.eql(u8, tag, "delta")) return error.InvalidPayload;
        const delta = try json.require(record, "delta");
        if (delta != .array or selector.projection == .@"flow-durations") return error.InvalidPayload;
        return .{ .delta = .{ .cursor = cursor, .values = delta.array.items } };
    }

    pub fn jsonStringify(frame: Frame, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        if (frame == .heartbeat) return stream.write(.{ ._tag = "heartbeat", .atMs = frame.heartbeat });
        const tag: []const u8 = switch (frame) {
            .snapshot_start => "snapshot-start",
            .row => "row",
            .snapshot_end => "snapshot-end",
            .delta => "delta",
            .heartbeat => unreachable,
        };
        const cursor = switch (frame) {
            .snapshot_start, .snapshot_end => |cursor| cursor,
            .row => |row| row.cursor,
            .delta => |delta| delta.cursor,
            .heartbeat => unreachable,
        };
        try stream.beginObject();
        try field(stream, "_tag", tag);
        try field(stream, "selector", cursor.selector);
        try field(stream, "cursor", cursor);
        switch (frame) {
            .row => |row| try field(stream, "row", row.value),
            .delta => |delta| try field(stream, "delta", delta.values),
            else => {},
        }
        try stream.endObject();
    }
};

pub const Application = union(enum) {
    begin_snapshot: Cursor,
    stage_row: wire.Json,
    commit_snapshot: Cursor,
    discard_snapshot,
    patch: struct { cursor: Cursor, kind: enum { append, replace }, values: []const wire.Json },
    heartbeat: f64,
};

pub const Sink = struct {
    context: ?*anyopaque,
    /// Stage rows privately. Publish their snapshot and persist its cursor
    /// together on commit_snapshot; apply a patch and its cursor together.
    apply: *const fn (?*anyopaque, std.Io, Application) anyerror!void,
};

pub const Session = struct {
    selector: Selector,
    committed: ?Position = null,
    pending: ?Position = null,
    published: bool = false,

    pub fn init(selector: Selector, saved: ?Cursor) error{InvalidPayload}!Session {
        const read: ReadRequest = .{ .selector = selector, .after = saved };
        try read.validate();
        return .{
            .selector = selector,
            .committed = if (saved) |cursor| cursor.position else null,
            .published = saved != null,
        };
    }

    pub fn request(session: *const Session) ReadRequest {
        return .{ .selector = session.selector, .after = if (session.committed) |position|
            .{ .selector = session.selector, .position = position }
        else
            null };
    }

    pub fn disconnected(session: *Session, io: std.Io, sink: Sink) !void {
        if (session.pending != null) {
            try sink.apply(sink.context, io, .discard_snapshot);
            session.pending = null;
        }
        if (!session.selector.resumable()) session.published = false;
    }

    pub fn receive(session: *Session, io: std.Io, sink: Sink, frame: Frame) !void {
        switch (frame) {
            .heartbeat => |at| try sink.apply(sink.context, io, .{ .heartbeat = at }),
            .snapshot_start => |cursor| {
                try session.check(cursor);
                if (session.pending != null) return error.InvalidFrameOrder;
                if (session.committed) |last| if (cursor.position.compare(last) == .lt) return error.InvalidFrameOrder;
                try sink.apply(sink.context, io, .{ .begin_snapshot = cursor });
                session.pending = cursor.position;
            },
            .row => |row| {
                try session.checkPending(row.cursor);
                try sink.apply(sink.context, io, .{ .stage_row = row.value });
            },
            .snapshot_end => |cursor| {
                try session.checkPending(cursor);
                try sink.apply(sink.context, io, .{ .commit_snapshot = cursor });
                session.pending = null;
                session.publish(cursor);
            },
            .delta => |delta| {
                try session.check(delta.cursor);
                if (session.pending != null or !session.published) return error.InvalidFrameOrder;
                if (session.selector.projection == .@"flow-durations") return error.InvalidFrameOrder;
                if (session.committed) |last| if (delta.cursor.position.compare(last) != .gt) return;
                const projection = session.selector.projection;
                try sink.apply(sink.context, io, .{ .patch = .{
                    .cursor = delta.cursor,
                    .kind = if (projection == .@"run-events" or projection == .transcript) .append else .replace,
                    .values = delta.values,
                } });
                session.publish(delta.cursor);
            },
        }
    }

    fn check(session: *const Session, cursor: Cursor) error{InvalidPayload}!void {
        try cursor.validate();
        if (!session.selector.eql(cursor.selector)) return error.InvalidPayload;
    }

    fn checkPending(session: *const Session, cursor: Cursor) error{ InvalidPayload, InvalidFrameOrder }!void {
        try session.check(cursor);
        const pending = session.pending orelse return error.InvalidFrameOrder;
        if (pending.compare(cursor.position) != .eq) return error.InvalidFrameOrder;
    }

    fn publish(session: *Session, cursor: Cursor) void {
        session.committed = if (session.selector.resumable()) cursor.position else null;
        session.published = true;
    }
};

pub const LinkError = std.mem.Allocator.Error || error{ Canceled, Disconnected, ProtocolFailed };

pub const Connection = struct {
    context: ?*anyopaque,
    id: wire.Id,
    next: *const fn (?*anyopaque, std.mem.Allocator, std.Io) LinkError!?wire.OwnedServer,
    ack: ?*const fn (?*anyopaque, std.Io, wire.Id) LinkError!void = null,
    close: *const fn (?*anyopaque, std.Io) void,
};

pub const Source = struct {
    context: ?*anyopaque,
    open: *const fn (?*anyopaque, std.mem.Allocator, std.Io, ReadRequest) LinkError!Connection,
};

pub const Reconnect = struct {
    maximum: usize = 0,
    context: ?*anyopaque = null,
    wait: ?*const fn (?*anyopaque, std.Io, usize) LinkError!void = null,
};

/// Consumes a projection stream, reopening on a lost transport only. The
/// next request uses the last committed cursor, never a half-read snapshot.
pub fn follow(
    session: *Session,
    allocator: std.mem.Allocator,
    io: std.Io,
    source: Source,
    sink: Sink,
    reconnect: Reconnect,
) !void {
    var attempt: usize = 0;
    while (true) {
        followOnce(session, allocator, io, source, sink) catch |err| switch (err) {
            error.Disconnected => {
                try session.disconnected(io, sink);
                if (attempt == reconnect.maximum) return err;
                attempt += 1;
                if (reconnect.wait) |pause| try pause(reconnect.context, io, attempt);
                continue;
            },
            else => {
                try session.disconnected(io, sink);
                return err;
            },
        };
        return;
    }
}

fn followOnce(session: *Session, allocator: std.mem.Allocator, io: std.Io, source: Source, sink: Sink) !void {
    const connection = try source.open(source.context, allocator, io, session.request());
    defer connection.close(connection.context, io);
    while (try connection.next(connection.context, allocator, io)) |message| {
        defer message.deinit();
        switch (message.value) {
            .chunk => |chunk| {
                if (!connection.id.eql(chunk.id)) return error.ProtocolFailed;
                for (chunk.values) |value| {
                    session.receive(io, sink, try Frame.decode(value)) catch |err| switch (err) {
                        error.Disconnected => return error.ApplyFailed,
                        else => return err,
                    };
                }
                if (connection.ack) |ack| try ack(connection.context, io, chunk.id);
            },
            .exit => |exit| {
                if (!connection.id.eql(exit.id) or session.pending != null) return error.ProtocolFailed;
                if (exit.exit == .failure) return error.RemoteFailure;
                return;
            },
            .defect, .protocol_error, .request => return error.ProtocolFailed,
            .pong => {},
        }
    }
    return error.Disconnected;
}

fn eqlOptional(a: ?[]const u8, b: ?[]const u8) bool {
    if (a) |left| return std.mem.eql(u8, left, b orelse return false);
    return b == null;
}

fn field(stream: *std.json.Stringify, name: []const u8, value: anytype) std.Io.Writer.Error!void {
    try stream.objectField(name);
    try stream.write(value);
}

test "reconnect commits cursor only after a full snapshot and drops replay by offset" {
    const Harness = struct {
        commit: usize = 0,
        abort: usize = 0,
        patches: usize = 0,
        fn apply(ctx: ?*anyopaque, _: std.Io, event: Application) anyerror!void {
            const harness: *@This() = @ptrCast(@alignCast(ctx.?));
            switch (event) {
                .commit_snapshot => harness.commit += 1,
                .discard_snapshot => harness.abort += 1,
                .patch => |patch| {
                    try std.testing.expect(patch.kind == .append);
                    harness.patches += 1;
                },
                else => {},
            }
        }
    };
    var harness: Harness = .{};
    const sink: Sink = .{ .context = &harness, .apply = Harness.apply };
    const io = std.testing.io;
    const selector: Selector = .{ .projection = .@"run-events", .run_id = "run-1" };
    var session = try Session.init(selector, null);
    const cursor: Cursor = .{ .selector = selector, .position = .{ .value = 20, .offset = 2 } };
    try session.receive(io, sink, .{ .snapshot_start = cursor });
    try session.receive(io, sink, .{ .row = .{ .cursor = cursor, .value = .null } });
    try session.disconnected(io, sink);
    try std.testing.expect(session.request().after == null);
    try std.testing.expectEqual(@as(usize, 1), harness.abort);
    try session.receive(io, sink, .{ .snapshot_start = cursor });
    try session.receive(io, sink, .{ .snapshot_end = cursor });
    try std.testing.expectEqual(@as(usize, 1), harness.commit);
    try std.testing.expectEqual(@as(u64, 2), session.request().after.?.position.offset);
    try session.receive(io, sink, .{ .delta = .{ .cursor = cursor, .values = &.{.null} } });
    var next = cursor;
    next.position.offset += 1;
    try session.receive(io, sink, .{ .delta = .{ .cursor = next, .values = &.{.null} } });
    try std.testing.expectEqual(@as(usize, 1), harness.patches);
    try std.testing.expectEqual(@as(u64, 3), session.request().after.?.position.offset);
}

test "workspace and cross-selector cursors cannot resume" {
    const workspace: Selector = .{ .projection = .@"workspace-runs" };
    const workspace_cursor: Cursor = .{ .selector = workspace, .position = .{ .value = 0, .offset = 0 } };
    try std.testing.expectError(error.InvalidPayload, Session.init(workspace, workspace_cursor));
    const node: Selector = .{ .projection = .@"node-output", .run_id = "run", .node_id = "a" };
    const other: Selector = .{ .projection = .@"node-output", .run_id = "run", .node_id = "b" };
    try std.testing.expectError(error.InvalidPayload, Session.init(node, .{
        .selector = other,
        .position = .{ .value = 0, .offset = 0 },
    }));
}

test "projection requests and frames keep their pinned field names on the wire" {
    const allocator = std.testing.allocator;
    const selector: Selector = .{ .projection = .@"run-events", .run_id = "fixture" };
    const cursor: Cursor = .{ .selector = selector, .position = .{ .value = 12, .offset = 3 } };
    const request: ReadRequest = .{ .selector = selector, .after = cursor };
    const encoded_request = try std.json.Stringify.valueAlloc(allocator, request, .{});
    defer allocator.free(encoded_request);
    const decoded_request = try json.parse(allocator, encoded_request, .{});
    defer decoded_request.deinit();
    const effective_request = try ReadRequest.decode(decoded_request.value);
    try effective_request.validateSnapshot();
    try std.testing.expect(effective_request.after.?.selector.eql(selector));
    try std.testing.expectEqual(cursor.position, effective_request.after.?.position);

    const frame: Frame = .{ .delta = .{ .cursor = cursor, .values = &.{.{ .integer = 42 }} } };
    const encoded_frame = try std.json.Stringify.valueAlloc(allocator, frame, .{});
    defer allocator.free(encoded_frame);
    const decoded_frame = try json.parse(allocator, encoded_frame, .{});
    defer decoded_frame.deinit();
    const effective_frame = try Frame.decode(decoded_frame.value);
    try std.testing.expect(effective_frame == .delta);
    try std.testing.expectEqual(@as(i64, 42), effective_frame.delta.values[0].integer);
    try std.testing.expectEqual(cursor.position, effective_frame.delta.cursor.position);
}

test "follow reopens a dropped NDJSON stream with its last committed cursor" {
    const Harness = struct {
        opens: usize = 0,
        message: usize = 0,
        closes: usize = 0,
        waits: usize = 0,
        acks: usize = 0,
        commits: usize = 0,
        discards: usize = 0,
        patches: usize = 0,

        const selector = "{\"_tag\":\"run-events\",\"runId\":\"run-1\"}";
        const position = "\"selector\":" ++ selector ++
            ",\"projection\":\"run-events\",\"runId\":\"run-1\",\"value\":20,";
        const cursor = "{" ++ position ++ "\"offset\":2}";
        const advanced = "{" ++ position ++ "\"offset\":3}";
        const start = frame("snapshot-start", cursor, "");
        const end = frame("snapshot-end", cursor, "");
        const row = frame("row", cursor, ",\"row\":0");
        const replay = frame("delta", cursor, ",\"delta\":[0]");
        const delta = frame("delta", advanced, ",\"delta\":[1]");

        fn frame(comptime tag: []const u8, comptime pos: []const u8, comptime fields: []const u8) []const u8 {
            return "{\"_tag\":\"" ++ tag ++ "\",\"selector\":" ++ selector ++ ",\"cursor\":" ++ pos ++ fields ++ "}";
        }

        fn open(ctx: ?*anyopaque, _: std.mem.Allocator, _: std.Io, request: ReadRequest) LinkError!Connection {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (self.opens < 2) {
                if (request.after != null) return error.ProtocolFailed;
            } else {
                const after = request.after orelse return error.ProtocolFailed;
                if (after.position.compare(.{ .value = 20, .offset = 2 }) != .eq) return error.ProtocolFailed;
            }
            self.opens += 1;
            self.message = 0;
            return .{ .context = ctx, .id = .{ .number = 7 }, .next = next, .ack = ack, .close = close };
        }

        fn next(ctx: ?*anyopaque, allocator: std.mem.Allocator, _: std.Io) LinkError!?wire.OwnedServer {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            const chunk = "{\"_tag\":\"Chunk\",\"requestId\":7,\"values\":[";
            const finished = "{\"_tag\":\"Exit\",\"requestId\":7,\"exit\":{\"_tag\":\"Success\",\"value\":null}}";
            const frames: []const []const u8 = switch (self.opens) {
                1 => &.{chunk ++ start ++ "]}"},
                2 => &.{chunk ++ start ++ "," ++ row ++ "," ++ end ++ "]}"},
                3 => &.{ chunk ++ replay ++ "," ++ delta ++ "]}", finished },
                else => return error.ProtocolFailed,
            };
            if (self.message == frames.len) return null;
            const value = wire.decodeServer(allocator, frames[self.message], .{}) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.ProtocolFailed,
            };
            self.message += 1;
            return value;
        }

        fn ack(ctx: ?*anyopaque, _: std.Io, id: wire.Id) LinkError!void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (!id.eql(.{ .number = 7 })) return error.ProtocolFailed;
            self.acks += 1;
        }

        fn close(ctx: ?*anyopaque, _: std.Io) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.closes += 1;
        }

        fn wait(ctx: ?*anyopaque, _: std.Io, attempt: usize) LinkError!void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.waits += 1;
            if (self.waits != attempt) return error.ProtocolFailed;
        }

        fn apply(ctx: ?*anyopaque, _: std.Io, event: Application) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            switch (event) {
                .commit_snapshot => self.commits += 1,
                .discard_snapshot => self.discards += 1,
                .patch => |patch| {
                    try std.testing.expectEqual(.append, patch.kind);
                    try std.testing.expectEqual(@as(i64, 1), patch.values[0].integer);
                    self.patches += 1;
                },
                else => {},
            }
        }
    };

    var harness: Harness = .{};
    var session = try Session.init(.{ .projection = .@"run-events", .run_id = "run-1" }, null);
    try follow(
        &session,
        std.testing.allocator,
        std.testing.io,
        .{ .context = &harness, .open = Harness.open },
        .{ .context = &harness, .apply = Harness.apply },
        .{ .maximum = 2, .context = &harness, .wait = Harness.wait },
    );
    try std.testing.expectEqual(@as(usize, 3), harness.opens);
    try std.testing.expectEqual(harness.opens, harness.closes);
    try std.testing.expectEqual(harness.opens, harness.acks);
    try std.testing.expectEqual(@as(usize, 2), harness.waits);
    try std.testing.expectEqual(@as(usize, 1), harness.commits);
    try std.testing.expectEqual(@as(usize, 1), harness.discards);
    try std.testing.expectEqual(@as(usize, 1), harness.patches);
    try std.testing.expectEqual(@as(u64, 3), session.request().after.?.position.offset);
}
