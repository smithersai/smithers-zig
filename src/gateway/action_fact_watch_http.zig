//! NDJSON RPC mounting of the authorized transcript projection.
const std = @import("std");
const gateway = @import("../gateway.zig");
const auth = @import("../control/auth.zig");
const protocol = @import("../control/protocol.zig");
const clock = @import("../run_store.zig");
const wire = @import("../rpc/wire.zig");
const framing = @import("../rpc/ndjson.zig");
const subscription = @import("../rpc/subscription.zig");
const projection = @import("action_fact_watch.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const max_requests = 16;
const snapshot_tag = "Projection.Snapshot";
const subscribe_tag = "Projection.Subscribe";

pub const Mount = struct {
    service: projection.Service,
    authenticator: auth.Authenticator,
    clock: clock.Clock,
    limits: wire.Limits = .{},

    pub fn mounts(mount: *Mount) gateway.Mounts {
        return .{ .context = mount, .dispatch = dispatch };
    }

    fn dispatch(context: ?*anyopaque, allocator: Allocator, io: Io, routed: gateway.Routed, listener: gateway.Listener) !void {
        if (routed.route != .@"/projections" or routed.request.method != .POST)
            return listener.send(listener.context, io, .{ .status = .not_found });
        const mount: *Mount = @ptrCast(@alignCast(context orelse return error.ProjectionMountUnavailable));

        var frames: Frames = .{ .allocator = allocator, .limits = mount.limits };
        defer frames.deinit();
        var parser: wire.Ndjson = .init(allocator, mount.limits.max_frame);
        defer parser.deinit();
        var initial: Io.Writer.Allocating = .init(allocator);
        defer initial.deinit();
        var active: ?Pending = null;
        defer if (active) |*pending| pending.session.deinit();
        const parsed = readFrames(&parser, &frames, routed.body);
        if (parsed) {
            var ended = false;
            for (frames.values.items) |owned| switch (owned.value) {
                .request => |call| {
                    if (ended or call.notification or (active != null and active.?.id.eql(call.id))) continue;
                    var scratch: std.heap.ArenaAllocator = .init(allocator);
                    defer scratch.deinit();
                    try mount.request(scratch.allocator(), allocator, io, call, routed, listener.stream != null, &initial, &active);
                },
                .interrupt => |id| {
                    if (active != null and active.?.id.eql(id)) {
                        active.?.session.deinit();
                        active = null;
                        try wire.writeServer(allocator, &initial.writer, .{ .exit = .{ .id = id, .exit = .{ .failure = &.{.{ .interrupt = null }} } } });
                    }
                },
                .ping => if (!ended) try wire.writeServer(allocator, &initial.writer, .pong),
                .ack => {},
                .eof => ended = true,
            };
        } else |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.TooManyRequests => return listener.send(listener.context, io, .{ .status = .payload_too_large }),
            else => try wire.writeServer(allocator, &initial.writer, .{ .defect = try defect(allocator) }),
        }
        var reply: gateway.Reply = .{ .status = .ok, .content_type = framing.content_type, .cache_control = "no-store" };
        if (active) |*pending| {
            pending.initial = initial.written();
            return listener.stream.?(listener.context, io, reply, .{ .context = pending, .produce = Pending.produce });
        }
        reply.body = initial.written();
        try listener.send(listener.context, io, reply);
    }

    fn request(
        mount: Mount,
        scratch: Allocator,
        allocator: Allocator,
        io: Io,
        rpc: wire.Request,
        routed: gateway.Routed,
        streaming: bool,
        initial: *Io.Writer.Allocating,
        active: *?Pending,
    ) !void {
        const authorization = auth.select(routed.request.authorization, rpc.headers) catch
            return unauthorized(scratch, &initial.writer, rpc.id);
        const access = mount.authenticator.authenticate(mount.authenticator.context, scratch, io, .{
            .authorization = authorization,
            .tag = rpc.tag,
            .payload = rpc.payload,
        }) catch |err| switch (err) {
            error.Unauthorized => return unauthorized(scratch, &initial.writer, rpc.id),
            error.AuthenticationFailed => return writeExit(scratch, &initial.writer, rpc.id, .{ .failure = &.{.{ .die = try defect(scratch) }} }),
            else => |host| return host,
        };
        const follow = std.mem.eql(u8, rpc.tag, subscribe_tag);
        if (!follow and !std.mem.eql(u8, rpc.tag, snapshot_tag))
            return writeFault(scratch, &initial.writer, rpc.id, error.RunUnavailable);
        const request_value = subscription.ReadRequest.decode(rpc.payload) catch
            return writeFault(scratch, &initial.writer, rpc.id, error.InvalidPayload);
        if (follow and (!streaming or active.* != null))
            return writeFault(scratch, &initial.writer, rpc.id, error.ResourceLimit);

        var session = mount.service.open(allocator, access, request_value, follow) catch |err|
            return writeFault(scratch, &initial.writer, rpc.id, err);
        if (follow) {
            active.* = .{
                .allocator = allocator,
                .session = session,
                .id = rpc.id,
                .millis = routed.heartbeat_millis,
                .clock = mount.clock,
                .snapshot = request_value.after == null,
                .discard = rpc.discard,
            };
            return;
        }
        defer session.deinit();
        if (rpc.discard) return writeExit(scratch, &initial.writer, rpc.id, .{ .success = .null });
        var snapshot = session.snapshot() catch |err| return writeFault(scratch, &initial.writer, rpc.id, err);
        defer snapshot.deinit();
        var encoded: Io.Writer.Allocating = .init(scratch);
        defer encoded.deinit();
        const value = snapshot.value(scratch) catch |err| return writeFault(scratch, &initial.writer, rpc.id, err);
        try writeExit(scratch, &encoded.writer, rpc.id, .{ .success = value });
        if (encoded.written().len > response_budget -| initial.written().len)
            return writeFault(scratch, &initial.writer, rpc.id, error.ResourceLimit);
        try initial.writer.writeAll(encoded.written());
    }
};

const response_budget = projection.max_projection_bytes + 4096;

const Pending = struct {
    allocator: Allocator,
    session: projection.Session,
    id: wire.Id,
    millis: u64,
    clock: clock.Clock,
    snapshot: bool,
    discard: bool,
    initial: []const u8 = "",

    fn produce(context: ?*anyopaque, io: Io, sink: gateway.ChunkSink) !void {
        const pending: *Pending = @ptrCast(@alignCast(context orelse return error.ProjectionMountUnavailable));
        if (pending.initial.len != 0) try sink.write(sink.context, io, pending.initial);
        if (pending.snapshot and !pending.discard) {
            var snapshot = pending.session.snapshot() catch |err| return pending.exitFault(io, sink, err);
            defer snapshot.deinit();
            try pending.sendSnapshot(io, sink, snapshot);
        }
        const duration: Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(@intCast(pending.millis)) } };
        while (true) {
            var change = pending.session.next(duration) catch |err| return pending.exitFault(io, sink, err);
            defer change.deinit();
            switch (change) {
                .done => {
                    var output: Io.Writer.Allocating = .init(pending.allocator);
                    defer output.deinit();
                    try writeExit(pending.allocator, &output.writer, pending.id, .{ .success = .null });
                    return sink.write(sink.context, io, output.written());
                },
                .timeout => if (!pending.discard) {
                    const stamp = pending.clock.now_ms(pending.clock.context, io);
                    if (stamp < 0 or stamp > protocol.max_safe_integer) return pending.exitFault(io, sink, error.RunUnavailable);
                    try pending.send(io, sink, .{ .heartbeat = @floatFromInt(stamp) });
                },
                .reset => |replacement| if (!pending.discard) try pending.sendSnapshot(io, sink, replacement),
                .delta => |delta| if (!pending.discard) try pending.send(io, sink, delta.frame),
            }
        }
    }

    fn sendSnapshot(pending: *Pending, io: Io, sink: gateway.ChunkSink, snapshot: projection.Snapshot) !void {
        try pending.send(io, sink, .{ .snapshot_start = snapshot.cursor });
        for (snapshot.items) |row| {
            try pending.send(io, sink, .{ .row = .{ .cursor = snapshot.cursor, .value = row } });
        }
        try pending.send(io, sink, .{ .snapshot_end = snapshot.cursor });
    }

    fn send(pending: *Pending, io: Io, sink: gateway.ChunkSink, frame: subscription.Frame) !void {
        var arena: std.heap.ArenaAllocator = .init(pending.allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const value = try projection.record(scratch, frame);
        var encoded: Io.Writer.Allocating = .init(scratch);
        defer encoded.deinit();
        try wire.writeServer(scratch, &encoded.writer, .{ .chunk = .{ .id = pending.id, .values = &.{value} } });
        if (encoded.written().len > response_budget) return error.ResourceLimit;
        try sink.write(sink.context, io, encoded.written());
    }

    fn exitFault(pending: *Pending, io: Io, sink: gateway.ChunkSink, err: projection.Error) !void {
        var arena: std.heap.ArenaAllocator = .init(pending.allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        var output: Io.Writer.Allocating = .init(scratch);
        defer output.deinit();
        try writeFault(scratch, &output.writer, pending.id, err);
        try sink.write(sink.context, io, output.written());
    }
};

const Frames = struct {
    allocator: Allocator,
    limits: wire.Limits,
    values: std.ArrayList(wire.OwnedClient) = .empty,

    fn accept(context: ?*anyopaque, line: []const u8) !void {
        const frames: *Frames = @ptrCast(@alignCast(context orelse return error.InvalidPayload));
        if (frames.values.items.len == max_requests) return error.TooManyRequests;
        const frame = try wire.decodeClient(frames.allocator, line, frames.limits);
        errdefer frame.deinit();
        try frames.values.append(frames.allocator, frame);
    }

    fn deinit(frames: *Frames) void {
        for (frames.values.items) |frame| frame.deinit();
        frames.values.deinit(frames.allocator);
    }
};

fn readFrames(decoder: *wire.Ndjson, frames: *Frames, body: []const u8) !void {
    try decoder.push(body, .{ .context = frames, .receive = Frames.accept });
    try decoder.finish();
}

fn writeFault(arena: Allocator, output: *Io.Writer, id: wire.Id, err: projection.Error) !void {
    switch (err) {
        error.OutOfMemory, error.Canceled => return err,
        else => {},
    }
    const value = try projection.record(arena, projection.failure(err));
    return writeExit(arena, output, id, .{ .failure = &.{.{ .fail = value }} });
}

fn unauthorized(arena: Allocator, output: *Io.Writer, id: wire.Id) !void {
    const fault: protocol.ControlError = .{ .Unauthorized = {} };
    const value = try fault.encode(arena);
    return writeExit(arena, output, id, .{ .failure = &.{.{ .fail = value }} });
}

fn defect(arena: Allocator) !wire.Json {
    return projection.record(arena, .{ .name = "Error", .message = "Something went wrong on our side. Not your fault." });
}

fn writeExit(arena: Allocator, output: *Io.Writer, id: wire.Id, exit: wire.Exit) !void {
    try wire.writeServer(arena, output, .{ .exit = .{ .id = id, .exit = exit } });
}
