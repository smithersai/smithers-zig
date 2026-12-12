//! Terminal transport over an already-upgraded, authenticated WebSocket.
const std = @import("std");
const terminal = @import("terminal.zig");
const mux = terminal.multiplexer;
const wire = @import("terminal_websocket_frame.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const max_data = terminal.protocol.max_frame_bytes;
pub const resumable_subprotocol = "smthrs.terminal.v1";
pub const Mode = enum { legacy, resumable };
pub const Start = union(enum) { beginning, live, resume_at: []const u8 };
pub const ChannelError = Io.Cancelable || error{ ChannelFailed, TimedOut };
pub const Error = terminal.Error || wire.Error || ChannelError || error{TruncatedFrame};
pub const Read = union(enum) { bytes: usize, pending, eof };

/// An established, exclusively borrowed byte stream. The caller has already
/// authorized the HTTP upgrade, origin and terminal route and negotiated a
/// mode without WebSocket extensions. The adapter takes ownership on open.
/// A completed send accepts the full vectors. A failed send may be partial.
pub const Channel = struct {
    context: *anyopaque,
    read: *const fn (*anyopaque, Io, []u8, Io.Clock.Timestamp) ChannelError!Read,
    write: *const fn (*anyopaque, Io, []const []const u8, Io.Clock.Timestamp) ChannelError!void,
    close: *const fn (*anyopaque, Io) void,
};

pub const Attach = struct {
    terminal_id: terminal.SessionId,
    admission: mux.Admission,
    start: Start = .beginning,
    mode: Mode = .legacy,
};

/// This cursor carries the public route identity and host incarnation. The
/// multiplexer binds both to its owned child and checks the byte offset.
pub const Cursor = struct {
    terminal_id: terminal.SessionId,
    incarnation: mux.Incarnation,
    offset: u64,

    const raw_size = @sizeOf(terminal.SessionId) + @sizeOf(mux.Incarnation) + @sizeOf(u64);
    const codec = std.base64.url_safe_no_pad;
    pub const encoded_size = 2 + codec.Encoder.calcSize(raw_size);

    pub fn from(cursor: mux.Cursor) Cursor {
        return .{ .terminal_id = cursor.terminal_id, .incarnation = cursor.incarnation, .offset = cursor.offset };
    }

    pub fn encode(cursor: Cursor) [encoded_size]u8 {
        var raw: [raw_size]u8 = undefined;
        raw[0..36].* = cursor.terminal_id;
        raw[36..52].* = cursor.incarnation;
        std.mem.writeInt(u64, raw[52..60], cursor.offset, .big);
        var result: [encoded_size]u8 = undefined;
        result[0..2].* = "1.".*;
        _ = codec.Encoder.encode(result[2..], &raw);
        return result;
    }

    pub fn decode(encoded: []const u8) error{InvalidCursor}!Cursor {
        if (encoded.len != encoded_size or !std.mem.startsWith(u8, encoded, "1.")) return error.InvalidCursor;
        var bytes: [raw_size]u8 = undefined;
        codec.Decoder.decode(&bytes, encoded[2..]) catch return error.InvalidCursor;
        const cursor: Cursor = .{
            .terminal_id = bytes[0..36].*,
            .incarnation = bytes[36..52].*,
            .offset = std.mem.readInt(u64, bytes[52..60], .big),
        };
        if (!terminal.isSessionId(cursor.terminal_id) or std.mem.allEqual(u8, &cursor.incarnation, 0) or
            !std.mem.eql(u8, encoded, &cursor.encode())) return error.InvalidCursor;
        return cursor;
    }

    fn sameSession(cursor: Cursor, id: terminal.SessionId, incarnation: mux.Incarnation) bool {
        return std.mem.eql(u8, &cursor.terminal_id, &id) and std.mem.eql(u8, &cursor.incarnation, &incarnation);
    }
};

pub const Step = enum { progress, idle, closing, closed };

/// A single serialized transport scope. The owner pumps the multiplexer
/// independently so a closed socket never stops the PTY or other viewers.
pub const Connection = struct {
    allocator: Allocator,
    session: *mux.Session,
    view: mux.View,
    authorizer: terminal.Authorizer,
    identity: terminal.Identity,
    mode: Mode,
    channel: ?Channel,
    storage: []u8,
    decoder: wire.Decoder,
    receive: [4096]u8 = undefined,
    receive_start: usize = 0,
    receive_end: usize = 0,
    outstanding: ?Outstanding = null,
    closing: ?Io.Clock.Timestamp = null,
    attached: bool = true,
    close_code: ?u16 = null,

    const Outstanding = struct { offset: u64, expires: Io.Clock.Timestamp };

    pub fn open(allocator: Allocator, io: Io, session: *mux.Session, channel: Channel, attach: Attach) Error!Connection {
        errdefer closeChannel(channel, io);
        if (!terminal.isSessionId(attach.terminal_id)) return error.InvalidSession;
        const start: mux.Start = switch (attach.start) {
            .beginning => .beginning,
            .live => .live,
            .resume_at => |text| resume_at: {
                if (attach.mode != .resumable) return error.InvalidCursor;
                const cursor = try Cursor.decode(text);
                break :resume_at .{ .resume_at = .{
                    .terminal_id = cursor.terminal_id,
                    .incarnation = cursor.incarnation,
                    .child = session.attachment.request.child,
                    .offset = cursor.offset,
                } };
            },
        };
        const view = try session.attach(io, attach.terminal_id, attach.admission, start);
        errdefer session.detach(io, view);
        const storage = try allocator.alloc(u8, 2 * max_data);
        errdefer allocator.free(storage);
        var connection: Connection = .{
            .allocator = allocator,
            .session = session,
            .view = view,
            .authorizer = attach.admission.authorizer,
            .identity = session.attachment.request.child,
            .mode = attach.mode,
            .channel = channel,
            .storage = storage,
            .decoder = wire.Decoder.init(storage[0..max_data]),
        };
        const first = try session.next(io, view, connection.output());
        switch (first) {
            .ready => |ready| try connection.sendReady(io, ready.access, Cursor.from(ready.cursor)),
            .close => return error.PermissionDenied,
            else => return error.DriverFailed,
        }
        return connection;
    }

    pub fn deinit(connection: *Connection, io: Io) void {
        connection.drop(io);
        connection.allocator.free(connection.storage);
        connection.* = undefined;
    }

    /// One inbound message and one outbound delivery at most. Reads are
    /// interruptible and bounded to one short slice of the caller's clock.
    pub fn step(connection: *Connection, io: Io, timeout: Io.Timeout) Error!Step {
        if (connection.channel == null) return .closed;
        errdefer connection.drop(io);
        return connection.advance(io, timeout) catch |err| {
            if (connection.closing != null) return err;
            const code: u16 = switch (err) {
                error.WebSocketProtocolError => 1002,
                error.UnsupportedControl => 1003,
                error.InvalidPayloadData => 1007,
                error.InvalidCursor, error.PermissionDenied, error.ChildIdentityMismatch => 1008,
                error.FrameTooBig => 1009,
                error.TerminalViewerSessionEnded => 4401,
                error.TerminalViewerAccessChanged, error.TerminalViewerUnverified => 1012,
                error.Canceled, error.TimedOut, error.ChannelFailed, error.TruncatedFrame => return err,
                else => 1011,
            };
            try connection.finish(io, code);
            return .closed;
        };
    }

    fn advance(connection: *Connection, io: Io, timeout: Io.Timeout) Error!Step {
        try io.checkCancel();
        if (connection.closing) |until| {
            if (until.durationFromNow(io).raw.nanoseconds <= 0) {
                connection.drop(io);
                return .closed;
            }
        }
        if (connection.outstanding) |pending| {
            if (pending.expires.durationFromNow(io).raw.nanoseconds <= 0) {
                try connection.finish(io, 1013);
                return .closed;
            }
        }

        const channel = connection.channel orelse return .closed;
        var progressed = false;
        if (connection.receive_start == connection.receive_end) {
            const received = channel.read(channel.context, io, &connection.receive, limited(io, timeout, 25)) catch |err| switch (err) {
                error.TimedOut => Read.pending,
                else => return err,
            };
            switch (received) {
                .pending => {},
                .eof => {
                    if (connection.decoder.unfinished()) return error.TruncatedFrame;
                    connection.drop(io);
                    return .closed;
                },
                .bytes => |count| {
                    if (count == 0 or count > connection.receive.len) return error.ChannelFailed;
                    connection.receive_start = 0;
                    connection.receive_end = count;
                    progressed = true;
                },
            }
        }

        var input: []const u8 = connection.receive[connection.receive_start..connection.receive_end];
        if (input.len != 0) {
            const message = try connection.decoder.consume(&input);
            connection.receive_start = connection.receive_end - input.len;
            progressed = true;
            if (message) |received| try connection.handle(io, received);
        }
        if (connection.channel == null) return .closed;
        if (connection.closing != null) return .closing;
        const event = try connection.session.next(io, connection.view, connection.output());
        switch (event) {
            .ready => return error.DriverFailed,
            .pending => return if (progressed) .progress else .idle,
            .output => |offered| {
                const deadline = writeDeadline(io);
                if (connection.mode == .resumable)
                    try connection.sendRange(io, "output", offered.offset, offered.next, deadline);
                try connection.verifyDelivery(io);
                try connection.send(io, .binary, offered.bytes, deadline);
                try connection.recordDelivery(io, offered.next);
            },
            .gap => |gap| {
                if (connection.mode == .resumable)
                    try connection.sendRange(io, "gap", gap.after, gap.next, writeDeadline(io));
                try connection.recordDelivery(io, gap.next);
            },
            .ended => |ended| {
                const deadline = writeDeadline(io);
                try connection.verifyDelivery(io);
                try connection.sendControl(io, .{ .ended = ended.reason }, deadline);
                try connection.sendClose(io, @backingInt(ended.code), deadline);
                connection.detachViewer(io);
                connection.closing = writeDeadline(io);
                return .closing;
            },
            .close => |code| {
                try connection.finish(io, @backingInt(code));
                return .closed;
            },
        }
        return .progress;
    }

    fn handle(connection: *Connection, io: Io, message: wire.Message) Error!void {
        if (connection.closing != null) {
            if (message == .close) connection.drop(io);
            return;
        }
        switch (message) {
            .ping => |bytes| try connection.send(io, .pong, bytes, writeDeadline(io)),
            .pong => {},
            .close => |code| try connection.finish(io, if (code == 1010) 1000 else code),
            .binary => |bytes| try connection.forward(io, .{ .binary = bytes }),
            .text => |text| {
                if (connection.mode == .resumable and try connection.acknowledge(io, text)) return;
                try connection.forward(io, .{ .text = text });
            },
        }
    }

    fn forward(connection: *Connection, io: Io, input: terminal.Frame) Error!void {
        switch (try connection.session.input(io, connection.view, input, .{ .deadline = writeDeadline(io) })) {
            .accepted, .dropped => {},
            .close => |code| try connection.finish(io, @backingInt(code)),
        }
    }

    fn acknowledge(connection: *Connection, io: Io, text: []const u8) Error!bool {
        const parsed = std.json.parseFromSlice(std.json.Value, connection.allocator, text, .{}) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.UnsupportedControl,
        };
        defer parsed.deinit();
        if (parsed.value != .object) return error.UnsupportedControl;
        const fields = parsed.value.object;
        const kind = fields.get("type") orelse return error.UnsupportedControl;
        if (kind != .string) return error.UnsupportedControl;
        if (!std.mem.eql(u8, kind.string, "ack")) return false;
        if (fields.count() != 2) return error.UnsupportedControl;
        const encoded = fields.get("cursor") orelse return error.UnsupportedControl;
        if (encoded != .string) return error.InvalidCursor;
        const cursor = try Cursor.decode(encoded.string);
        if (!cursor.sameSession(connection.view.terminal_id, connection.view.incarnation)) return error.InvalidCursor;
        _ = try connection.session.acknowledge(io, connection.view, cursor.offset);
        if (connection.outstanding) |pending| {
            if (pending.offset == cursor.offset) connection.outstanding = null;
        }
        return true;
    }

    fn recordDelivery(connection: *Connection, io: Io, offset: u64) Error!void {
        if (connection.mode == .legacy) {
            _ = try connection.session.acknowledge(io, connection.view, offset);
            return;
        }
        connection.outstanding = .{
            .offset = offset,
            .expires = .fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(10) }),
        };
    }

    fn sendReady(connection: *Connection, io: Io, access: terminal.Access, cursor: Cursor) Error!void {
        try connection.verifyDelivery(io);
        if (connection.mode == .legacy) return connection.sendControl(io, .{ .ready = access }, writeDeadline(io));
        var control: [192]u8 = undefined;
        const json = std.fmt.bufPrint(&control, "{{\"type\":\"ready\",\"access\":\"{s}\",\"cursor\":\"{s}\"}}", .{
            @tagName(access), cursor.encode(),
        }) catch return error.DriverFailed;
        try connection.send(io, .text, json, writeDeadline(io));
    }

    fn sendRange(connection: *Connection, io: Io, name: []const u8, offset: u64, next: u64, deadline: Io.Clock.Timestamp) Error!void {
        const cursor: Cursor = .{
            .terminal_id = connection.view.terminal_id,
            .incarnation = connection.view.incarnation,
            .offset = next,
        };
        var control: [224]u8 = undefined;
        const json = std.fmt.bufPrint(&control, "{{\"type\":\"{s}\",\"offset\":\"{d}\",\"next\":\"{d}\",\"cursor\":\"{s}\"}}", .{
            name, offset, next, cursor.encode(),
        }) catch return error.DriverFailed;
        try connection.verifyDelivery(io);
        try connection.send(io, .text, json, deadline);
    }

    fn verifyDelivery(connection: *const Connection, io: Io) Error!void {
        try io.checkCancel();
        const authorizer = connection.authorizer;
        const grant = try authorizer.check(authorizer.context, io, connection.view.terminal_id, connection.identity);
        if (grant == .deny) return error.PermissionDenied;
    }

    fn sendControl(connection: *Connection, io: Io, control: terminal.protocol.ServerControl, deadline: Io.Clock.Timestamp) Error!void {
        var bytes: [64]u8 = undefined;
        var writer: Io.Writer = .fixed(&bytes);
        control.encode(&writer) catch return error.DriverFailed;
        try connection.send(io, .text, writer.buffered(), deadline);
    }

    fn send(connection: *Connection, io: Io, opcode: wire.Opcode, payload: []const u8, deadline: Io.Clock.Timestamp) Error!void {
        const channel = connection.channel orelse return error.ChannelFailed;
        try io.checkCancel();
        if (deadline.durationFromNow(io).raw.nanoseconds <= 0) return error.TimedOut;
        var scratch: [10]u8 = undefined;
        const head = try wire.header(&scratch, opcode, payload.len);
        try channel.write(channel.context, io, &.{ head, payload }, deadline);
    }

    fn finish(connection: *Connection, io: Io, code: ?u16) Error!void {
        defer connection.drop(io);
        try connection.sendClose(io, code, writeDeadline(io));
    }

    fn sendClose(connection: *Connection, io: Io, code: ?u16, deadline: Io.Clock.Timestamp) Error!void {
        var payload: [2]u8 = undefined;
        if (code) |status| std.mem.writeInt(u16, &payload, status, .big);
        try connection.send(io, .close, if (code == null) &.{} else &payload, deadline);
        connection.close_code = code;
    }

    fn drop(connection: *Connection, io: Io) void {
        const channel = connection.channel orelse return;
        connection.channel = null;
        connection.detachViewer(io);
        closeChannel(channel, io);
    }

    fn detachViewer(connection: *Connection, io: Io) void {
        if (!connection.attached) return;
        connection.attached = false;
        connection.session.detach(io, connection.view);
    }

    fn output(connection: *const Connection) []u8 {
        return connection.storage[max_data..];
    }
};

fn closeChannel(channel: Channel, io: Io) void {
    const before = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(before);
    channel.close(channel.context, io);
}

fn limited(io: Io, timeout: Io.Timeout, limit_ms: u32) Io.Clock.Timestamp {
    const limit: Io.Duration = .fromMilliseconds(limit_ms);
    const distance = if (timeout.toDurationFromNow(io)) |chosen|
        Io.Duration.fromNanoseconds(@min(limit.nanoseconds, chosen.raw.nanoseconds))
    else
        limit;
    return .fromNow(io, .{ .clock = .awake, .raw = distance });
}

fn writeDeadline(io: Io) Io.Clock.Timestamp {
    return limited(io, .none, 1000);
}
