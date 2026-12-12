//! Smithers chain `ScriptRunner` contract and the checked host-side bridge.
const std = @import("std");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const wire = @import("wire.zig");
const guest = @import("guest.zig");

pub const ScriptFailure = std.mem.Allocator.Error || error{
    Compile,
    Runtime,
    InvalidOutcome,
    RunnerUnavailable,
    ResourceLimit,
    InvalidFrame,
    ToolDenied,
    ToolFailed,
    ApprovalRequired,
    AuthorizeUnavailable,
    SteeringUnavailable,
    ReplayDivergence,
    InvalidJournal,
    CallUncertain,
    Canceled,
};

pub const Script = struct {
    text: []const u8,
    digest: [64]u8,

    pub fn make(digester: crypto.Digest, text: []const u8) ScriptFailure!Script {
        if (text.len > wire.max_frame) return error.ResourceLimit;
        const digest = digester.digestText(text) catch return error.InvalidOutcome;
        return .{ .text = text, .digest = digest };
    }
};

pub const Outcome = union(enum) {
    done: std.json.Value,
    to: Script,
    park: struct { code: guest.ParkCode, message: []const u8 },
};

pub const Request = struct {
    name: []const u8,
    payload: std.json.Value,
    ordinal: u32,
};

pub const Handler = struct {
    context: ?*anyopaque,
    /// Calls are serial. Implementations must honor cancellation on the
    /// supplied I/O and finish their cleanup before returning.
    call_fn: *const fn (?*anyopaque, std.mem.Allocator, std.Io, Request) ScriptFailure!std.json.Value,

    fn call(handler: Handler, arena: std.mem.Allocator, io: std.Io, request: Request) ScriptFailure!std.json.Value {
        return handler.call_fn(handler.context, arena, io, request);
    }
};

pub const Runner = struct {
    context: *const anyopaque,
    run_fn: *const fn (*const anyopaque, std.mem.Allocator, std.Io, Script, Handler) ScriptFailure!OwnedOutcome,

    pub fn run(
        runner: Runner,
        allocator: std.mem.Allocator,
        io: std.Io,
        script: Script,
        handler: Handler,
    ) ScriptFailure!OwnedOutcome {
        return runner.run_fn(runner.context, allocator, io, script, handler);
    }
};

pub const OwnedOutcome = struct {
    arena: *std.heap.ArenaAllocator,
    value: Outcome,

    pub fn deinit(outcome: *OwnedOutcome) void {
        const allocator = outcome.arena.child_allocator;
        outcome.arena.deinit();
        allocator.destroy(outcome.arena);
        outcome.* = undefined;
    }
};

/// Reads one line-framed call at a time. A failed host call ends the link.
/// The returned outcome owns the parsed result independently of the wire buffers.
pub fn exchange(
    allocator: std.mem.Allocator,
    io: std.Io,
    digester: crypto.Digest,
    read: *std.Io.Reader,
    write: *std.Io.Writer,
    handler: Handler,
    max_calls: u32,
) ScriptFailure!OwnedOutcome {
    var ordinal: u32 = 0;
    while (true) {
        try io.checkCancel();
        const line = try readLine(read) orelse return error.InvalidOutcome;
        const frame = try allocator.create(std.heap.ArenaAllocator);
        frame.* = std.heap.ArenaAllocator.init(allocator);
        errdefer {
            frame.deinit();
            allocator.destroy(frame);
        }
        const arena = frame.allocator();
        const message = try wire.parse(arena, line);
        if (message != .object or message.object.count() != 1) return error.InvalidFrame;
        if (message.object.get("outcome")) |outcome| {
            const result = try decodeOutcome(digester, outcome);
            if (try readLine(read) != null) return error.InvalidFrame;
            return .{ .arena = frame, .value = result };
        }
        if (ordinal == max_calls) return error.ResourceLimit;
        const call = message.object.get("call") orelse return error.InvalidFrame;
        if (call != .object) return error.InvalidFrame;
        const name = call.object.get("name") orelse return error.InvalidFrame;
        if (name != .string or name.string.len == 0 or name.string.len > 256) return error.InvalidFrame;
        const payload = call.object.get("payload") orelse .null;
        try io.checkCancel();
        const result = try handler.call(arena, io, .{ .name = name.string, .payload = payload, .ordinal = ordinal });
        try io.checkCancel();
        try respond(arena, write, result);
        frame.deinit();
        allocator.destroy(frame);
        ordinal += 1;
    }
}

fn readLine(read: *std.Io.Reader) ScriptFailure!?[]const u8 {
    if (read.takeDelimiter('\n') catch |err| switch (err) {
        error.ReadFailed => return error.Runtime,
        error.StreamTooLong => return error.ResourceLimit,
    }) |line| return line;
    return null;
}

fn respond(arena: std.mem.Allocator, writer: *std.Io.Writer, value: std.json.Value) ScriptFailure!void {
    const bytes = canonical.serialize(arena, value) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.ToolFailed,
    };
    if (bytes.len > wire.max_frame) return error.ResourceLimit;
    _ = wire.parse(arena, bytes) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.ToolFailed,
    };
    writer.writeAll(bytes) catch return error.Runtime;
    writer.writeByte('\n') catch return error.Runtime;
    writer.flush() catch return error.Runtime;
}

fn decodeOutcome(digester: crypto.Digest, outcome: std.json.Value) ScriptFailure!Outcome {
    const tag = fieldString(outcome, "_tag") orelse return error.InvalidOutcome;
    if (std.mem.eql(u8, tag, "Done")) {
        if (outcome.object.get("value")) |value| return .{ .done = value };
    }
    if (std.mem.eql(u8, tag, "To")) {
        const script = outcome.object.get("script") orelse return error.InvalidOutcome;
        const text = fieldString(script, "text") orelse return error.InvalidOutcome;
        return .{ .to = try Script.make(digester, text) };
    }
    if (std.mem.eql(u8, tag, "Park")) {
        const reason = outcome.object.get("reason") orelse return error.InvalidOutcome;
        const raw_code = fieldString(reason, "code") orelse return error.InvalidOutcome;
        const code = std.meta.stringToEnum(guest.ParkCode, raw_code) orelse return error.InvalidOutcome;
        const message = fieldString(reason, "message") orelse return error.InvalidOutcome;
        return .{ .park = .{ .code = code, .message = message } };
    }
    return error.InvalidOutcome;
}

fn fieldString(value: std.json.Value, field: []const u8) ?[]const u8 {
    if (value != .object) return null;
    const member = value.object.get(field) orelse return null;
    return if (member == .string) member.string else null;
}

test "bridge settles calls in order and derives the successor identity from source" {
    const Harness = struct {
        fn echo(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, request: Request) ScriptFailure!std.json.Value {
            if (!std.mem.eql(u8, request.name, "echo") or request.ordinal != 0) return error.ToolDenied;
            return request.payload;
        }
    };
    var input: std.Io.Reader = .fixed(
        "{\"call\":{\"name\":\"echo\",\"payload\":{\"b\":1,\"a\":2}}}\n" ++
            "{\"outcome\":{\"_tag\":\"To\",\"script\":{\"text\":\"next\",\"digest\":\"forged\"}}}\n",
    );
    var buffer: [128]u8 = undefined;
    var output: std.Io.Writer = .fixed(&buffer);
    const handler: Handler = .{ .context = null, .call_fn = Harness.echo };
    var result = try exchange(std.testing.allocator, std.testing.io, .standard, &input, &output, handler, 1);
    defer result.deinit();
    try std.testing.expectEqualStrings("{\"a\":2,\"b\":1}\n", output.buffered());
    const expected = try Script.make(.standard, "next");
    try std.testing.expectEqualStrings(expected.text, result.value.to.text);
    try std.testing.expectEqual(expected.digest, result.value.to.digest);
}

test "bridge refuses a call after the limit before the handler runs" {
    const Harness = struct {
        fn call(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: Request) ScriptFailure!std.json.Value {
            return error.ToolFailed;
        }
    };
    var input: std.Io.Reader = .fixed("{\"call\":{\"name\":\"echo\"}}\n");
    var output: std.Io.Writer = .fixed(&.{});
    const handler: Handler = .{ .context = null, .call_fn = Harness.call };
    try std.testing.expectError(
        error.ResourceLimit,
        exchange(std.testing.allocator, std.testing.io, .standard, &input, &output, handler, 0),
    );
}
