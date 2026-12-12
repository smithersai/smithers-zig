//! The system rendezvous action awaits a deferred scoped to its own execution.
const std = @import("std");
const deferred = @import("durable_deferred.zig");
const effect = @import("effect_exit.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const tag = "system/wait-for";
pub const namespace = "WaitFor/";
pub const Error = deferred.DeferredError || Port.Error;

pub const WaitForRequestInvalid = struct {
    pub const tag = "@smthrs/flow/WaitForRequestInvalid";
    pub const Code = enum { missing_target, ambiguous_target, malformed_token, foreign_execution };

    code: Code,
    message: []const u8,
};

pub const Payload = struct { name: ?[]const u8 = null, token: ?[]const u8 = null };
pub const Invocation = struct { flow: []const u8, execution: []const u8 };

pub const Waiting = struct { reason: []const u8 = "event", token: []u8 };
pub const Attempt = struct { address: deferred.Address, waiting: Waiting };
pub const Port = struct {
    context: ?*anyopaque,
    /// Returns an owned persisted Exit, or absence when this invocation should park.
    /// The durable host consumes the first observation while preserving replay.
    await_result: *const fn (?*anyopaque, Allocator, Io, Attempt) Port.Error!?effect.OwnedExit,

    pub const Error = Allocator.Error || Io.Cancelable || error{
        StoreUnavailable,
        CommitUncertain,
        InvalidWaitState,
        FenceLost,
    };
};

pub const Outcome = union(enum) {
    waiting: Waiting,
    /// Includes persisted failure causes so an interrupt remains a settled failure.
    settled: effect.OwnedExit,
    invalid: WaitForRequestInvalid,

    pub fn deinit(outcome: *Outcome, allocator: Allocator) void {
        switch (outcome.*) {
            .waiting => |waiting| allocator.free(waiting.token),
            .settled => |*exit| exit.deinit(),
            .invalid => |failure| allocator.free(failure.message),
        }
        outcome.* = undefined;
    }
};

pub fn deferredName(allocator: Allocator, name: []const u8) Allocator.Error![]u8 {
    return std.mem.concat(allocator, u8, &.{ namespace, name });
}

pub fn drive(allocator: Allocator, io: Io, port: Port, invocation: Invocation, payload: Payload) Error!Outcome {
    if (payload.name != null and payload.token != null) return invalid(
        allocator,
        .ambiguous_target,
        tag ++ " was called with both \"token\" and \"name\". A wait names one wait point: a name relative to this execution, or an absolute token.",
        .{},
    );
    var parsed: ?deferred.TokenParsed = null;
    defer if (parsed) |*value| value.deinit();
    var named: ?[]u8 = null;
    defer if (named) |value| allocator.free(value);
    if (payload.name) |name| {
        named = try deferredName(allocator, name);
    } else if (payload.token) |token| {
        parsed = deferred.TokenParsed.parse(allocator, token) catch |err| switch (err) {
            error.MalformedToken => return invalid(
                allocator,
                .malformed_token,
                tag ++ " was called with a token that is not a durable deferred token. The token must encode a JSON tuple of three strings.",
                .{},
            ),
            else => |cause| return cause,
        };
        const supplied = parsed.?.address;
        if (!std.mem.eql(u8, supplied.flow_name, invocation.flow) or !std.mem.eql(u8, supplied.execution_id, invocation.execution))
            return invalid(
                allocator,
                .foreign_execution,
                tag ++ " was called with a token addressed to flow \"{s}\" in execution \"{s}\", but it is running as flow \"{s}\" in execution \"{s}\". A durable deferred result is recorded against the execution that owns it, so only that execution can await it.",
                .{ supplied.flow_name, supplied.execution_id, invocation.flow, invocation.execution },
            );
    } else return invalid(allocator, .missing_target, tag ++ " was called with neither \"token\" nor \"name\", so there is no wait point to await.", .{});
    if (invocation.flow.len == 0 or invocation.execution.len == 0) return error.InvalidWaitState;
    const address: deferred.Address = .{
        .flow_name = invocation.flow,
        .execution_id = invocation.execution,
        .deferred_name = named orelse parsed.?.address.deferred_name,
    };
    const token = try address.encode(allocator);
    errdefer allocator.free(token);
    const pending: Waiting = .{ .token = token };
    try io.checkCancel();
    if (try port.await_result(port.context, allocator, io, .{ .address = address, .waiting = pending })) |exit| {
        var settled = exit;
        errdefer settled.deinit();
        try validateExit(settled.value);
        allocator.free(token);
        return .{ .settled = settled };
    }
    return .{ .waiting = pending };
}

pub fn validateExit(exit: effect.Exit) Port.Error!void {
    if (exit == .value or (exit == .success and exit.success == null)) return error.InvalidWaitState;
}

fn invalid(allocator: Allocator, code: WaitForRequestInvalid.Code, comptime fmt: []const u8, args: anytype) Error!Outcome {
    return .{ .invalid = .{ .code = code, .message = try std.fmt.allocPrint(allocator, fmt, args) } };
}

test "WaitFor reflects payload errors before observing a foreign or malformed token" {
    const Host = struct {
        fn unexpected(_: ?*anyopaque, _: Allocator, _: Io, _: Attempt) Port.Error!?effect.OwnedExit {
            return error.InvalidWaitState;
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const port: Port = .{ .context = null, .await_result = Host.unexpected };
    const invocation: Invocation = .{ .flow = "Flow", .execution = "run" };
    const token = try (deferred.Address{ .flow_name = "Other", .execution_id = "run", .deferred_name = "WaitFor/gate" }).encode(allocator);
    defer allocator.free(token);
    var foreign = try drive(allocator, io, port, invocation, .{ .token = token });
    defer foreign.deinit(allocator);
    try std.testing.expectEqual(.foreign_execution, foreign.invalid.code);
    var ambiguous = try drive(allocator, io, port, invocation, .{ .name = "gate", .token = token });
    defer ambiguous.deinit(allocator);
    try std.testing.expectEqual(.ambiguous_target, ambiguous.invalid.code);
    var malformed = try drive(allocator, io, port, invocation, .{ .token = "bad!" });
    defer malformed.deinit(allocator);
    try std.testing.expectEqual(.malformed_token, malformed.invalid.code);
    var absent = try drive(allocator, io, port, invocation, .{});
    defer absent.deinit(allocator);
    try std.testing.expectEqual(.missing_target, absent.invalid.code);
}
