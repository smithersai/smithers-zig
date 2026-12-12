//! Converts stable alert pages into provider messages and typed sink outcomes.
const std = @import("std");
const crypto = @import("../crypto.zig");
const calendar = @import("../triggers/calendar.zig");
const channels = @import("channels.zig");
const policy = @import("alert_policy.zig");
const sink_model = @import("alert_sink.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = policy.Error || error{DigestFailed};
pub const maximum_part_length = 150;
pub const ChannelSink = struct {
    channels: channels.Channels,
    destination: channels.Destination,
    digest: crypto.Digest,

    pub fn service(sink: *ChannelSink) sink_model.Sink {
        return .{ .context = sink, .deliver = deliver };
    }

    fn deliver(context: ?*anyopaque, arena: Allocator, io: Io, id: []const u8, alert: policy.Alert) sink_model.Error!sink_model.Result {
        const sink: *const ChannelSink = @ptrCast(@alignCast(context orelse return .{
            .failed = .{ .code = .sink_misconfigured, .message = "Alert delivery channel is unavailable" },
        }));
        if (!std.mem.eql(u8, id, try policy.alertId(arena, alert))) return .{
            .failed = .{ .code = .sink_rejected, .message = "Alert channel rejected an invalid alert identity" },
        };
        const message = messageOf(arena, sink.digest, alert) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .{ .failed = .{ .code = .sink_misconfigured, .message = "Alert could not be formatted for delivery" } },
        };
        const result = try sink.channels.send(arena, arena, io, sink.destination, message);
        return switch (result) {
            .sent => .delivered,
            .failed => |failure| .{ .failed = .{
                .code = switch (failure.code) {
                    .@"unreachable" => .sink_unreachable,
                    .timeout => .sink_timeout,
                    .unavailable, .rate_limited => .sink_rejected,
                },
                .message = try channelMessage(arena, failure.channel),
                .reason = failure.reason orelse @tagName(failure.code),
                .status = failure.status,
                .retry_after_ms = failure.retry_after_ms,
            } },
            .refused => |failure| .{ .failed = .{
                .code = .sink_rejected,
                .message = try channelMessage(arena, failure.channel),
                .reason = failure.reason orelse @tagName(failure.code),
                .status = failure.status,
                .retryable = if (failure.code == .unconfigured) null else false,
            } },
        };
    }
};

fn channelMessage(arena: Allocator, channel: channels.Channel) Allocator.Error![]const u8 {
    return std.fmt.allocPrint(arena, "The {s} channel did not take the alert", .{@tagName(channel)});
}

/// Subject, text, and stable idempotency key belong to the result arena.
pub fn messageOf(arena: Allocator, digest: crypto.Digest, alert: policy.Alert) Error!channels.Message {
    const exact_id = try policy.alertId(arena, alert);
    const id = if (exact_id.len <= 256) exact_id else id: {
        const hex = digest.digest(exact_id) catch return error.DigestFailed;
        break :id try std.mem.concat(arena, u8, &.{ "alert:", &hex });
    };
    const condition = try part(arena, alert.condition);
    const subject = if (alert.reminder) |repeat|
        try std.fmt.allocPrint(arena, "[{s}] {s} (reminder {d})", .{ @tagName(alert.severity), condition, repeat })
    else
        try std.fmt.allocPrint(arena, "[{s}] {s}", .{ @tagName(alert.severity), condition });

    const since = calendar.iso(arena, alert.since) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidPolicy,
    };
    var first = alert;
    first.reminder = null;
    const acknowledgement = try part(arena, try policy.alertId(arena, first));
    var response: Io.Writer.Allocating = .init(arena);
    defer response.deinit();
    if (alert.summary) |summary| response.writer.print("{s}\n", .{summary}) catch return error.OutOfMemory;
    response.writer.print("Run: {s}\nSince: {s}\n", .{ try part(arena, alert.run_id), since }) catch return error.OutOfMemory;
    if (alert.owner) |owner| response.writer.print("Owner: {s}\n", .{try part(arena, owner)}) catch return error.OutOfMemory;
    if (alert.runbook) |runbook| response.writer.print("Runbook: {s}\n", .{try part(arena, runbook)}) catch return error.OutOfMemory;
    response.writer.print("Alert: {s}", .{acknowledgement}) catch return error.OutOfMemory;
    return .{ .id = id, .subject = subject, .text = try response.toOwnedSlice() };
}

fn part(arena: Allocator, input: []const u8) Error![]const u8 {
    const prefix = try policy.truncated(input, maximum_part_length);
    return if (prefix.len == input.len) input else std.mem.concat(arena, u8, &.{ prefix, "…" });
}
