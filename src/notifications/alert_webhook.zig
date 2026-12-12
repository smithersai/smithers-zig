//! Alert webhook over a no-redirect, no-request-tracing HTTP service.
const std = @import("std");
const http = @import("channel_http.zig");
const policy = @import("alert_policy.zig");
const sink_model = @import("alert_sink.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const default_timeout: Io.Duration = .fromSeconds(10);
pub const Options = struct { url: http.Redacted, headers: []const http.Header = &.{}, timeout: Io.Duration = default_timeout };

pub const Webhook = struct {
    options: Options,
    transport: http.Transport,

    /// Options and credential bytes borrow stable host configuration.
    pub fn init(transport: http.Transport, options: Options) error{InvalidConfiguration}!Webhook {
        _ = try http.endpointUrl(options.url.reveal());
        for (options.headers) |header| {
            if (!http.headerName(header.name) or !http.headerValue(header.value.reveal())) return error.InvalidConfiguration;
        }
        return .{ .options = options, .transport = transport };
    }

    pub fn service(webhook: *Webhook) sink_model.Sink {
        return .{ .context = webhook, .deliver = deliver };
    }

    fn deliver(context: ?*anyopaque, arena: Allocator, io: Io, id: []const u8, alert: policy.Alert) sink_model.Error!sink_model.Result {
        const webhook: *const Webhook = @ptrCast(@alignCast(context orelse return .{
            .failed = .{ .code = .sink_misconfigured, .message = "Alert webhook is unavailable" },
        }));
        const actual = try policy.alertId(arena, alert);
        if (!std.mem.eql(u8, id, actual) or !http.headerValue(id)) return .{
            .failed = .{ .code = .sink_rejected, .message = "Alert webhook rejected an invalid alert identity" },
        };
        var outgoing: std.ArrayList(http.Header) = .empty;
        for (webhook.options.headers) |header| {
            if (!std.ascii.eqlIgnoreCase(header.name, "idempotency-key")) try outgoing.append(arena, header);
        }
        try outgoing.append(arena, .{ .name = "idempotency-key", .value = .init(id) });
        var body: Io.Writer.Allocating = .init(arena);
        defer body.deinit();
        std.json.Stringify.value(.{
            .runId = alert.run_id,
            .condition = alert.condition,
            .since = alert.since,
            .opening = alert.opening,
            .firedAt = alert.fired_at,
            .reminder = alert.reminder,
            .severity = alert.severity,
            .coalescingKey = alert.coalescing_key,
            .summary = alert.summary,
            .owner = alert.owner,
            .runbook = alert.runbook,
            .alertId = id,
        }, .{ .emit_null_optional_fields = false }, &body.writer) catch return error.OutOfMemory;
        const timeout: Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = webhook.options.timeout } };
        const response = webhook.transport.send(webhook.transport.context, arena, io, .{
            .url = webhook.options.url,
            .headers = outgoing.items,
            .body = body.written(),
            .limit = 0,
        }, timeout) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Canceled => return error.Canceled,
            error.Unreachable => return .{ .failed = .{ .code = .sink_unreachable, .message = "Alert webhook could not be reached" } },
            error.Timeout => return .{ .failed = .{ .code = .sink_timeout, .message = try std.fmt.allocPrint(arena, "Alert webhook did not answer within {d} ms", .{webhook.options.timeout.toMilliseconds()}) } },
        };
        if (response.status >= 200 and response.status < 300) return .delivered;
        return .{ .failed = .{
            .code = .sink_rejected,
            .status = response.status,
            .message = try std.fmt.allocPrint(arena, "Alert webhook answered {d}", .{response.status}),
        } };
    }
};
