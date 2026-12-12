//! An injected idempotent delivery port. Errors carry no request or credentials.
const std = @import("std");
const policy = @import("alert_policy.zig");

pub const service_id = "/notifications/AlertSink";
pub const FailureCode = enum { sink_rejected, sink_unreachable, sink_timeout, sink_misconfigured };

pub const AlertError = struct {
    pub const tag = "/notifications/AlertError";
    code: FailureCode = .sink_rejected,
    message: []const u8,
    status: ?u16 = null,
    reason: ?[]const u8 = null,
    retryable: ?bool = null,
    retry_after_ms: ?u53 = null,
};

pub const Result = union(enum) { delivered, failed: AlertError };
pub const Error = std.mem.Allocator.Error || std.Io.Cancelable;
pub const Sink = struct {
    context: ?*anyopaque,
    /// A sink deduplicates accepted sends by id if the caller loses its acknowledgement.
    deliver: *const fn (?*anyopaque, std.mem.Allocator, std.Io, []const u8, policy.Alert) Error!Result,
};
