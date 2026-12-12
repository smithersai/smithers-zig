//! Scoped evaluator spans and observable delivery failures.
const std = @import("std");
const trace = @import("../observability/trace.zig");

pub const Tracing = struct {
    tracer: trace.Tracer,
    parent: ?trace.Context = null,
    diagnostic: ?Diagnostic = null,

    pub const Diagnostic = struct {
        context: ?*anyopaque,
        report: *const fn (?*anyopaque, std.Io, Stage, anyerror) void,
    };

    pub const Stage = enum { start_span, end_span };

    pub fn begin(tracing: Tracing, options: trace.Start) ?trace.Span {
        return tracing.tracer.begin(tracing.parent, options) catch |err| {
            tracing.failed(.start_span, err);
            return null;
        };
    }

    pub fn end(tracing: Tracing, span: *trace.Span, exit: trace.Exit) void {
        const io = span.io;
        const previous = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(previous);
        defer span.deinit();
        _ = span.end(exit) catch |err| {
            tracing.failed(.end_span, err);
            return;
        };
    }

    fn failed(tracing: Tracing, stage: Stage, err: anyerror) void {
        if (tracing.diagnostic) |diagnostic| {
            diagnostic.report(diagnostic.context, tracing.tracer.io, stage, err);
        } else {
            std.log.warn("eval observability {s} failed with {s}", .{ @tagName(stage), @errorName(err) });
        }
    }
};
