//! A GenAI client span for one observed model call.
const std = @import("std");
const failure = @import("failure.zig");
const observation = @import("proxy_observation.zig");
const pricing = @import("pricing.zig");
const route = @import("route.zig");
const timing = @import("timing.zig");
const trace = @import("../observability/trace.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;

pub const Call = struct {
    sink: observation.Services,
    span: trace.Span,
    io: Io,
    clock: timing.Clock,
    model_id: []const u8,
    usage: route.Usage = .{},

    /// The model identity is owned by the enclosing invocation.
    pub fn start(sink: observation.Services, io: Io, clock: timing.Clock, parent: ?trace.Context, model: []const u8, provider: ?[]const u8) ?Call {
        const tracer = sink.tracer orelse return null;
        const safe_model = observation.labelValue(model) orelse "unknown";
        var buffer: [205]u8 = undefined;
        const name = std.fmt.bufPrint(&buffer, "chat {s}", .{safe_model}) catch "chat unknown";
        const span = tracer.begin(parent orelse sink.parent, .{ .name = name, .kind = .client }) catch |err| {
            sink.failed(io, .start_span, err);
            return null;
        };
        var call: Call = .{ .sink = sink, .span = span, .io = io, .clock = clock, .model_id = model };
        call.set("gen_ai.operation.name", .{ .string = "chat" });
        call.set("gen_ai.request.model", .{ .string = safe_model });
        if (observation.labelValue(provider)) |name_value| call.set("gen_ai.provider.name", .{ .string = name_value });
        return call;
    }

    pub fn event(call: *Call, allocator: Allocator, observed: route.ModelEvent) void {
        switch (observed) {
            .retry => call.usage = .{},
            .usage => |update| {
                call.usage = call.usage.merge(update);
                call.setNumber("gen_ai.usage.input_tokens", update.inputTokens);
                call.setNumber("gen_ai.usage.output_tokens", update.outputTokens);
                const at = call.clock.now(call.clock.context, call.io);
                const charge = pricing.costAt(call.sink.prices, call.usage, call.model_id, at);
                call.setNumber("gen_ai.usage.cost", if (charge) |value| value.cost_usd else null);
            },
            .settle => |value| {
                var reasons = std.json.Array.initCapacity(allocator, 1) catch |err| {
                    call.sink.failed(call.io, .span_attribute, err);
                    return;
                };
                defer reasons.deinit();
                reasons.appendAssumeCapacity(.{ .string = @tagName(value.stopReason) });
                call.set("gen_ai.response.finish_reasons", .{ .array = reasons });
                if (observation.labelValue(value.responseId)) |id| call.set("gen_ai.response.id", .{ .string = id });
                if (observation.labelValue(value.servedTier)) |tier| call.set("smithers.model.served_tier", .{ .string = tier });
                if (value.timing) |observed_at| call.timingAttributes(allocator, observed_at);
            },
            else => {},
        }
    }

    fn timingAttributes(call: *Call, allocator: Allocator, observed: *const timing.Timing) void {
        inline for (@typeInfo(timing.Timing).@"struct".field_names) |name| {
            const key = comptime stageName(name);
            if (comptime std.mem.eql(u8, name, "startedAt")) continue;
            if (comptime std.mem.eql(u8, name, "failedTries")) {
                if (observed.failedTries) |tries| {
                    var codes = std.json.Array.initCapacity(allocator, @min(tries.len, 64)) catch |err| {
                        call.sink.failed(call.io, .span_attribute, err);
                        return;
                    };
                    defer codes.deinit();
                    for (tries[0..@min(tries.len, 64)]) |record| {
                        codes.appendAssumeCapacity(.{ .string = observation.labelValue(record.code) orelse "unknown" });
                    }
                    call.set(key, .{ .array = codes });
                }
            } else if (comptime std.mem.eql(u8, name, "attempts")) {
                if (observed.attempts) |count| call.set(key, .{ .integer = count });
            } else {
                call.setNumber(key, @field(observed, name));
            }
        }
    }

    pub fn finish(call: *Call, outcome: observation.Outcome, code: ?failure.ModelErrorCode) void {
        const previous = call.io.swapCancelProtection(.blocked);
        defer _ = call.io.swapCancelProtection(previous);
        defer call.span.deinit();
        const reason: trace.Exception = .{ .name = failure.ModelError.tag, .message = @tagName(code orelse .unknown) };
        const result: trace.Exit = switch (outcome) {
            .interrupted => .interrupted,
            .failed => .{ .failure = &.{reason} },
            else => .success,
        };
        _ = call.span.end(result) catch |err| {
            call.sink.failed(call.io, .end_span, err);
            return;
        };
    }

    fn setNumber(call: *Call, key: []const u8, value: ?f64) void {
        if (value) |number| if (std.math.isFinite(number)) call.set(key, .{ .float = number });
    }

    fn set(call: *Call, key: []const u8, value: Json) void {
        _ = call.span.attribute(.{ .key = key, .value = value }) catch |err| {
            call.sink.failed(call.io, .span_attribute, err);
            return;
        };
    }
};

fn stageName(comptime field: []const u8) []const u8 {
    comptime var key: []const u8 = "smithers.model.";
    inline for (field) |byte| {
        if (std.ascii.isUpper(byte)) key = key ++ "_";
        key = key ++ .{std.ascii.toLower(byte)};
    }
    return key;
}
