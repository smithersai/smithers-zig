//! Public descriptions selected from typed model and worker failures.
const std = @import("std");
const calendar = @import("../triggers/calendar.zig");
const canonical = @import("../canonical.zig");
const classifier = @import("classifier.zig");
const evaluator = @import("evaluator.zig");
const faults = @import("../flow_fault.zig");
const model = @import("failure.zig");
const timing = @import("timing.zig");
const timezone = @import("../triggers/timezone.zig");
const trigger_error = @import("../triggers/common.zig").Error;

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Record = std.json.ObjectMap;
const epoch_limit_ms: f64 = 8_640_000_000_000_000;
pub const Error = canonical.CanonicalError || trigger_error;
pub const Action = enum { @"resume", @"switch-model", wait, details };
pub const Description = struct { headline: []const u8, fault: faults.Class, line: []const u8, actions: []const Action };

const resume_first = &[_]Action{ .@"resume", .@"switch-model", .details };
const switch_first = &[_]Action{ .@"switch-model", .@"resume", .details };
const resume_wait = &[_]Action{ .@"resume", .@"switch-model", .wait, .details };
const switch_wait = &[_]Action{ .@"switch-model", .@"resume", .wait, .details };
const resume_details = &[_]Action{ .@"resume", .details };

const Copy = struct {
    headline: []const u8,
    line: []const u8,
    actions: []const Action = resume_first,

    fn result(copy: Copy, fault: faults.Class) Description {
        return .{ .headline = copy.headline, .fault = fault, .line = copy.line, .actions = copy.actions };
    }
};

const model_copy: std.enums.EnumArray(model.ModelErrorCode, Copy) = .init(.{
    .invalid_request = .{ .headline = "Model rejected the request", .line = "Change the request and resume." },
    .context_overflow = .{ .headline = "Model context is full", .line = "Shorten the context and resume." },
    .no_route = .{ .headline = "Model route unavailable", .line = "Choose another model.", .actions = switch_first },
    .authentication = .{ .headline = "Model sign-in required", .line = "Sign in and resume." },
    .rate_limited = .{ .headline = "usage limit reached", .line = "Wait for the provider reset.", .actions = resume_wait },
    .quota_exceeded = .{ .headline = "quota exhausted", .line = "Restore account quota and resume.", .actions = switch_first },
    .out_of_credit = .{ .headline = "Hosted credit exhausted", .line = "Add credit and resume.", .actions = switch_first },
    .content_policy = .{ .headline = "Model declined the request", .line = "Change the request and resume." },
    .provider_internal = .{ .headline = "Model service failed", .line = "The provider had a problem." },
    .transport = .{ .headline = "Model connection failed", .line = "The connection closed before a response." },
    .call_timeout = .{ .headline = "Model call timed out", .line = "The response took too long." },
    .invalid_provider_output = .{ .headline = "Model response was invalid", .line = "Choose another model or resume." },
    .unknown = .{ .headline = "Model call failed", .line = "The provider did not give a usable response." },
});

const harness_copy: std.StaticStringMap(Copy) = .initComptime(.{
    .{ "assembly_failed", Copy{ .headline = "Worker setup failed", .line = "The worker could not start." } },
    .{ "incompatible_journal", Copy{ .headline = "Worker history could not load", .line = "The saved run could not be read." } },
    .{ "render_failed", Copy{ .headline = "Worker output failed", .line = "The worker could not render its result." } },
    .{ "model_failed", Copy{ .headline = "Model call failed", .line = "The model did not complete." } },
    .{ "engine_failed", Copy{ .headline = "Worker engine stopped", .line = "The worker engine failed." } },
    .{ "read_only_cap", Copy{ .headline = "Worker stopped at its read limit", .line = "Resume after narrowing the task." } },
    .{ "realm_exhausted", Copy{ .headline = "Worker ran out of memory", .line = "Resume with the work split into smaller pieces." } },
    .{ "completion_unjudged", Copy{ .headline = "Worker result could not be checked", .line = "The result was not verified." } },
    .{ "completion_incomplete", Copy{ .headline = "Worker left work unfinished", .line = "Resume to finish it." } },
    .{ "claim_unproven", Copy{ .headline = "Worker claim was unproven", .line = "The worker could not verify its claim." } },
    .{ "suspended", Copy{ .headline = "Worker paused", .line = "Resume when ready." } },
});

const named_copy = [_]struct { tag: []const u8, copy: Copy }{
    .{ .tag = "FramesExhausted", .copy = .{ .headline = "Worker ran out of frames", .line = "It stopped without an answer." } },
    .{ .tag = "/harness/CellTurn/RepeatedFailure", .copy = .{ .headline = "Worker repeated one failure", .line = "It stopped after five identical frames." } },
    .{ .tag = "@smthrs/flow/HumanTaskFailed/rejected", .copy = .{ .headline = "Answer rejected", .line = "The person did not accept the answer.", .actions = resume_details } },
    .{ .tag = "@smthrs/flow/HumanTaskFailed/timeout", .copy = .{ .headline = "No answer in time", .line = "Nobody answered before the deadline.", .actions = resume_details } },
};

const providers: std.StaticStringMap([]const u8) = .initComptime(.{
    .{ "anthropic", "Anthropic" },   .{ "cerebras", "Cerebras" }, .{ "claude-code", "Claude Code" },
    .{ "gemini", "Gemini" },         .{ "moonshot", "Kimi" },     .{ "openai", "OpenAI" },
    .{ "openrouter", "OpenRouter" },
});

const harness_tag = "/harness/HarnessError";
const budget_tag = "flows/agent/BudgetExceeded";
const skipped_tag = "flows/agent/Skipped";
const unresolved_tag = "@smthrs/agent/Seat/SeatUnresolved";
const unrouted_tag = "@smthrs/agent/Seat/SeatUnrouted";

pub fn provider(seat: ?[]const u8) []const u8 {
    const route = seat orelse return "Model";
    const end = std.mem.findScalar(u8, route, ':') orelse route.len;
    return providers.get(route[0..end]) orelse "Model";
}

/// Provider-free headline for a typed failure crossing a model host boundary.
pub fn modelHeadline(code: model.ModelErrorCode) []const u8 {
    return switch (code) {
        .rate_limited => "Model usage limit reached",
        .quota_exceeded => "Model quota exhausted",
        else => model_copy.get(code).headline,
    };
}

pub const Context = struct {
    registry: *faults.Registry,
    io: Io,
    clock: timing.Clock,
    zone: timezone.Zone,
    /// Bun's en-US formatter includes “at”. Node's uses a comma that the
    /// source removes. Choose the layout used by the presenting host.
    date_layout: enum { at, space } = .at,

    /// The caller's arena owns any dynamic copy. Static copy needs no cleanup.
    pub fn describe(context: Context, arena: Allocator, source: faults.Source, seat: ?[]const u8) Error!Description {
        const class = try context.registry.classOf(source);
        var walk: faults.Walk = .init(source);
        var found: ?Record = null;
        var budget: ?Record = null;
        var unresolved: ?Record = null;
        var unrouted: ?Record = null;
        var evaluation: ?Record = null;
        var named: ?Copy = null;
        while (walk.next()) |record| {
            const tag = string(record, "_tag") orelse continue;
            if (equal(tag, model.ModelError.tag) or equal(tag, harness_tag)) found = record;
            if (equal(tag, budget_tag)) budget = record;
            if (equal(tag, skipped_tag)) {
                if (record.get("budget")) |wrapped| budget = switch (wrapped) {
                    .object => |value| value,
                    .array => .empty,
                    else => budget,
                };
            }
            if (equal(tag, unresolved_tag)) unresolved = record;
            if (equal(tag, unrouted_tag)) unrouted = record;
            if (equal(tag, evaluator.EvaluatorError.type_id) or equal(tag, classifier.ClassifierError.type_id)) evaluation = record;
            if (namedCause(tag, string(record, "code"))) |copy| named = copy;
        }
        if (named) |copy| return copy.result(class);
        if (unresolved) |record| return (Copy{
            .headline = "Model sign-in required",
            .line = if (message(record)) |line| try excerpt(arena, line) else "Sign in and resume.",
        }).result(class);
        if (unrouted) |record| return (Copy{
            .headline = "Model could not be chosen",
            .line = try routerLine(arena, record),
            .actions = switch_first,
        }).result(class);
        if (budget) |record| return (try budgetCopy(arena, record)).result(class);
        if (evaluation) |record| {
            if (try evaluatorLine(arena, record)) |line| return (Copy{
                .headline = "Worker result could not be checked",
                .line = line,
                .actions = resume_details,
            }).result(class);
        }
        if (found) |record| {
            const tag = string(record, "_tag").?;
            if (string(record, "code")) |name| {
                if (equal(tag, model.ModelError.tag)) {
                    if (std.meta.stringToEnum(model.ModelErrorCode, name)) |code|
                        return (try context.modelCopy(arena, record, code, seat)).result(class);
                } else if (harness_copy.get(name)) |copy| return copy.result(class);
            }
        }
        return (Copy{ .headline = "Worker stopped unexpectedly", .line = "The worker stopped before finishing." }).result(class);
    }

    fn modelCopy(context: Context, arena: Allocator, record: Record, code: model.ModelErrorCode, seat: ?[]const u8) Error!Copy {
        var copy = model_copy.get(code);
        if (code == .rate_limited or code == .quota_exceeded) {
            const route = string(record, "seat") orelse string(record, "route") orelse seat;
            copy.headline = try std.fmt.allocPrint(arena, "{s} {s}", .{ provider(route), copy.headline });
        }
        const retry = number(record, "retryAfterMillis");
        const reset = number(record, "resetAtEpochMillis");
        if (reset) |at| {
            copy.line = try context.resetLine(arena, at);
        } else if (retry) |delay| {
            const now: f64 = @floatFromInt(context.clock.now(context.clock.context, context.io));
            copy.line = try context.resetLine(arena, now + delay);
        }
        const quota_scope = if (string(record, "quotaScope")) |scope| std.meta.stringToEnum(model.QuotaScope, scope) else null;
        if (code == .quota_exceeded and !model.terminalRefusal(code, status(record, "httpStatus"), quota_scope, reset != null or retry != null))
            copy.actions = switch_wait;
        return copy;
    }

    fn resetLine(context: Context, arena: Allocator, time: f64) Error![]const u8 {
        const millis = timeClip(time) orelse return "Resets Invalid Date.";
        const unix = @divFloor(millis, 1000);
        const local = unix + try context.zone.at(unix);
        const date = calendar.dateFromDay(@divFloor(local, 86400));
        const months = [_][]const u8{ "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
        const hour: u8 = @intCast(@divFloor(@mod(local, 86400), 3600));
        const minute: u8 = @intCast(@mod(@divFloor(local, 60), 60));
        return std.fmt.allocPrint(arena, "Resets {s} {d}{s}{d:0>2}:{d:0>2}.", .{
            months[date.month - 1], date.day, if (context.date_layout == .at) " at " else " ", hour, minute,
        });
    }
};

fn namedCause(tag: []const u8, code: ?[]const u8) ?Copy {
    if (code) |name| for (named_copy) |entry| {
        if (entry.tag.len > tag.len and entry.tag[tag.len] == '/' and
            std.mem.startsWith(u8, entry.tag, tag) and equal(entry.tag[tag.len + 1 ..], name)) return entry.copy;
    };
    for (named_copy) |entry| if (equal(entry.tag, tag)) return entry.copy;
    return null;
}

fn routerLine(arena: Allocator, record: Record) Allocator.Error![]const u8 {
    const reason = string(record, "reason") orelse "";
    if (equal(reason, "no_candidates")) return "No model is set up to route to.";
    if (equal(reason, "interrupted")) return "Choosing a model was interrupted.";
    const text = message(record);
    if (equal(reason, "unconfigured")) return if (text) |line| excerpt(arena, line) else "No model router is set up.";
    if (text) |raw| {
        if (std.meta.stringToEnum(evaluator.EvaluatorErrorCode, reason)) |code| {
            const failure: evaluator.EvaluatorError = .{ .code = code, .message = raw };
            return excerpt(arena, try failure.publicMessage(arena));
        }
    }
    return "The model router could not pick a model.";
}

fn evaluatorLine(arena: Allocator, record: Record) Allocator.Error!?[]const u8 {
    const code = std.meta.stringToEnum(evaluator.EvaluatorErrorCode, string(record, "code") orelse return null) orelse return null;
    const text = string(record, "message") orelse return null;
    const failure: evaluator.EvaluatorError = .{
        .code = code,
        .message = try arena.dupe(u8, text),
        .status = status(record, "status"),
        .resetAtEpochMillis = if (number(record, "resetAtEpochMillis")) |at| timeClip(at) else null,
    };
    return try failure.publicMessage(arena);
}

fn budgetCopy(arena: Allocator, record: Record) Error!Copy {
    const scope = string(record, "scope") orelse "";
    const used = number(record, "used");
    const max = number(record, "max");
    var copy: Copy = .{ .headline = "", .line = "The run spent its budget.", .actions = resume_details };
    if (equal(scope, "usd")) {
        copy.headline = "Spend budget reached";
        if (used != null and max != null) copy.line = try std.fmt.allocPrint(arena, "${s} of ${s} used.", .{
            try fixedCents(arena, used.?), try fixedCents(arena, max.?),
        });
        return copy;
    }
    const daily = equal(scope, "daily");
    const tokens = !equal(scope, "latency");
    copy.headline = if (daily) "Daily token cap reached" else if (tokens) "Token budget reached" else "Time budget reached";
    if (used != null and max != null) {
        const down = @floor(used.?);
        const rounded = if (used.? - down >= 0.5) down + 1 else down;
        copy.line = try std.fmt.allocPrint(arena, "{s} of {s} {s} used{s}.", .{
            try numberText(arena, rounded), try numberText(arena, max.?), if (tokens) "tokens" else "ms", if (daily) " today" else "",
        });
    }
    return copy;
}

fn fixedCents(arena: Allocator, value: f64) Error![]const u8 {
    if (!std.math.isFinite(value) or @abs(value) >= 1e21) return numberText(arena, value);
    // Widen before multiplying so binary64's exact value decides ties as in toFixed.
    const scaled = @as(f128, @abs(value)) * 100;
    const cents: u128 = @intFromFloat(@floor(scaled + 0.5));
    return std.fmt.allocPrint(arena, "{s}{d}.{d:0>2}", .{ if (value < 0) "-" else "", cents / 100, cents % 100 });
}

fn numberText(arena: Allocator, value: f64) Error![]const u8 {
    if (std.math.isNan(value)) return "NaN";
    if (std.math.isInf(value)) return if (value < 0) "-Infinity" else "Infinity";
    return canonical.serialize(arena, .{ .float = value });
}

fn excerpt(arena: Allocator, text: []const u8) Allocator.Error![]const u8 {
    if (!std.unicode.wtf8ValidateSlice(text)) return "\u{fffd}";
    var iter: std.unicode.Wtf8Iterator = .{ .bytes = text, .i = 0 };
    var units: usize = 0;
    while (units < 240) {
        const before = iter.i;
        const point = iter.nextCodepoint() orelse break;
        units += if (point > 0xffff) @as(usize, 2) else 1;
        if (units > 240) {
            var surrogate: [3]u8 = undefined;
            const length = std.unicode.wtf8Encode(0xd800 + ((point - 0x10000) >> 10), &surrogate) catch return "\u{fffd}";
            return std.mem.concat(arena, u8, &.{ text[0..before], surrogate[0..length] });
        }
    }
    return arena.dupe(u8, text[0..iter.i]);
}

fn timeClip(time: f64) ?i64 {
    if (!std.math.isFinite(time) or @abs(time) > epoch_limit_ms) return null;
    return @intFromFloat(time);
}

fn message(record: Record) ?[]const u8 {
    const text = string(record, "message") orelse return null;
    return if (text.len == 0) null else text;
}

fn string(record: Record, key: []const u8) ?[]const u8 {
    const value = record.get(key) orelse return null;
    return if (value == .string) value.string else null;
}

fn number(record: Record, key: []const u8) ?f64 {
    return switch (record.get(key) orelse return null) {
        .integer => |value| @floatFromInt(value),
        .float => |value| value,
        .number_string => |value| std.fmt.parseFloat(f64, value) catch return null,
        else => null,
    };
}

fn status(record: Record, key: []const u8) ?u16 {
    const value = number(record, key) orelse return null;
    if (!(value >= 0 and value <= std.math.maxInt(u16)) or @trunc(value) != value) return null;
    return @intFromFloat(value);
}

fn equal(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}

test {
    _ = @import("failure_copy_conformance.zig");
}
