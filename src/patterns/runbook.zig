//! Run ordered steps, asking for approval before every step that is not safe.
const std = @import("std");
const common = @import("common.zig");
const Json = common.Json;
const Allocator = common.Allocator;

pub const Risk = enum { safe, risky, critical };
pub const OnDeny = enum { fail, skip };
/// The approval that gates a step and the step itself receive the same request.
/// `previous` is the output of the last step that ran, which excludes skipped steps.
pub const Request = struct { step: []const u8, risk: Risk, elevated: bool, input: Json, previous: ?Json };
pub const Step = struct { id: []const u8, risk: Risk, effect: common.Member(Request) };

pub const Options = struct {
    steps: []const Step,
    approve: common.Member(Request),
    on_deny: OnDeny,
};

pub fn gated(risk: Risk) bool {
    return risk != .safe;
}

pub fn elevated(risk: Risk) bool {
    return risk == .critical;
}

pub fn run(runtime: common.Runtime, input: Json, options: Options) Allocator.Error!common.Run {
    var result = try common.Run.init(runtime);
    errdefer result.deinit();
    result.exit = try execute(result.allocator(), runtime.io, input, options);
    return result;
}

fn execute(arena: Allocator, io: std.Io, input: Json, options: Options) Allocator.Error!common.Exit {
    const count = options.steps.len;
    if (count == 0) return common.refuse(.invalid_decorator, "Runbook requires at least one step");
    const ids = try arena.alloc([]const u8, count);
    for (options.steps, ids) |step, *id| id.* = step.id;
    if (try common.keyOrder(arena, ids) == null) {
        return common.refuse(.invalid_decorator, "Runbook step ids must be unique");
    }
    var ran: std.ArrayList([]const u8) = .empty;
    var outputs: std.ArrayList(Json) = .empty;
    var skipped: std.ArrayList([]const u8) = .empty;
    for (options.steps) |step| {
        const request: Request = .{
            .step = step.id,
            .risk = step.risk,
            .elevated = elevated(step.risk),
            .input = input,
            .previous = outputs.getLastOrNull(),
        };
        if (gated(step.risk)) {
            const answer = try options.approve.call(arena, io, request);
            if (answer != .success) return answer;
            if (!common.isString(answer.success, "approved")) switch (options.on_deny) {
                .fail => return .{ .schema_error = .{ .expected = "approved", .actual = answer.success } },
                .skip => {
                    try skipped.append(arena, step.id);
                    continue;
                },
            };
        }
        const exit = try step.effect.call(arena, io, request);
        if (exit != .success) return exit;
        try ran.append(arena, step.id);
        try outputs.append(arena, exit.success);
    }
    return .{ .success = try common.object(arena, &.{
        .{ .name = "outputs", .value = try common.record(arena, ran.items, outputs.items) },
        .{ .name = "ran", .value = try common.strings(arena, ran.items) },
        .{ .name = "skipped", .value = try common.strings(arena, skipped.items) },
    }) };
}
