//! Trigger admission, civil-time evaluation, and transactional scheduling rules.
const std = @import("std");
const canonical = @import("canonical.zig");
const common = @import("triggers/common.zig");
const policies = @import("triggers/schedule.zig");
const cron = @import("triggers/cron.zig");
const binding = @import("triggers/binding.zig");
const store = @import("triggers/store.zig");
const scheduler = @import("triggers/scheduler.zig");
const host = @import("triggers/host.zig");
const Json = std.json.Value;
const Allocator = std.mem.Allocator;

pub const Clock = common.Clock;
pub const Error = common.Error;
pub const TriggerError = common.TriggerError;
pub const TriggerErrorCode = common.Code;
pub const Admission = common.Admission;
pub const Timezone = @import("triggers/timezone.zig");
pub const SystemTimezone = @import("triggers/timezone_fs.zig").System;
pub const SystemTimezoneOptions = @import("triggers/timezone_fs.zig").Options;
pub const ClaimDecision = @import("triggers/claim.zig");
pub const On = binding.On;
pub const Binding = binding.Binding;
pub const SqlStore = store.SqlStore(@import("database.zig"), @import("crypto.zig"), Trigger);
pub const Registration = store.Registration;
pub const Scheduler = scheduler.Service(SqlStore);
pub const SchedulerFor = scheduler.Service;
pub const SchedulerHost = host.Host(Scheduler);
pub const SchedulerHostFor = host.Host;
pub const SchedulerHostOptions = host.Options;
pub const SchedulerHostObserver = host.Observer;
pub const SchedulerWake = host.Wake;
pub const SchedulerRoundStore = host.RoundStore;
pub const SchedulerLease = host.Lease;
pub const SchedulerLeaseClaim = host.Claim;
pub const SchedulerCheckpoint = host.Checkpoint;
pub const scheduler_tick_tag = host.tag;
pub const SchedulerSqlStore = @import("triggers/host_store.zig").SqlStore;
pub const schedulerTickExecutionId = host.tickExecutionId;
pub const SchedulerOptions = scheduler.Options;
pub const SchedulerObserver = scheduler.Observer;
pub const Runner = scheduler.Runner;
pub const RunState = scheduler.RunState;
pub const StartInput = scheduler.StartInput;
pub const Ticked = scheduler.Ticked;
pub const idempotencyKey = scheduler.idempotencyKey;

pub const testing = struct {
    pub fn sqliteConformance(allocator: Allocator, io: std.Io, library: []const u8) !void {
        try @import("triggers/store_conformance.zig").sqliteConformance(
            SqlStore,
            @import("database.zig"),
            @import("database_sqlite.zig"),
            allocator,
            io,
            library,
        );
        try @import("triggers/scheduler_conformance.zig").sqliteConformance(
            SqlStore,
            @import("database.zig"),
            @import("database_sqlite.zig"),
            allocator,
            io,
            library,
        );
    }

    pub fn sqliteHostConformance(allocator: Allocator, io: std.Io, library: []const u8) !void {
        try @import("triggers/host_conformance.zig").sqliteConformance(SqlStore, allocator, io, library);
    }
};

pub const Cron = cron.Cron;
pub const Schedule = policies.Schedule;
pub const Services = policies.Services;
pub const CatchUp = policies.CatchUp;
pub const Overlap = policies.Overlap;
pub const Action = policies.Action;
pub const OverlapState = policies.OverlapState;
pub const RegisteredSchedule = policies.Registered;
pub const Due = policies.Due;
pub const decideOverlap = policies.decideOverlap;
pub const pendingAfter = policies.pendingAfter;
pub const catchUpOccurrences = policies.catchUpOccurrences;
pub const dueOccurrences = policies.due;
pub const max_occurrences = cron.max_occurrences;
pub const max_catch_up_limit = policies.max_catch_up_limit;

pub const Trigger = struct {
    id: []const u8,
    flow_id: []const u8,
    input: Json,
    schedule: Schedule,
    enabled: bool,

    /// Admitted text and JSON borrow from the input. A store snapshots them at registration.
    pub fn make(allocator: Allocator, services: Services, value: Json) Error!Admission(Trigger) {
        if (value != .object) return refuse(null, "Expected a trigger object");
        const id = policies.text(value.object.get("id")) orelse return refuse("id", "Expected a non-empty trigger id");
        const flow = policies.text(value.object.get("flowId")) orelse return refuse("flowId", "Expected a flow id");
        const input = value.object.get("input") orelse return refuse("input", "Expected JSON input");
        var scratch: [512]u8 = undefined;
        var discard: std.Io.Writer.Discarding = .init(&scratch);
        canonical.write(allocator, &discard.writer, input) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return refuse("input", "Expected JSON input"),
        };
        const enabled = value.object.get("enabled") orelse return refuse("enabled", "Expected a boolean");
        if (enabled != .bool) return refuse("enabled", "Expected a boolean");
        const schedule = try Schedule.decode(services, value, .invalid_trigger);
        if (schedule == .refused) return .{ .refused = schedule.refused };
        return .{ .admitted = .{
            .id = id,
            .flow_id = flow,
            .input = input,
            .schedule = schedule.admitted,
            .enabled = enabled.bool,
        } };
    }

    fn refuse(path: ?[]const u8, message: []const u8) Admission(Trigger) {
        return .{ .refused = .{ .code = .invalid_trigger, .path = path, .message = message } };
    }
};

test {
    std.testing.refAllDecls(@This());
    _ = @import("triggers/timezone_conformance.zig");
}

test "trigger declaration defaults policies and reports field refusals without retaining payload" {
    const Fixture = struct {
        fn now(_: ?*anyopaque, _: std.Io) i64 {
            return 0;
        }
    };
    const allocator = std.testing.allocator;
    const services: Services = .{ .clock = .{ .now = Fixture.now }, .io = std.testing.io };
    const raw =
        \\{"id":"weekly","flowId":"review","cron":"0 0 * * 5","input":{"value":1},"enabled":true}
    ;
    var input = try std.json.parseFromSlice(Json, allocator, raw, .{});
    defer input.deinit();
    const trigger = (try Trigger.make(allocator, services, input.value)).admitted;
    try std.testing.expect(trigger.enabled);
    try std.testing.expectEqual(Overlap.skip, trigger.schedule.overlap);
    try std.testing.expectEqual(CatchUp.none, trigger.schedule.catch_up);
    try std.testing.expectEqual(@as(usize, 0), trigger.schedule.max_catch_up);
    const occurrence = try trigger.schedule.cron.next(0);
    const key = try idempotencyKey(allocator, trigger.id, occurrence);
    defer allocator.free(key);
    try std.testing.expectEqualStrings("weekly:1970-01-02T00:00:00.000Z", key);
    input.value.object.getPtr("input").?.* = .{ .float = std.math.inf(f64) };
    const refusal = (try Trigger.make(allocator, services, input.value)).refused;
    try std.testing.expectEqual(TriggerErrorCode.invalid_trigger, refusal.code);
    try std.testing.expectEqualStrings("input", refusal.path.?);
}
