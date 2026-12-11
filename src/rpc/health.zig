//! Status rollups are observations, independent of authority.
const std = @import("std");
const json = @import("json.zig");

pub const State = enum {
    accepted,
    running,
    parked,
    @"waiting-approval",
    completed,
    failed,
    cancelled,
    spawning,
    exited,
};
pub const Activity = enum { working, idle, @"needs-input", unknown };
pub const Health = enum { healthy, stalled, @"wedged-node", @"runaway-loop", @"awaiting-human", failing, unknown };
pub const Attention = enum { none, @"awaiting-approval", @"needs-input", @"needs-resume", unhealthy };
pub const Freshness = enum { fresh, stale, unobserved };

pub const Reason = enum {
    ok,
    @"no-progress",
    @"awaiting-reply",
    @"prompt-detected",
    @"quota-wait",
    @"timer-wait",
    @"event-wait",
    released,
    @"unreachable",
    @"probe-timeout",
    @"probe-error",
    @"owner-changed",
};

pub const Provenance = struct {
    checkerId: []const u8,
    monitorId: []const u8,
    observedAt: u64,
    expiresAt: u64,
    evidenceSeq: u64,
    incarnation: []const u8,
    version: u64,
};

pub const StatusRollup = struct {
    subjectId: []const u8,
    state: State,
    activity: Activity,
    health: Health,
    attention: Attention,
    freshness: Freshness,
    reason: ?Reason = null,
    provenance: ?Provenance = null,
    updatedAt: u64,

    pub fn validate(rollup: StatusRollup) error{InvalidPayload}!void {
        if (rollup.updatedAt > json.max_safe_integer) return error.InvalidPayload;
        if (rollup.provenance) |p| {
            for ([_]u64{ p.observedAt, p.expiresAt, p.evidenceSeq, p.version }) |n| {
                if (n > json.max_safe_integer) return error.InvalidPayload;
            }
        }
    }
};

pub fn decode(allocator: std.mem.Allocator, text: []const u8) json.DecodeError!std.json.Parsed(StatusRollup) {
    const parsed = try json.parseTyped(StatusRollup, allocator, text, .{}, true);
    errdefer parsed.deinit();
    try parsed.value.validate();
    return parsed;
}

test "status rollups keep wire field names and exclude unsafe counters" {
    const text = "{\"subjectId\":\"run1\",\"state\":\"waiting-approval\",\"activity\":\"needs-input\"," ++
        "\"health\":\"awaiting-human\",\"attention\":\"awaiting-approval\",\"freshness\":\"fresh\"," ++
        "\"reason\":\"awaiting-reply\",\"updatedAt\":";
    const parsed = try decode(std.testing.allocator, text ++ "52}");
    defer parsed.deinit();
    try std.testing.expectEqual(State.@"waiting-approval", parsed.value.state);
    try std.testing.expectEqual(Reason.@"awaiting-reply", parsed.value.reason.?);
    try std.testing.expectError(error.InvalidPayload, decode(std.testing.allocator, text ++ "9007199254740992}"));
}
