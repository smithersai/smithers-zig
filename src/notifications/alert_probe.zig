//! Durable probe reports addressed to the run that owns the condition.
const std = @import("std");
const journal = @import("../journal.zig");
const identifiers = @import("../journal/model.zig");
const policy = @import("alert_policy.zig");
const model = @import("model.zig");
const wire = @import("wire.zig");

const Allocator = std.mem.Allocator;
const Error = model.Error;
pub const ProbeState = enum { failing, ok };
pub const Report = struct { run_id: []const u8, probe: []const u8, state: ProbeState, summary: ?[]const u8 = null };

pub fn eventType(allocator: Allocator, probe: []const u8) Error![]const u8 {
    return address(allocator, "flows.alerts.probe.", probe);
}

pub fn detector(arena: Allocator, probe: []const u8) Error!policy.Detector {
    const events = try arena.alloc([]const u8, 1);
    events[0] = try eventType(arena, probe);
    return .{ .field = "state", .value = "failing", .event_types = events, .summary = "summary" };
}

pub fn probes(arena: Allocator, rules: @FieldType(policy.Policy, "rules")) Error!policy.Policy {
    var compiled: policy.Policy = .{ .rules = rules };
    for (rules.keys()) |probe| try compiled.detectors.put(arena, probe, try detector(arena, probe));
    return compiled;
}

pub fn report(journal_service: journal.Journal, allocator: Allocator, input: Report, detail: ?*model.Diagnostic) Error!void {
    try journal_service.io.checkCancel();
    if (detail) |out| out.* = .{};
    if (input.run_id.len == 0 or input.probe.len == 0) return wire.invalid(detail, "report");
    _ = identifiers.identifierLength(input.run_id) catch return wire.invalid(detail, "runId");
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const source = address(arena, "/notifications/alerts/probe/", input.probe) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => return wire.invalid(detail, "probe"),
    };
    const event = try eventType(arena, input.probe);
    var payload: std.json.ObjectMap = .{};
    try payload.put(arena, "probe", .{ .string = input.probe });
    try payload.put(arena, "state", .{ .string = @tagName(input.state) });
    if (input.summary) |summary| {
        const clipped = policy.truncated(summary, policy.max_summary_length) catch return wire.invalid(detail, "summary");
        try payload.put(arena, "summary", .{ .string = clipped });
    }
    _ = try journal_service.emitDurableUnfenced(allocator, .{
        .run_id = input.run_id,
        .source_id = source,
        .event_type = event,
        .payload = .{ .object = payload },
    });
}

fn address(allocator: Allocator, prefix: []const u8, probe: []const u8) Error![]const u8 {
    if (probe.len == 0 or probe.len > identifiers.max_identifier_length or !std.unicode.utf8ValidateSlice(probe))
        return error.NotificationInvalid;
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    output.writer.writeAll(prefix) catch return error.OutOfMemory;
    std.Uri.Component.percentEncode(&output.writer, probe, probeByte) catch return error.OutOfMemory;
    _ = identifiers.identifierLength(output.written()) catch return error.NotificationInvalid;
    return output.toOwnedSlice();
}

fn probeByte(byte: u8) bool {
    return byte != '*' and policy.uriByte(byte);
}

test "alert probe boundaries percent-encode explicit wildcards and bound physical addresses" {
    const allocator = std.testing.allocator;
    const name = try eventType(allocator, "disk.*/west");
    defer allocator.free(name);
    try std.testing.expectEqualStrings("flows.alerts.probe.disk.%2A%2Fwest", name);
    try std.testing.expectError(error.NotificationInvalid, eventType(allocator, &.{0xff}));
    const too_long: [identifiers.max_identifier_length / 2]u8 = @splat('/');
    try std.testing.expectError(error.NotificationInvalid, eventType(allocator, &too_long));
}
