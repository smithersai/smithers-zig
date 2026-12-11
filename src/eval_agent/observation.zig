//! Passive turn reduction into the source suite's behavior observation.
const std = @import("std");
const bounded = @import("../bounded_json.zig");
const eval_common = @import("../evals/common.zig");
const clone = @import("../evals/clone.zig");
const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Text = []const u8;

pub const max_calls = 4096;
pub const max_label_bytes = 1024;
pub const Error = Allocator.Error || std.Io.Cancelable || error{CaptureUnavailable};

pub const Call = union(enum) { model, flow: Text };
pub const Failure = struct { tag: Text, code: ?Text = null };
pub const Capture = struct {
    result: union(enum) { answer: Json, failure: Failure, unfinished },
    calls: []const Call = &.{},
};

/// The reader only returns previously recorded results. No executor or tool
/// dispatch is part of this boundary. Results borrow the supplied arena.
pub const Reader = struct {
    context: ?*anyopaque,
    read: *const fn (?*anyopaque, Allocator, std.Io, Text) Error!?Capture,
};

pub const Observation = struct {
    outcome: union(enum) { answer: Json, failure: Text },
    model_calls: u32 = 0,
    flow_calls: []const Text = &.{},

    pub fn json(observed: Observation, arena: Allocator) Allocator.Error!Json {
        var fields: std.json.ObjectMap = .empty;
        try fields.ensureTotalCapacity(arena, 4);
        fields.putAssumeCapacity("kind", .{ .string = @tagName(observed.outcome) });
        switch (observed.outcome) {
            .answer => |value| fields.putAssumeCapacity("value", value),
            .failure => |tag| fields.putAssumeCapacity("failure", .{ .string = tag }),
        }
        fields.putAssumeCapacity("modelCalls", .{ .integer = @intCast(observed.model_calls) });
        var calls = try std.json.Array.initCapacity(arena, observed.flow_calls.len);
        for (observed.flow_calls) |call| calls.appendAssumeCapacity(.{ .string = call });
        fields.putAssumeCapacity("flowCalls", .{ .array = calls });
        return .{ .object = fields };
    }
};

/// Keep actual recorded ordering. A scenario anchored to a typed failure code
/// must establish that code before the failure is reduced to its tag.
pub fn reduce(arena: Allocator, scratch: Allocator, capture: Capture, required_code: ?Text) Allocator.Error!eval_common.Result(Observation) {
    if (capture.result == .unfinished) return refusal("Scenario capture did not finish");
    if (capture.calls.len > max_calls) return refusal("Scenario capture exceeds the call limit");
    if (required_code) |required| {
        if (capture.result != .failure or !std.mem.eql(u8, required, capture.result.failure.code orelse @as(Text, ""))) {
            return refusal("Scenario capture did not establish its required typed failure");
        }
    }
    var tally: Observation = .{ .outcome = undefined };
    var flows: std.ArrayList(Text) = .empty;
    for (capture.calls) |call| switch (call) {
        .model => tally.model_calls += 1,
        .flow => |label| {
            if (!validLabel(label)) return refusal("Scenario capture has an invalid flow label");
            try flows.append(arena, try arena.dupe(u8, label));
        },
    };
    tally.flow_calls = try flows.toOwnedSlice(arena);
    switch (capture.result) {
        .answer => |answer| {
            var admitted = try bounded.admit(scratch, answer, .{
                .max_bytes = 256 * 1024,
                .max_depth = 80,
                .max_members = 4096,
                .max_total_members = 8192,
                .max_nodes = 8193,
            }, .{});
            defer admitted.deinit();
            if (admitted != .ok) return refusal("Scenario capture has an invalid JSON answer");
            const detached = clone.copy(arena, scratch, admitted.ok.value) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidData => return refusal("Scenario capture has an invalid JSON answer"),
            };
            tally.outcome = .{ .answer = detached };
        },
        .failure => |failure| {
            if (!validLabel(failure.tag)) return refusal("Scenario capture has an invalid failure tag");
            tally.outcome = .{ .failure = try arena.dupe(u8, failure.tag) };
        },
        .unfinished => return refusal("Scenario capture did not finish"),
    }
    return .{ .ok = tally };
}

fn validLabel(label: Text) bool {
    return label.len != 0 and label.len <= max_label_bytes and eval_common.validIdentity(label);
}

fn refusal(message: Text) eval_common.Result(Observation) {
    return .{ .refused = .{ .code = .executor, .message = message } };
}
