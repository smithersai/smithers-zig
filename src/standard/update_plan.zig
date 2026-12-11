//! Hermetic update_plan declaration, validation, and exact acknowledgement.
const std = @import("std");
const StdError = @import("error.zig").StdError;

const Allocator = std.mem.Allocator;
const Json = std.json.Value;

pub const name = "update_plan";
pub const description = "Updates the task plan.\n" ++
    "Provide an optional explanation and a list of plan items, each with a step and status.\n" ++
    "At most one step can be in_progress at a time.\n";
pub const effect = .{ .tier = "sealed", .mode = "hermetic", .reads = &.{}, .writes = &.{} };
pub const capabilities: []const []const u8 = &.{};

pub const StepStatus = enum { pending, in_progress, completed };
pub const Step = struct { step: []const u8, status: StepStatus };
pub const Input = struct { explanation: ?[]const u8 = null, plan: []const Step };
pub const Output = struct { output: []const u8 };

pub const Decoded = struct {
    /// Text borrows the original JSON input.
    input: Input,

    pub fn deinit(decoded: *Decoded, allocator: Allocator) void {
        allocator.free(decoded.input.plan);
        decoded.* = undefined;
    }
};

pub fn decode(allocator: Allocator, value: Json) StdError!Decoded {
    if (value != .object) return error.InvalidInput;
    const plan = value.object.get("plan") orelse return error.InvalidInput;
    if (plan != .array) return error.InvalidInput;
    const steps = try allocator.alloc(Step, plan.array.items.len);
    errdefer allocator.free(steps);
    for (plan.array.items, steps) |item, *step| {
        if (item != .object) return error.InvalidInput;
        const text = try string(item.object.get("step") orelse return error.InvalidInput);
        const status = try string(item.object.get("status") orelse return error.InvalidInput);
        step.* = .{ .step = text, .status = std.meta.stringToEnum(StepStatus, status) orelse return error.InvalidInput };
    }
    const explanation = if (value.object.get("explanation")) |text| try string(text) else null;
    const input: Input = .{ .plan = steps, .explanation = explanation };
    try validate(input);
    return .{ .input = input };
}

pub fn run(input: Input) StdError!Output {
    try validate(input);
    return .{ .output = "Plan updated" };
}

fn validate(input: Input) StdError!void {
    var active = false;
    for (input.plan) |step| {
        if (!std.unicode.utf8ValidateSlice(step.step)) return error.InvalidInput;
        if (step.status != .in_progress) continue;
        if (active) return error.InvalidInput;
        active = true;
    }
    if (input.explanation) |text| {
        if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidInput;
    }
}

fn string(value: Json) StdError![]const u8 {
    return if (value == .string) value.string else error.InvalidInput;
}

test "update_plan decodes and acknowledges the declaration and rejects multiple active steps at both entrances" {
    const gpa = std.testing.allocator;
    const wire =
        \\{"explanation":"Continuing","plan":[{"step":"first","status":"completed"},{"step":"second","status":"in_progress"}]}
    ;
    const json = try std.json.parseFromSlice(Json, gpa, wire, .{});
    defer json.deinit();
    var decoded = try decode(gpa, json.value);
    defer decoded.deinit(gpa);
    try std.testing.expectEqualStrings("Continuing", decoded.input.explanation.?);
    try std.testing.expectEqual(StepStatus.in_progress, decoded.input.plan[1].status);
    try std.testing.expectEqualStrings("Plan updated", (try run(decoded.input)).output);

    const invalid_wire =
        \\{"plan":[{"step":"first","status":"in_progress"},{"step":"second","status":"in_progress"}]}
    ;
    const invalid = try std.json.parseFromSlice(Json, gpa, invalid_wire, .{});
    defer invalid.deinit();
    try std.testing.expectError(error.InvalidInput, decode(gpa, invalid.value));
    try std.testing.expectError(error.InvalidInput, run(.{ .plan = &.{
        .{ .step = "first", .status = .in_progress },
        .{ .step = "second", .status = .in_progress },
    } }));
}
