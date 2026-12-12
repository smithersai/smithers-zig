const std = @import("std");
const smithers = @import("smithers");

pub fn main(init: std.process.Init) !void {
    var input_buffer: [4096]u8 = undefined;
    var input = std.Io.File.stdin().readerStreaming(init.io, &input_buffer);
    var output = std.Io.File.stdout().writerStreaming(init.io, &.{});
    const client: smithers.Client = .{ .input = &input.interface, .output = &output.interface };
    const request = try client.call(init.arena.allocator(), "evaluation.input", null);
    const phase = try textField(request, "kind");

    if (std.mem.eql(u8, phase, "describe")) return client.done(.{
        .name = "echo",
        .targets = .{"echo"},
        .cases = .{.{ .name = "greeting", .input = "hello", .expected = "hello" }},
        .bindings = .{
            .{ .target = "echo", .scorer = "exact" },
            .{ .target = "echo", .scorer = .{ .id = "greeting", .version = "1" } },
        },
    });
    if (std.mem.eql(u8, phase, "case")) {
        const entry = try field(request, "case");
        return client.done(.{
            .target = "echo",
            .stepKey = try textField(entry, "name"),
            .latencyMs = 0,
            .output = try field(entry, "input"),
        });
    }
    if (std.mem.eql(u8, phase, "score")) {
        const values = try field(request, "input");
        const observed = try textField(values, "output");
        return client.done(.{ .score = if (std.mem.eql(u8, observed, "hello")) @as(f64, 1) else 0 });
    }
    return error.InvalidEvaluationPhase;
}

fn field(object: std.json.Value, key: []const u8) !std.json.Value {
    if (object != .object) return error.InvalidEvaluationInput;
    return object.object.get(key) orelse error.InvalidEvaluationInput;
}

fn textField(object: std.json.Value, key: []const u8) ![]const u8 {
    const value = try field(object, key);
    return if (value == .string) value.string else error.InvalidEvaluationInput;
}
