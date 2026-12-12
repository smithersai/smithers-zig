//! Detached reason and metadata scrubbing shared by scorers and the score store.
const std = @import("std");
const journal = @import("../journal.zig");
const bounded = @import("../bounded_json.zig");
const canonical = @import("../canonical.zig");
const common = @import("common.zig");
const model = @import("score_store.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Error = model.Error;
const marker = "[REDACTED]";

pub fn redactReason(redactor: journal.Redactor, arena: Allocator, reason: []const u8) common.EvalError![]const u8 {
    var result = reason;
    for (0..2) |_| {
        const scrubbed = redactor.apply(arena, .{ .string = result }, model.max_metadata_bytes) catch |err| switch (err) {
            error.Canceled, error.OutOfMemory => |cause| return cause,
            else => return marker,
        };
        if (scrubbed != .string or !model.validText(scrubbed.string)) return marker;
        var end = @min(scrubbed.string.len, model.max_reason_bytes);
        while (end < scrubbed.string.len and scrubbed.string[end] & 0xc0 == 0x80) end -= 1;
        result = scrubbed.string[0..end];
    }
    if (reason.len != 0 and result.len == 0) return marker;
    return result;
}

pub fn encodeMeta(redactor: journal.Redactor, arena: Allocator, value: Json) Error![]const u8 {
    var admitted = try bounded.admit(arena, value, .{
        .max_depth = 1000,
        .max_members = std.math.maxInt(usize),
        .max_nodes = std.math.maxInt(usize),
    }, .{});
    defer admitted.deinit();
    if (admitted == .refused) return error.InvalidObservation;
    const encoded = canonical.serialize(arena, admitted.ok.value) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidObservation,
    };
    defer arena.free(encoded);
    return journal.redactJsonString(arena, redactor, encoded, .{
        .input_bytes = encoded.len,
        .output_bytes = model.max_metadata_bytes,
        .walk_budget = encoded.len,
    }) catch |err| switch (err) {
        error.Canceled, error.OutOfMemory => |cause| return cause,
        error.RedactionLimitExceeded => error.InvalidObservation,
    };
}
