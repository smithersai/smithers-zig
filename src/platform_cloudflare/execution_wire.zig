//! JSON admission for the Cloudflare execution object's start request.
const std = @import("std");
const execution = @import("execution_object.zig");
const json = @import("../rpc/json.zig");
const bounded = @import("../bounded_json.zig");
const Allocator = std.mem.Allocator;

pub const Error = Allocator.Error || error{ InvalidIntent, RequestTooLarge };
pub const max_start_bytes = 4 * 1024 * 1024;
const max_payload_bytes = 2 * 1024 * 1024;
const max_depth = 120;
const max_members = 262_144;

pub const Options = struct {
    max_request_bytes: usize = max_start_bytes,

    pub fn validate(options: Options) Error!void {
        if (options.max_request_bytes == 0 or options.max_request_bytes > max_start_bytes)
            return error.RequestTooLarge;
    }
};

pub fn decode(allocator: Allocator, bytes: []const u8, options: Options) Error!std.json.Parsed(execution.Intent) {
    try options.validate();
    var parsed = json.parseTyped(execution.Intent, allocator, bytes, .{
        .max_frame = options.max_request_bytes,
        .max_depth = max_depth + 2,
    }, true) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ResourceLimit => return error.RequestTooLarge,
        else => return error.InvalidIntent,
    };
    errdefer parsed.deinit();
    try execution.validateIntentMetadata(parsed.value);
    return parsed;
}

/// Checks a direct binding call before native storage serializes the intent.
/// The admitted payload borrows the result's arena.
pub fn admit(allocator: Allocator, intent: execution.Intent) Error!bounded.Result {
    try execution.validateIntentMetadata(intent);
    var payload = try bounded.admit(allocator, intent.payload, .{
        .max_bytes = max_payload_bytes,
        .max_depth = max_depth,
        .max_members = max_members,
        .max_total_members = max_members,
        .max_nodes = max_members + 1,
    }, .{ .lossless_numbers = true });
    switch (payload) {
        .ok => return payload,
        .refused => |refusal| {
            const code = refusal.code;
            payload.deinit();
            return switch (code) {
                .bytes, .depth, .members, .nodes, .array_length => error.RequestTooLarge,
                else => error.InvalidIntent,
            };
        },
    }
}

/// The caller owns the result. Field order follows Intent, and optional
/// fields are omitted as they are in the structured Worker request.
pub fn encode(allocator: Allocator, intent: execution.Intent, options: Options) Error![]u8 {
    try options.validate();
    var admitted = try admit(allocator, intent);
    defer admitted.deinit();
    var value = intent;
    value.payload = admitted.ok.value;
    var scratch: [512]u8 = undefined;
    var count: std.Io.Writer.Discarding = .init(&scratch);
    const format: std.json.Stringify.Options = .{ .emit_null_optional_fields = false };
    std.json.Stringify.value(value, format, &count.writer) catch return error.InvalidIntent;
    const size = count.fullCount();
    if (size > options.max_request_bytes) return error.RequestTooLarge;
    const bytes = try allocator.alloc(u8, @intCast(size));
    errdefer allocator.free(bytes);
    var output: std.Io.Writer = .fixed(bytes);
    std.json.Stringify.value(value, format, &output) catch return error.InvalidIntent;
    return bytes;
}
