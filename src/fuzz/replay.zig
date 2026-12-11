//! The pinned fuzz1 replay token and its two independent tapes.
const std = @import("std");
const tape = @import("tape.zig");
const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const base64 = std.base64.url_safe_no_pad;
const prefix = "fuzz1:";

pub const Error = Allocator.Error || error{ InvalidReplay, ReplayLimit };

pub const Case = struct {
    size: u64,
    bias: u8,
    null_prototype: bool,
    generation: tape.Tape,
    schedule: tape.Tape,

    pub fn valid(case: Case) bool {
        return case.size <= tape.max_safe_integer and case.bias >= 2 and case.bias <= 6 and
            case.generation.key <= tape.max_safe_integer and case.schedule.key <= tape.max_safe_integer;
    }
};

pub const Data = struct { case: Case, path: []const u64 = &.{}, signature: []const u8 };

pub const Limits = struct {
    max_token_bytes: usize = 1024 * 1024,
    max_words: usize = 64 * 1024,
    max_path: usize = 4096,
    max_signature_bytes: usize = 4096,
};

pub const Decoded = struct {
    arena: std.heap.ArenaAllocator,
    data: Data,

    pub fn deinit(decoded: *Decoded) void {
        decoded.arena.deinit();
        decoded.* = undefined;
    }
};

pub fn encode(allocator: Allocator, data: Data, limits: Limits) Error![]u8 {
    try validate(data, limits);
    const value_words = tape.encodeWords(allocator, data.case.generation.words) catch |err| return mapTapeError(err);
    defer allocator.free(value_words);
    const schedule_words = tape.encodeWords(allocator, data.case.schedule.words) catch |err| return mapTapeError(err);
    defer allocator.free(schedule_words);
    const json = try std.json.Stringify.valueAlloc(allocator, .{
        data.case.size,
        data.case.bias,
        data.case.null_prototype,
        data.case.generation.key,
        value_words,
        data.case.schedule.key,
        schedule_words,
        data.path,
        data.signature,
    }, .{});
    defer allocator.free(json);
    if (json.len > std.math.maxInt(usize) / 2) return error.ReplayLimit;
    const len = std.math.add(usize, prefix.len, base64.Encoder.calcSize(json.len)) catch return error.ReplayLimit;
    if (len > limits.max_token_bytes) return error.ReplayLimit;
    const out = try allocator.alloc(u8, len);
    @memcpy(out[0..prefix.len], prefix);
    _ = base64.Encoder.encode(out[prefix.len..], json);
    return out;
}

pub fn decode(allocator: Allocator, token: []const u8, limits: Limits) Error!Decoded {
    if (token.len > limits.max_token_bytes) return error.ReplayLimit;
    if (!std.mem.startsWith(u8, token, prefix)) return error.InvalidReplay;
    const wire = token[prefix.len..];
    const size = base64.Decoder.calcSizeForSlice(wire) catch return error.InvalidReplay;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const scratch = arena.allocator();
    const json = try scratch.alloc(u8, size);
    base64.Decoder.decode(json, wire) catch return error.InvalidReplay;
    if (!std.unicode.utf8ValidateSlice(json)) return error.InvalidReplay;
    const parsed = std.json.parseFromSliceLeaky(Value, scratch, json, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidReplay,
    };
    if (parsed != .array or parsed.array.items.len != 9) return error.InvalidReplay;
    const fields = parsed.array.items;
    if (fields[2] != .bool or fields[4] != .string or fields[6] != .string or
        fields[7] != .array or fields[8] != .string)
        return error.InvalidReplay;
    const bias = try natural(fields[1]);
    if (bias < 2 or bias > 6) return error.InvalidReplay;
    if (fields[7].array.items.len > limits.max_path) return error.ReplayLimit;
    const path = try scratch.alloc(u64, fields[7].array.items.len);
    for (fields[7].array.items, path) |step, *index| index.* = try natural(step);
    const data: Data = .{
        .case = .{
            .size = try natural(fields[0]),
            .bias = @intCast(bias),
            .null_prototype = fields[2].bool,
            .generation = .{
                .key = try natural(fields[3]),
                .words = tape.decodeWords(scratch, fields[4].string, limits.max_words) catch |err|
                    return mapTapeError(err),
            },
            .schedule = .{
                .key = try natural(fields[5]),
                .words = tape.decodeWords(scratch, fields[6].string, limits.max_words) catch |err|
                    return mapTapeError(err),
            },
        },
        .path = path,
        .signature = fields[8].string,
    };
    try validate(data, limits);
    return .{ .arena = arena, .data = data };
}

pub fn validSignature(signature: []const u8) bool {
    if (std.mem.eql(u8, signature, "ReturnedFalse") or std.mem.eql(u8, signature, "Deadlock")) return true;
    if (std.mem.startsWith(u8, signature, "PropertyError:")) return signature.len > "PropertyError:".len;
    if (std.mem.startsWith(u8, signature, "Died:")) return signature.len > "Died:".len;
    return false;
}

fn validate(data: Data, limits: Limits) Error!void {
    if (!data.case.valid() or !std.unicode.utf8ValidateSlice(data.signature) or
        !validSignature(data.signature)) return error.InvalidReplay;
    if (data.case.generation.words.len > limits.max_words or data.case.schedule.words.len > limits.max_words or
        data.path.len > limits.max_path or data.signature.len > limits.max_signature_bytes)
        return error.ReplayLimit;
    for (data.path) |step| if (step > tape.max_safe_integer) return error.InvalidReplay;
}

fn natural(value: Value) error{InvalidReplay}!u64 {
    switch (value) {
        .integer => |int| {
            if (int < 0 or int > tape.max_safe_integer) return error.InvalidReplay;
            return @intCast(int);
        },
        .float => |float| {
            if (!std.math.isFinite(float) or float < 0 or float > tape.max_safe_integer or
                @floor(float) != float) return error.InvalidReplay;
            return @intFromFloat(float);
        },
        else => return error.InvalidReplay,
    }
}

fn mapTapeError(err: tape.Error) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.WordLimit => error.ReplayLimit,
        error.InvalidTape, error.InvalidText => error.InvalidReplay,
    };
}

test "fuzz1 tokens match the upstream tuple byte-for-byte" {
    const allocator = std.testing.allocator;
    const data: Data = .{
        .case = .{
            .size = 1,
            .bias = 2,
            .null_prototype = false,
            .generation = .{ .key = 3, .words = &.{4} },
            .schedule = .{ .key = 5, .words = &.{6} },
        },
        .path = &.{ 1, 0 },
        .signature = "ReturnedFalse",
    };
    const token = try encode(allocator, data, .{});
    defer allocator.free(token);
    try std.testing.expectEqualStrings("fuzz1:WzEsMixmYWxzZSwzLCJCQUFBQUEiLDUsIkJnQUFBQSIsWzEsMF0sIlJldHVybmVkRmFsc2UiXQ", token);
    var decoded = try decode(allocator, token, .{});
    defer decoded.deinit();
    try std.testing.expectEqual(data.case.size, decoded.data.case.size);
    try std.testing.expectEqualSlices(u32, data.case.generation.words, decoded.data.case.generation.words);
    try std.testing.expectEqualSlices(u32, data.case.schedule.words, decoded.data.case.schedule.words);
    try std.testing.expectEqualSlices(u64, data.path, decoded.data.path);
    try std.testing.expectEqualStrings(data.signature, decoded.data.signature);
    try std.testing.expectError(error.InvalidReplay, decode(allocator, "fuzz1:*", .{}));
    try std.testing.expectError(error.InvalidReplay, decode(allocator, "fuzz1:e30", .{}));
    try std.testing.expectError(error.ReplayLimit, decode(allocator, token, .{ .max_path = 1 }));
    try std.testing.expectError(error.ReplayLimit, decode(allocator, token, .{ .max_token_bytes = 8 }));
    var invalid = data;
    invalid.signature = "Passed";
    try std.testing.expectError(error.InvalidReplay, encode(allocator, invalid, .{}));
}
