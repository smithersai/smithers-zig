//! The pinned fuzz1 replay token and its two independent tapes.
const std = @import("std");
const canonical = @import("../canonical.zig");
const tape = @import("tape.zig");
const Message = @import("diagnostic.zig").Message;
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
    return decodeDetailed(allocator, token, limits, null);
}

/// Decodes a token and, when it is refused, explains why in the words of the
/// pinned decoder. Checks run in the pinned order, so the first fault is the
/// one reported.
pub fn decodeDetailed(allocator: Allocator, token: []const u8, limits: Limits, detail: ?*Message) Error!Decoded {
    const reader: Reader = .{ .limits = limits, .detail = detail };
    if (token.len > limits.max_token_bytes) return reader.exceeded("max_token_bytes");
    if (!std.mem.startsWith(u8, token, prefix)) return reader.refuse("a fuzz replay token starts with \"{s}\"", .{prefix});
    const wire = tape.Encoded.init(token[prefix.len..]) catch return reader.refuse("the replay token is not base64url", .{});
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const scratch = arena.allocator();
    const bytes = try scratch.alloc(u8, wire.len);
    wire.decode(bytes);
    // The pinned text decoder drops one byte order mark and replaces
    // ill-formed sequences instead of refusing the token.
    const marked = if (std.mem.startsWith(u8, bytes, "\xef\xbb\xbf")) bytes[3..] else bytes;
    const json = if (std.unicode.utf8ValidateSlice(marked)) marked else try std.fmt.allocPrint(scratch, "{f}", .{std.unicode.fmtUtf8(marked)});
    const parsed = std.json.parseFromSliceLeaky(Value, scratch, json, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return reader.refuse("the replay token is not JSON", .{}),
    };
    if (parsed != .array or parsed.array.items.len != 9) return reader.refuse("a replay token holds nine fields", .{});
    const size, const bias_factor, const null_prototype, const key, const words, const schedule_key, const schedule, const steps, const signature = parsed.array.items[0..9].*;
    if (null_prototype != .bool) return reader.refuse("the null-prototype flag of a replay token is not a boolean", .{});
    if (steps != .array) return reader.refuse("the shrink path of a replay token is not an array", .{});
    if (signature != .string) return reader.refuse("the signature of a replay token is not a string", .{});
    if (steps.array.items.len > limits.max_path) return reader.exceeded("max_path");
    var data: Data = .{
        .case = .{
            .size = try reader.natural(size, "size"),
            .bias = try reader.bias(bias_factor),
            .null_prototype = null_prototype.bool,
            .generation = .{
                .key = try reader.natural(key, "key"),
                .words = try reader.words(scratch, words, "tape"),
            },
            .schedule = .{
                .key = try reader.natural(schedule_key, "schedule key"),
                .words = try reader.words(scratch, schedule, "schedule"),
            },
        },
        .signature = signature.string,
    };
    const path = try scratch.alloc(u64, steps.array.items.len);
    for (steps.array.items, path) |step, *index| index.* = try reader.natural(step, "shrink path");
    data.path = path;
    if (!validSignature(data.signature)) return reader.refuse("\"{s}\" is not a failure signature", .{data.signature});
    if (data.signature.len > limits.max_signature_bytes) return reader.exceeded("max_signature_bytes");
    return .{ .arena = arena, .data = data };
}

const Reader = struct {
    limits: Limits,
    detail: ?*Message,

    fn refuse(reader: Reader, comptime format: []const u8, args: anytype) error{InvalidReplay} {
        if (reader.detail) |detail| detail.set(format, args);
        return error.InvalidReplay;
    }

    fn exceeded(reader: Reader, comptime limit: []const u8) error{ReplayLimit} {
        if (reader.detail) |detail| detail.set("the replay token exceeds " ++ limit, .{});
        return error.ReplayLimit;
    }

    fn natural(reader: Reader, value: Value, comptime name: []const u8) error{InvalidReplay}!u64 {
        const number: f64 = switch (value) {
            .integer => |int| if (int >= 0 and int <= tape.max_safe_integer) return @intCast(int) else @floatFromInt(int),
            .float => |float| float,
            .number_string => |text| std.fmt.parseFloat(f64, text) catch return reader.refuse("the " ++ name ++ " of a replay token is not a number", .{}),
            else => return reader.refuse("the " ++ name ++ " of a replay token is not a number", .{}),
        };
        if (number >= 0 and number <= tape.max_safe_integer and @floor(number) == number) return @intFromFloat(number);
        var buffer: [64]u8 = undefined;
        var text: std.Io.Writer = .fixed(&buffer);
        canonical.writeNumber(&text, number) catch text.writeAll(if (number < 0) "-Infinity" else "Infinity") catch {};
        return reader.refuse("expected a non-negative integer, got \"{s}\"", .{text.buffered()});
    }

    fn bias(reader: Reader, value: Value) error{InvalidReplay}!u8 {
        const factor = try reader.natural(value, "bias");
        if (factor < 2 or factor > 6) return reader.refuse("expected a bias between 2 and 6, got {d}", .{factor});
        return @intCast(factor);
    }

    fn words(reader: Reader, allocator: Allocator, value: Value, comptime name: []const u8) Error![]u32 {
        if (value != .string) return reader.refuse("the " ++ name ++ " of a replay token is not a string", .{});
        return tape.decodeWords(allocator, value.string, reader.limits.max_words) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.WordLimit => return reader.exceeded("max_words"),
            error.InvalidTape, error.InvalidText => return reader.refuse("invalid tape \"{s}\"", .{value.string}),
        };
    }
};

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
