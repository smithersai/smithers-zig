//! Lenient reads, refusal texts and printed values. Expected strings come from
//! decodeWords, decodeReplay, decodeEntry, the JSON value codec and Effect's
//! Formatter as used by @smthrs/fuzz at 22e35152356d4d1a9f46e8e93a26be620af7a1a6.
const std = @import("std");
const campaign = @import("campaign.zig");
const corpus = @import("corpus.zig");
const format = @import("format.zig");
const replay = @import("replay.zig");
const tape = @import("tape.zig");
const Message = @import("diagnostic.zig").Message;
const testing = std.testing;
const allocator = testing.allocator;

test "fuzz tapes accept optional padding, line breaks and loose trailing bits" {
    for ([_][]const u8{ "BAAAAA", "BAAAAA==", "BAAA\nAA", "BAAA\r\nAA==", "BAAAAB" }) |text| {
        const words = try tape.decodeWords(allocator, text, 1);
        defer allocator.free(words);
        try testing.expectEqualSlices(u32, &.{4}, words);
    }
    for ([_][]const u8{ "BAAAAA=", "BA AAAA", "BAAAAA===", "BA==AAAA", "====", "A", "AA", "*AAAAA" }) |text|
        try testing.expectError(error.InvalidTape, tape.decodeWords(allocator, text, 4));
    try testing.expectError(error.WordLimit, tape.decodeWords(allocator, "BAAAAAQAAAA", 1));
}

fn tokenOf(json: []const u8) ![]u8 {
    const encoder = std.base64.url_safe_no_pad.Encoder;
    const token = try allocator.alloc(u8, "fuzz1:".len + encoder.calcSize(json.len));
    @memcpy(token[0..6], "fuzz1:");
    _ = encoder.encode(token[6..], json);
    return token;
}

test "fuzz tokens survive wrapping, a byte order mark and ill-formed text" {
    const canonical = "fuzz1:WzEsMixmYWxzZSwzLCJCQUFBQUEiLDUsIkJnQUFBQSIsWzEsMF0sIlJldHVybmVkRmFsc2UiXQ";
    const wrapped = canonical[0..40] ++ "\r\n" ++ canonical[40..] ++ "==\n";
    const marked = try tokenOf("\xef\xbb\xbf [1e0,2.0,false,3,\"BAAAAA==\",5,\"BgAAAA\",[1,0],\"ReturnedFalse\"]\n");
    defer allocator.free(marked);
    for ([_][]const u8{ canonical, wrapped, marked }) |token| {
        var decoded = try replay.decode(allocator, token, .{});
        defer decoded.deinit();
        const again = try replay.encode(allocator, decoded.data, .{});
        defer allocator.free(again);
        try testing.expectEqualStrings(canonical, again);
    }
    const lossy = try tokenOf("[1,2,false,3,\"\",5,\"\",[],\"Died:a\xffb\"]");
    defer allocator.free(lossy);
    var decoded = try replay.decode(allocator, lossy, .{});
    defer decoded.deinit();
    try testing.expectEqualStrings("Died:a\u{fffd}b", decoded.data.signature);
}

test "fuzz tokens are refused for the first pinned fault" {
    const cases = [_][2][]const u8{
        .{ "nope", "the replay token is not JSON" },
        .{ "[]", "a replay token holds nine fields" },
        .{ "{}", "a replay token holds nine fields" },
        .{ "[1,2,0,3,\"\",5,\"\",{},7]", "the null-prototype flag of a replay token is not a boolean" },
        .{ "[1,2,false,3,\"\",5,\"\",{},7]", "the shrink path of a replay token is not an array" },
        .{ "[1.5,2,false,3,\"\",5,\"\",[],7]", "the signature of a replay token is not a string" },
        .{ "[\"1\",9,false,3,\"\",5,\"\",[],\"Deadlock\"]", "the size of a replay token is not a number" },
        .{ "[1.5,9,false,3,\"\",5,\"\",[],\"Deadlock\"]", "expected a non-negative integer, got \"1.5\"" },
        .{ "[1e21,9,false,3,\"\",5,\"\",[],\"Deadlock\"]", "expected a non-negative integer, got \"1e+21\"" },
        .{ "[-1,9,false,3,\"\",5,\"\",[],\"Deadlock\"]", "expected a non-negative integer, got \"-1\"" },
        .{ "[9007199254740993,9,false,3,\"\",5,\"\",[],\"Deadlock\"]", "expected a non-negative integer, got \"9007199254740992\"" },
        .{ "[1,7,false,-1,\"\",5,\"\",[],\"Deadlock\"]", "expected a bias between 2 and 6, got 7" },
        .{ "[1,2,false,3,4,5,\"\",[],\"Deadlock\"]", "the tape of a replay token is not a string" },
        .{ "[1,2,false,3,\"AA\",5,\"\",[],\"Deadlock\"]", "invalid tape \"AA\"" },
        .{ "[1,2,false,3,\"\",5,\"\",[-1],\"Passed\"]", "expected a non-negative integer, got \"-1\"" },
        .{ "[1,2,false,3,\"\",5,\"\",[],\"Passed\"]", "\"Passed\" is not a failure signature" },
    };
    for (cases) |case| {
        const token = try tokenOf(case[0]);
        defer allocator.free(token);
        var message: Message = .{};
        try testing.expectError(error.InvalidReplay, replay.decodeDetailed(allocator, token, .{}, &message));
        try testing.expectEqualStrings(case[1], message.slice());
    }
    var message: Message = .{};
    try testing.expectError(error.InvalidReplay, replay.decodeDetailed(allocator, "fuzz2:AA", .{}, &message));
    try testing.expectEqualStrings("a fuzz replay token starts with \"fuzz1:\"", message.slice());
    try testing.expectError(error.InvalidReplay, replay.decodeDetailed(allocator, "fuzz1:A", .{}, &message));
    try testing.expectEqualStrings("the replay token is not base64url", message.slice());
    try testing.expectError(error.ReplayLimit, replay.decodeDetailed(allocator, "fuzz1:AAAA", .{ .max_token_bytes = 9 }, &message));
    try testing.expectEqualStrings("the replay token exceeds max_token_bytes", message.slice());
}

const entry_lines = [_][]const u8{
    "effect-fuzz 2", "kind failure",  "revision \"r\"",  "size 12",  "bias 3",   "null-prototype true",
    "key 42",        "tape BAAAAA==", "schedule-key 91", "schedule", "path 2.0", "signature \"ReturnedFalse\"",
    "codec \"c\"",   "value \"4\"",
};

fn entryWith(line: usize, text: ?[]const u8) ![]u8 {
    var wire: std.ArrayList(u8) = .empty;
    errdefer wire.deinit(allocator);
    for (entry_lines, 0..) |original, index| {
        const chosen = if (index == line) text orelse continue else original;
        try wire.appendSlice(allocator, chosen);
        try wire.append(allocator, '\n');
    }
    return wire.toOwnedSlice(allocator);
}

test "fuzz corpus entries are refused for the first pinned fault" {
    const Case = struct { usize, ?[]const u8, []const u8 };
    const cases = [_]Case{
        .{ 0, "effect-fuzz 3", "expected \"effect-fuzz 2\" on the first line" },
        .{ 1, "kind Input", "unknown kind \"Input\"" },
        .{ 2, null, "missing field \"revision\"" },
        .{ 2, "revision r", "field \"revision\" is not a string" },
        .{ 2, "revision [114]", "field \"revision\" is not a string" },
        .{ 3, "size 1\nsize 2", "duplicate field \"size\"" },
        .{ 3, "size +1", "expected a non-negative integer, got \"+1\"" },
        .{ 3, "size 9007199254740992", "expected a non-negative integer, got \"9007199254740992\"" },
        .{ 4, "bias 1", "expected a bias between 2 and 6, got 1" },
        .{ 5, "null-prototype yes", "expected true or false, got \"yes\"" },
        .{ 7, "tape AA", "invalid tape \"AA\"" },
        .{ 10, "path 1..2", "expected a non-negative integer, got \"\"" },
        .{ 11, null, "missing field \"signature\"" },
        .{ 11, "signature \"Passed\"", "\"Passed\" is not a failure signature" },
        .{ 13, null, "missing field \"value\"" },
        .{ 13, "value [52]", "field \"value\" is not a string" },
    };
    for (cases) |case| {
        const wire = try entryWith(case[0], case[1]);
        defer allocator.free(wire);
        var message: Message = .{};
        try testing.expectError(error.Corpus, corpus.decodeDetailed(allocator, wire, .{}, &message));
        try testing.expectEqualStrings(case[2], message.slice());
        try testing.expectError(error.Corpus, corpus.decode(allocator, wire, .{}));
    }
    const wire = try entryWith(3, "size 007\n# size 1");
    defer allocator.free(wire);
    var decoded = try corpus.decode(allocator, wire, .{});
    defer decoded.deinit();
    try testing.expectEqual(@as(u64, 7), decoded.entry.case.size);
    try testing.expectEqualSlices(u32, &.{4}, decoded.entry.case.generation.words);
    try testing.expectEqualStrings("4", decoded.entry.value.?.text);
}

test "fuzz values print like the pinned formatter in both layouts" {
    const cases = [_][3][]const u8{
        .{ "[]", "[]", "[]" },
        .{ "[[1],[2,[3,4]]]", "[[1],[2,[3,4]]]", "[\n  [1],\n  [\n    2,\n    [\n      3,\n      4\n    ]\n  ]\n]" },
        .{ "{\"a\":[1,2]}", "{\"a\":[1,2]}", "{\"a\":[\n  1,\n  2\n]}" },
        .{
            "{\"a\":1,\"b\":{\"c\":[],\"d\":[{\"e\":null}]}}",
            "{\"a\":1,\"b\":{\"c\":[],\"d\":[{\"e\":null}]}}",
            "{\n  \"a\": 1,\n  \"b\": {\n    \"c\": [],\n    \"d\": [{\"e\":null}]\n  }\n}",
        },
        .{
            "{\"b\":1,\"10\":2,\"2\":3,\"01\":4,\"4294967295\":5,\"4294967294\":6,\"-1\":7,\"0\":8}",
            "{\"0\":8,\"2\":3,\"10\":2,\"4294967294\":6,\"b\":1,\"01\":4,\"4294967295\":5,\"-1\":7}",
            "{\n  \"0\": 8,\n  \"2\": 3,\n  \"10\": 2,\n  \"4294967294\": 6,\n  \"b\": 1,\n  \"01\": 4,\n  \"4294967295\": 5,\n  \"-1\": 7\n}",
        },
        .{
            "[\"\\u0000\\u001f\\u007f\\u2028\\\"\\\\/\\b\\f\\n\\r\\té😀\"]",
            "[\"\\u0000\\u001f\x7f\u{2028}\\\"\\\\/\\b\\f\\n\\r\\té😀\"]",
            "[\"\\u0000\\u001f\x7f\u{2028}\\\"\\\\/\\b\\f\\n\\r\\té😀\"]",
        },
        .{
            "[0.1,1e21,1e-7,-0,123456789012345680000,9007199254740993,5e-324,-1.25]",
            "[0.1,1e+21,1e-7,0,123456789012345680000,9007199254740992,5e-324,-1.25]",
            "[\n  0.1,\n  1e+21,\n  1e-7,\n  0,\n  123456789012345680000,\n  9007199254740992,\n  5e-324,\n  -1.25\n]",
        },
    };
    for (cases) |case| {
        const parsed = try std.json.parseFromSlice(std.json.Value, allocator, case[0], .{});
        defer parsed.deinit();
        for ([_]u8{ 0, 2 }, case[1..]) |space, expected| {
            const text = try format.formatAlloc(allocator, parsed.value, space);
            defer allocator.free(text);
            try testing.expectEqualStrings(expected, text);
        }
    }
}

const Sample = struct {
    id: i64,
    tags: []const []const u8,
    kind: enum { a, b },
    ratio: f64,
    note: ?[]const u8,
};

test "fuzz native data prints as JSON and round trips through the pinned codec text" {
    const nested = try format.formatAlloc(allocator, .{ .pair = .{ 1, true }, .choice = @as(union(enum) { none, some: u8 }, .{ .some = 3 }), .bytes = @as([]const u8, "\xff\x00") }, 0);
    defer allocator.free(nested);
    try testing.expectEqualStrings("{\"pair\":[1,true],\"choice\":{\"some\":3},\"bytes\":[255,0]}", nested);

    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const owner = arena.allocator();
    const codec = campaign.jsonCodec(Sample);
    try testing.expectEqualStrings("json", codec.id);
    const Case = struct { Sample, []const u8 };
    const cases = [_]Case{
        .{ .{ .id = 1, .tags = &.{}, .kind = .a, .ratio = 1.5, .note = null }, "{\"id\":1,\"tags\":[],\"kind\":\"a\",\"ratio\":1.5,\"note\":null}" },
        .{ .{ .id = -9007199254740991, .tags = &.{ "é\n\"", "" }, .kind = .b, .ratio = 1e21, .note = "x" }, "{\"id\":-9007199254740991,\"tags\":[\"é\\n\\\"\",\"\"],\"kind\":\"b\",\"ratio\":1e+21,\"note\":\"x\"}" },
        .{ .{ .id = 0, .tags = &.{"a"}, .kind = .b, .ratio = std.math.nan(f64), .note = "" }, "{\"id\":0,\"tags\":[\"a\"],\"kind\":\"b\",\"ratio\":\"NaN\",\"note\":\"\"}" },
        .{ .{ .id = 0, .tags = &.{"a"}, .kind = .b, .ratio = std.math.inf(f64), .note = "" }, "{\"id\":0,\"tags\":[\"a\"],\"kind\":\"b\",\"ratio\":\"Infinity\",\"note\":\"\"}" },
    };
    for (cases) |case| {
        const text = try codec.encode(null, owner, testing.io, case[0]);
        try testing.expectEqualStrings(case[1], text);
        const value = try codec.decode(null, owner, testing.io, text);
        try testing.expectEqualStrings(text, try codec.encode(null, owner, testing.io, value));
    }
    const extra = try codec.decode(null, owner, testing.io, "{\"id\":1,\"tags\":[],\"kind\":\"a\",\"ratio\":1,\"note\":null,\"extra\":1}");
    try testing.expectEqual(@as(i64, 1), extra.id);
    for ([_][]const u8{
        "{}",
        "nope",
        "{\"id\":1.5,\"tags\":[],\"kind\":\"a\",\"ratio\":1,\"note\":null}",
        "{\"id\":1,\"tags\":[],\"kind\":\"z\",\"ratio\":1,\"note\":null}",
    }) |text| {
        if (codec.decode(null, owner, testing.io, text)) |_| return error.ExpectedRefusal else |_| {}
    }
}

test "fuzz formatting refuses unbounded nesting and releases partial text" {
    const text: []const u8 = &(@as([300]u8, @splat('['))) ++ &(@as([300]u8, @splat(']')));
    const deep = try std.json.parseFromSlice(std.json.Value, allocator, text, .{});
    defer deep.deinit();
    try testing.expectError(error.DepthLimit, format.formatAlloc(allocator, deep.value, 2));
    try testing.checkAllAllocationFailures(allocator, struct {
        fn check(owner: std.mem.Allocator) !void {
            const printed = try format.formatAlloc(owner, @as([]const []const u8, &.{ "one", "two" }), 2);
            defer owner.free(printed);
            try testing.expectEqualStrings("[\n  \"one\",\n  \"two\"\n]", printed);
        }
    }.check, .{});
}
