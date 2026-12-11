//! Oracle fixtures from the pinned Smithers TypeScript serializer.
const std = @import("std");
const canonical = @import("../canonical.zig");
const Json = std.json.Value;
const allocator = std.testing.allocator;
const expect = std.testing.expect;
const expectString = std.testing.expectEqualStrings;

test "legacy lone surrogates match the pinned serializer including exact UTF-16 key ordering" {
    var object: std.json.ObjectMap = .empty;
    defer object.deinit(allocator);
    var lows = std.json.Array.init(allocator);
    defer lows.deinit();
    try lows.append(.{ .string = "\xed\xba\xad" });
    try object.put(allocator, "\u{e000}", .{ .string = "tail" });
    try object.put(allocator, "\xed\xa0\x80", .{ .array = lows });
    try object.put(allocator, "2", .{ .string = "two" });
    try object.put(allocator, "10", .{ .string = "ten" });
    try object.put(allocator, "😀", .{ .string = "pair" });
    const value: Json = .{ .object = object };
    const result = try canonical.serializeWith(allocator, value, .{ .lone_surrogates = .escape });
    defer result.deinit(allocator);
    try expectString("{\"10\":\"ten\",\"2\":\"two\",\"\\ud800\":[\"\\udead\"],\"😀\":\"pair\",\"\u{e000}\":\"tail\"}", result.ok);
    try std.testing.expectError(error.CanonicalLoneSurrogate, canonical.serialize(allocator, value));
    try object.put(allocator, "\xed\xb0\x80", .{ .bool = false });
    var wrapped: std.json.ObjectMap = .empty;
    defer wrapped.deinit(allocator);
    try wrapped.put(allocator, "wrapper", .{ .object = object });
    const diagnostic = try canonical.serializeWith(allocator, .{ .object = wrapped }, .{});
    defer diagnostic.deinit(allocator);
    var rendered: std.Io.Writer.Allocating = .init(allocator);
    defer rendered.deinit();
    try diagnostic.refused.write(&rendered.writer);
    try expectString("canonical_lone_surrogate: lone surrogate in key at $.wrapper[\"\\udc00\"]", rendered.written());
}

test "located scalar refusals preserve source paths, messages, and strict error names" {
    var array = std.json.Array.init(allocator);
    defer array.deinit();
    try array.append(.null);
    var object: std.json.ObjectMap = .empty;
    defer object.deinit(allocator);
    try object.put(allocator, "a.b", .{ .array = array });
    const value: Json = .{ .object = object };
    const cases = [_]struct { Json, canonical.CanonicalErrorCode, []const u8 }{
        .{ .{ .string = "\xed\xa0\x80x" }, .canonical_lone_surrogate, "canonical_lone_surrogate: lone surrogate in value at $[\"a.b\"][0]" },
        .{ .{ .float = -std.math.inf(f64) }, .canonical_non_finite, "canonical_non_finite: -Infinity at $[\"a.b\"][0]" },
        .{ .{ .float = std.math.nan(f64) }, .canonical_nan, "canonical_nan: NaN at $[\"a.b\"][0]" },
    };
    for (cases) |case| {
        array.items[0] = case[0];
        const result = try canonical.serializeWith(allocator, value, .{});
        defer result.deinit(allocator);
        try std.testing.expectEqual(case[1], result.refused.code);
        var rendered: std.Io.Writer.Allocating = .init(allocator);
        defer rendered.deinit();
        try result.refused.write(&rendered.writer);
        try expectString(case[2], rendered.written());
    }
    try std.testing.expectError(error.CanonicalNan, canonical.serialize(allocator, value));
}

test "legacy policy refuses malformed encodings and emits a valid pair as UTF-8" {
    const invalid = [_][]const u8{
        "\xff",
        "\xed\xa0\x80\xed\xb0\x80",
        "\xc0\x80",
    };
    for (invalid) |text| {
        const result = try canonical.serializeWith(allocator, .{ .string = text }, .{ .lone_surrogates = .escape });
        defer result.deinit(allocator);
        try std.testing.expectEqual(canonical.CanonicalErrorCode.canonical_lone_surrogate, result.refused.code);
    }
    const result = try canonical.serializeWith(allocator, .{ .string = "€\n😀\\\xed\xa0\x80x\xed\xba\xad" }, .{ .lone_surrogates = .escape });
    defer result.deinit(allocator);
    try expectString("\"€\\n😀\\\\\\ud800x\\udead\"", result.ok);
}

test "ancestor cycle is located while shared values are visited on each occurrence" {
    var object: std.json.ObjectMap = .empty;
    defer object.deinit(allocator);
    var child: std.json.ObjectMap = .empty;
    defer child.deinit(allocator);
    var array = std.json.Array.init(allocator);
    defer array.deinit();
    try child.put(allocator, "child", .null);
    try array.append(.{ .object = child });
    try object.put(allocator, "a.b", .{ .array = array });
    child.values()[0] = .{ .object = object };
    const value: Json = .{ .object = object };
    const result = try canonical.serializeWith(allocator, value, .{});
    defer result.deinit(allocator);
    try std.testing.expectEqual(canonical.CanonicalErrorCode.canonical_circular, result.refused.code);
    try expectString("$[\"a.b\"][0].child", result.refused.path);
    try expectString("circular reference", result.refused.detail);
    child.values()[0] = .null;
    try object.put(allocator, "shared", .{ .array = array });
    const shared = try canonical.serialize(allocator, .{ .object = object });
    defer allocator.free(shared);
    try expectString("{\"a.b\":[{\"child\":null}],\"shared\":[{\"child\":null}]}", shared);
}

test "source depth boundary admits 10,000 levels and locates the following refusal" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const array_allocator = arena.allocator();
    var value: Json = .null;
    for (0..canonical.max_depth) |_| {
        var array = try std.json.Array.initCapacity(array_allocator, 1);
        array.appendAssumeCapacity(value);
        value = .{ .array = array };
    }
    const encoded = try canonical.serialize(allocator, value);
    defer allocator.free(encoded);
    try std.testing.expectEqual(2 * canonical.max_depth + 4, encoded.len);
    const doc = try canonical.parseDocument(allocator, encoded);
    defer doc.deinit();
    const roundtrip = try canonical.serialize(allocator, doc.value);
    defer allocator.free(roundtrip);
    try expectString(encoded, roundtrip);
    var outer = try std.json.Array.initCapacity(array_allocator, 1);
    outer.appendAssumeCapacity(value);
    const result = try canonical.serializeWith(allocator, .{ .array = outer }, .{});
    defer result.deinit(allocator);
    try expectString("depth 10,001 exceeds 10,000", result.refused.detail);
    try std.testing.expectEqual(1 + 3 * 10_001, result.refused.path.len);
    try expectString("$[0][0]", result.refused.path[0..7]);
}

test "number boundaries match the pinned JavaScript source bytes" {
    const input = "[0,-0,5e-324,1.7976931348623157e308,9007199254740992,295147905179352830000,1e20,1e21,1e-6,1e-7,333333333.33333329,1e30,4.5,2e-3,1e-27]";
    const expected = "[0,0,5e-324,1.7976931348623157e+308,9007199254740992,295147905179352830000,100000000000000000000,1e+21,0.000001,1e-7,333333333.3333333,1e+30,4.5,0.002,1e-27]";
    const doc = try canonical.parseDocument(allocator, input);
    defer doc.deinit();
    const result = try canonical.serialize(allocator, doc.value);
    defer allocator.free(result);
    try expectString(expected, result);
}

test "record guard is shape-only and parsed JSON owns its last duplicate input value" {
    var text = "{\"duplicate\":0,\"duplicate\":\"preserved\"}".*;
    const doc = try canonical.parseDocument(allocator, &text);
    defer doc.deinit();
    @memset(&text, 'x');
    try expect(canonical.isRecord(doc.value));
    try expect(!canonical.isRecord(.{ .array = std.json.Array.init(allocator) }));
    try expect(!canonical.isRecord(.null));
    try expectString("preserved", doc.value.object.get("duplicate").?.string);
    try std.testing.expectError(error.CanonicalMalformed, canonical.parseDocument(allocator, "{broken}"));
}

test "issue path follows ordered branches and limits wrapper traversal" {
    const Issue = canonical.issue_path.Issue;
    const leaf: Issue = .leaf;
    const nested: Issue = .{ .pointer = .{ .path = &.{ .{ .index = 2 }, .{ .key = "a.b" } }, .issue = &leaf } };
    const filter: Issue = .{ .filter = &nested };
    const composite: Issue = .{ .composite = &.{ &filter, &leaf } };
    const root: Issue = .{ .pointer = .{ .path = &.{.{ .key = "records" }}, .issue = &composite } };
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    try canonical.issue_path.firstPath(&output.writer, &root);
    try expectString("$.records[2][\"a.b\"]", output.written());
    var chain: Issue = undefined;
    chain = .{ .pointer = .{ .path = &.{.{ .index = 0 }}, .issue = &chain } };
    var bounded: std.Io.Writer.Allocating = .init(allocator);
    defer bounded.deinit();
    try canonical.issue_path.firstPath(&bounded.writer, &chain);
    try std.testing.expectEqual(1 + 64 * 3, bounded.written().len);
}

test "read-only map copies membership and orders duplicate keys by first insertion" {
    const Readonly = canonical.ReadonlyMap(std.StringArrayHashMapUnmanaged(u32));
    var entries: [3]Readonly.Entry = .{
        .{ .key = "b", .value = 1 },
        .{ .key = "a", .value = 2 },
        .{ .key = "b", .value = 3 },
    };
    const map = try Readonly.init(allocator, &entries);
    defer map.deinit(allocator);
    entries[2].value = 10;
    try std.testing.expectEqual(@as(usize, 2), map.count());
    try std.testing.expectEqual(@as(u32, 3), map.get("b").?);
    try expect(map.has("a"));
    try expect(!map.has("c"));
    var iterator = map.iterator();
    try expectString("b", iterator.next().?.key);
    try expectString("a", iterator.next().?.key);
    try expect(iterator.next() == null);
    try std.testing.expectEqualSlices(u32, &.{ 3, 2 }, map.values());
}

test "located diagnostics release all allocations on an injected failure" {
    const Fixture = struct {
        fn run(gpa: std.mem.Allocator) !void {
            var object: std.json.ObjectMap = .empty;
            defer object.deinit(gpa);
            try object.put(gpa, "name.with.dots", .{ .number_string = "1e400" });
            const result = try canonical.serializeWith(gpa, .{ .object = object }, .{});
            defer result.deinit(gpa);
            try expectString("$[\"name.with.dots\"]", result.refused.path);
        }
    };
    try std.testing.checkAllAllocationFailures(allocator, Fixture.run, .{});
}
