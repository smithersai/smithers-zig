//! `canonicalize(JSON.parse(input), { loneSurrogates: "escape" })` oracle from
//! Smithers 22e35152356d4d1a9f46e8e93a26be620af7a1a6, executed in Node 26.
const std = @import("std");
const canonical = @import("../canonical.zig");
const testing = std.testing;
const allocator = testing.allocator;
const escape: canonical.Options = .{ .lone_surrogates = .escape };

const composite =
    \\{"\ud800":"first","\uD800":{"p":["x\uDC00","\uD834\uDD1E","\uD800\uD800\uDC00","\uDC00\uD800","\\ud800","\u0000\ud800","\ue000\ud800\ue000","€\u0000\u0420\ud800","\"\f\t\/\udead"],"\u0000g":true},"😀":"prior","\uD83D\uDE00":"replaced","\uE000":"literal","\ud800x":"neighbor","\uDC00":null,"__proto__":"data","A":0,"B":1,"C":2,"D":3,"E":4}
;
const canonical_composite =
    \\{"A":0,"B":1,"C":2,"D":3,"E":4,"__proto__":"data","\ud800":{"\u0000g":true,"p":["x\udc00","𝄞","\ud800𐀀","\udc00\ud800","\\ud800","\u0000\ud800","\ud800","€\u0000Р\ud800","\"\f\t/\udead"]},"\ud800x":"neighbor","😀":"replaced","\udc00":null,"":"literal"}
;

test "legacy document tokens round trip exact pinned JavaScript wire bytes" {
    const fixtures = [_]struct { []const u8, []const u8 }{
        .{ composite, canonical_composite },
        .{ "\"\\udead\\ud83d\\ude00\\ud800\"", "\"\\udead😀\\ud800\"" },
        .{
            \\{"\ud800":0,"\udc00":1,"\ue000":2,"\ud800\udc00":3,"𐀀":4,"\ud800\\udc00":5}
            ,
            \\{"\ud800":0,"\ud800\\udc00":5,"𐀀":4,"\udc00":1,"":2}
            ,
        },
    };
    for (fixtures) |fixture| {
        const parsed = try canonical.parseDocumentWith(allocator, fixture[0], escape);
        defer parsed.deinit();
        const wire = try canonical.serializeWith(allocator, parsed.value, escape);
        defer wire.deinit(allocator);
        try testing.expectEqualStrings(fixture[1], wire.ok);
        try testing.expectError(error.CanonicalLoneSurrogate, canonical.serialize(allocator, parsed.value));
    }
}

test "legacy parser owns input and respects JavaScript last duplicate value with normalized keys" {
    const parsed = parsed: {
        const owned = try allocator.dupe(u8, composite);
        defer allocator.free(owned);
        break :parsed try canonical.parseDocumentWith(allocator, owned, escape);
    };
    defer parsed.deinit();
    const document = parsed.value.object;
    try testing.expectEqual(@as(usize, 11), document.count());
    try testing.expectEqualStrings("replaced", document.get("😀").?.string);
    try testing.expectEqualStrings("literal", document.get("\u{e000}").?.string);
    const duplicate = document.get("\xed\xa0\x80").?.object;
    try testing.expect(duplicate.get("\x00g").?.bool);
    try testing.expectEqualStrings("x\xed\xb0\x80", duplicate.get("p").?.array.items[0].string);
    try testing.expectEqualStrings("\u{e000}\xed\xa0\x80\u{e000}", duplicate.get("p").?.array.items[6].string);
    const result = try canonical.serializeWith(allocator, parsed.value, .{});
    defer result.deinit(allocator);
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    try result.refused.write(&output.writer);
    try testing.expectEqualStrings("canonical_lone_surrogate: lone surrogate in key at $[\"\\udc00\"]", output.written());
}

test "legacy document admission preserves strict syntax and does not change default policy" {
    try testing.expectError(error.CanonicalMalformed, canonical.parseDocument(allocator, composite));
    try testing.expectError(error.CanonicalMalformed, canonical.parseDocumentWith(allocator, composite, .{}));
    const malformed = [_][]const u8{
        "[\"\\ud800\",]",
        "{\"\\ud800\" 0}",
        "\"\\ud800\\q\"",
        "\"\\ud800\\u123\"",
        "\"\\ud800\\uXY00\"",
        "\"\\ud800",
        "\"\\ud800\" false",
        "\"\\ud800\xed\xa0\x80\"",
        "\\ud800",
    };
    for (malformed) |input| {
        try testing.expectError(error.CanonicalMalformed, canonical.parseDocumentWith(allocator, input, escape));
    }
    const valid = "{\"\\ud83d\\ude00\":\"\\u0000\\ue000\"}";
    const strict = try canonical.parseDocument(allocator, valid);
    defer strict.deinit();
    const legacy = try canonical.parseDocumentWith(allocator, valid, escape);
    defer legacy.deinit();
    try testing.expectEqualStrings("\x00\u{e000}", strict.value.object.get("😀").?.string);
    try testing.expectEqualStrings(strict.value.object.get("😀").?.string, legacy.value.object.get("😀").?.string);
}

test "legacy token rewriting and parsing release allocations on failure" {
    const attempt = struct {
        fn run(gpa: std.mem.Allocator) !void {
            const parsed = try canonical.parseDocumentWith(gpa, composite, escape);
            defer parsed.deinit();
            const serialized = try canonical.serializeWith(gpa, parsed.value, escape);
            defer serialized.deinit(gpa);
            try testing.expectEqualStrings(canonical_composite, serialized.ok);
        }
    };
    try testing.checkAllAllocationFailures(allocator, attempt.run, .{});
}

test "bounded legacy lexical profile refuses normalized duplicates and retains number lexeme offsets" {
    const Profile = canonical.LegacyDocumentProfile;
    for ([_][]const u8{
        \\{"\uD800":1,"\ud800":2}
        ,
        \\{"𐀀":1,"\uD800\uDC00":2,"\uD800":3}
        ,
        \\{"x":1,"\u0078":2}
        ,
    }) |wire| {
        try testing.expectError(error.CanonicalDuplicateMember, canonical.parseLegacyDocument(allocator, wire, .{
            .max_bytes = wire.len,
            .duplicate_members = .reject,
        }));
    }
    const document =
        \\{"€\u0000\u0420\uE000\uD800\uE000":0.0,"\uE000":1234567890123456789,"\ud800":"\uD800\uD800\uDC00"}
    ;
    const profile: Profile = .{
        .max_bytes = document.len,
        .duplicate_members = .reject,
        .preserve_number_lexemes = true,
    };
    const parsed = try canonical.parseLegacyDocument(allocator, document, profile);
    defer parsed.deinit();
    try testing.expectEqualStrings("0.0", parsed.value.object.get("€\x00Р\xed\xa0\x80").?.number_string);
    try testing.expectEqualStrings("1234567890123456789", parsed.value.object.get("").?.number_string);
    try testing.expectEqualStrings("\xed\xa0\x80𐀀", parsed.value.object.get("\xed\xa0\x80").?.string);
    const malformed = "{\"\\ud800\":1,\"\\uD800\":2,}";
    var malformed_profile = profile;
    malformed_profile.max_bytes = malformed.len;
    try testing.expectError(error.CanonicalMalformed, canonical.parseLegacyDocument(allocator, malformed, malformed_profile));
    var smaller = profile;
    smaller.max_bytes -= 1;
    try testing.expectError(error.CanonicalDocumentTooLarge, canonical.parseLegacyDocument(allocator, document, smaller));
    try testing.expectError(error.CanonicalMalformed, canonical.parseLegacyDocument(allocator, "\"\\ud800\xed\xa0\x80\"", profile));
}

test "bounded legacy structure admits isolated code units and refuses excess depth or tokens" {
    const input = "{\"a\":[\"\\ud800\"],\"b\":1e400}";
    const parsed = try canonical.parseLegacyDocument(allocator, input, .{
        .max_bytes = input.len,
        .max_depth = 2,
        .max_tokens = 8,
    });
    defer parsed.deinit();
    try testing.expectEqualStrings("\xed\xa0\x80", parsed.value.object.get("a").?.array.items[0].string);
    try testing.expectEqualStrings("1e400", parsed.value.object.get("b").?.number_string);
    try testing.expectError(error.CanonicalDocumentTooLarge, canonical.parseLegacyDocument(allocator, input, .{
        .max_bytes = input.len,
        .max_depth = 1,
    }));
    try testing.expectError(error.CanonicalDocumentTooLarge, canonical.parseLegacyDocument(allocator, input, .{
        .max_bytes = input.len,
        .max_tokens = 7,
    }));
}
