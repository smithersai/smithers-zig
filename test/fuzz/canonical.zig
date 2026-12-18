//! Exercise canonical JSON parsing, fixed points and admitted byte accounting.
const std = @import("std");
const smithers = @import("smithers");
const canonical = smithers.canonical;
const bounded = smithers.bounded_json;
const testing = std.testing;
const Allocator = std.mem.Allocator;

fn roundtrip(allocator: Allocator, bytes: []const u8, options: canonical.Options) !void {
    const document = canonical.parseDocumentWith(allocator, bytes, options) catch |err| switch (err) {
        error.CanonicalMalformed => return,
        else => |cause| return cause,
    };
    defer document.deinit();
    const canonicalized = try canonical.serializeWith(allocator, document.value, options);
    defer canonicalized.deinit(allocator);
    switch (canonicalized) {
        .ok => |text| {
            try testing.expect(std.unicode.utf8ValidateSlice(text));
            const decoded = try canonical.parseDocumentWith(allocator, text, options);
            defer decoded.deinit();
            const next = try canonical.serializeWith(allocator, decoded.value, options);
            defer next.deinit(allocator);
            try testing.expect(next == .ok);
            try testing.expectEqualStrings(text, next.ok);
        },
        .refused => |issue| try testing.expect(std.mem.startsWith(u8, issue.path, "$")),
    }
    var admission = try bounded.admit(allocator, document.value, .{
        .max_bytes = bytes.len * 2 + 16,
        .max_depth = 32,
        .max_members = 64,
        .max_nodes = 128,
    }, .{ .preflight_objects = bytes.len % 2 == 0 });
    defer admission.deinit();
    if (admission == .ok) {
        var written: std.Io.Writer.Allocating = .init(allocator);
        defer written.deinit();
        try bounded.writeAdmitted(&written.writer, admission.ok.value);
        try testing.expectEqual(admission.ok.bytes, written.written().len);
        const normalized = try canonical.serialize(allocator, admission.ok.value);
        defer allocator.free(normalized);
        try testing.expect(canonicalized == .ok);
        try testing.expectEqualStrings(normalized, canonicalized.ok);
    }
}

fn generated(_: void, smith: *testing.Smith) !void {
    var buffer: [512]u8 = undefined;
    const input = smith.in orelse buffer[0..smith.slice(&buffer)];
    const bytes = input[0..@min(input.len, buffer.len)];
    try roundtrip(testing.allocator, bytes, .{});
    try roundtrip(testing.allocator, bytes, .{ .lone_surrogates = .escape });
}

test "canonical JSON has a stable native round trip and matches admitted byte counts" {
    try testing.fuzz({}, generated, .{ .corpus = &.{
        "",
        "\xff",
        "null",
        "[true,-0,1e300,1e-300,9007199254740993]",
        "[\u{2028}]",
        "{\"10\":1,\"2\":2,\"z\":0,\"__proto__\":{\"a\":null}}",
        "{\"z\":\"\\uD800\",\"\\uDFFF\":42,\"\\uE000\":16}",
        "{\"z\":\"\\uD83D\\uDE3A\",\"a\":\"\\n\\u0000\"}",
        "{\"\\u0061\":1,\"a\":[null]}",
        "{\"p\":1e800}",
        "[\"x\",}",
    } });
}
