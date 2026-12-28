const std = @import("std");
const errors = @import("../errors.zig");
const testing = std.testing;

const reference = "https://github.com/smithersai/smithers/blob/main/packages/errors/docs/reference/error-codes.md";

test "Smithers error catalog retains both documented codes without inherited or retired entries" {
    try testing.expectEqualSlices(errors.SmithersErrorCode, &.{ .INVALID_INPUT, .INTEGRATION_ERROR }, errors.smithers_error_codes);
    try testing.expectEqualStrings(reference, errors.ERROR_REFERENCE_URL);
    for (errors.smithers_error_codes) |code| {
        const definition = errors.getSmithersErrorDefinition(@tagName(code)).?;
        try testing.expectEqualDeep(errors.smithers_error_definitions.get(code), definition);
        try testing.expect(definition.when.len != 0 and definition.details.len != 0);
    }
    for ([_][]const u8{ "constructor", "__proto__", "toString", "TELEGRAM_API_ERROR", "TELEGRAM_INIT_DATA_INVALID", "UNSUPPORTED" }) |unknown| {
        try testing.expect(!errors.isSmithersErrorCode(unknown));
        try testing.expect(errors.getSmithersErrorDefinition(unknown) == null);
    }
}

test "Smithers native identity, tag routing and structural admission are independent" {
    const allocator = testing.allocator;
    var native = try errors.SmithersError.make(allocator, .INTEGRATION_ERROR, "poll failed", null, .{ .tag = "IntegrationError" });
    defer native.deinit();
    try testing.expect(errors.isSmithersError(native));
    try testing.expect(errors.isSmithersError(&native));
    try testing.expect(errors.isSmithersError(@as(?*const errors.SmithersError, &native)));
    try testing.expect(!errors.isSmithersError(@as(?*const errors.SmithersError, null)));
    try testing.expect(errors.matchesSmithersError(&native));
    try testing.expect(native.matchesTag("IntegrationError"));
    try testing.expect(!native.matchesTag(errors.smithers_error_tag));
    try testing.expectEqualStrings("IntegrationError", native.name());
    try testing.expectEqualStrings(reference, native.docsUrl());
    try testing.expectEqual(.INTEGRATION_ERROR, native.shape().code);

    const base = try std.json.parseFromSlice(std.json.Value, allocator, "{\"_tag\":\"SmithersError\",\"code\":\"INTEGRATION_ERROR\"}", .{});
    defer base.deinit();
    try testing.expect(errors.matchesSmithersError(base.value));
    try testing.expect(!errors.isSmithersError(base.value));
    try testing.expect(!errors.hasSmithersErrorShape(base.value));

    const foreign = try std.json.parseFromSlice(std.json.Value, allocator,
        \\{"_tag":"IntegrationError","code":"INTEGRATION_ERROR","summary":"foreign","docsUrl":"other-version","details":{"retryable":true}}
    , .{});
    defer foreign.deinit();
    try testing.expect(!errors.isSmithersError(foreign.value));
    try testing.expect(!errors.matchesSmithersError(foreign.value));
    try testing.expect(errors.matchesErrorTag(foreign.value, "IntegrationError"));
    const narrowed = errors.smithersErrorShape(foreign.value).?;
    try testing.expectEqual(.INTEGRATION_ERROR, narrowed.code);
    try testing.expectEqualStrings("other-version", narrowed.docs_url);
    try testing.expectEqualStrings("foreign", narrowed.summary);
    try testing.expect(narrowed.details.?.get("retryable").?.bool);
}

test "Smithers wire shape accepts absent or object details and refuses incomplete or non-record fields" {
    const allocator = testing.allocator;
    for ([_][]const u8{
        "{\"code\":\"INVALID_INPUT\",\"summary\":\"\",\"docsUrl\":\"\"}",
        "{\"code\":\"INTEGRATION_ERROR\",\"summary\":\"s\",\"docsUrl\":\"other\",\"details\":{}}",
    }) |text| {
        const record = try std.json.parseFromSlice(std.json.Value, allocator, text, .{});
        defer record.deinit();
        try testing.expect(errors.hasSmithersErrorShape(record.value));
    }
    for ([_][]const u8{
        "null",                                                                              "[]",                                                                              "{\"name\":\"SmithersError\"}",
        "{\"code\":\"UNSUPPORTED\",\"summary\":\"s\",\"docsUrl\":\"d\"}",                    "{\"code\":\"INVALID_INPUT\",\"summary\":\"s\"}",                                  "{\"code\":\"INVALID_INPUT\",\"summary\":17,\"docsUrl\":\"d\"}",
        "{\"code\":\"INVALID_INPUT\",\"summary\":\"s\",\"docsUrl\":\"d\",\"details\":null}", "{\"code\":\"INVALID_INPUT\",\"summary\":\"s\",\"docsUrl\":\"d\",\"details\":[]}",
    }) |text| {
        const record = try std.json.parseFromSlice(std.json.Value, allocator, text, .{});
        defer record.deinit();
        try testing.expect(!errors.hasSmithersErrorShape(record.value));
    }
}

test "Smithers JSON keeps metadata order and borrows nested details while retaining a shallow snapshot" {
    const allocator = testing.allocator;
    var context = try std.json.parseFromSlice(std.json.Value, allocator,
        \\{"reason":"transport","context":{"before":-0.0,"10":1e+21,"2":1e-6,"01":"keep"},"__proto__":{"documented":true},"text":"fixture"}
    , .{});
    defer context.deinit();
    var failure = try errors.SmithersError.make(allocator, .INTEGRATION_ERROR, "poll failed", context.value.object, .{
        .cause = .null,
        .tag = "IntegrationError",
    });
    defer failure.deinit();
    context.value.object.getPtr("reason").?.* = .{ .string = "replaced" };
    const nested = context.value.object.getPtr("context").?;
    nested.object.getPtr("01").?.* = .{ .string = "updated" };
    try testing.expect(failure.cause.? == .null);
    try testing.expectEqualStrings("poll failed See " ++ reference, failure.message);
    const bytes = try std.json.Stringify.valueAlloc(allocator, failure.withFields(.{ .reason = "poll-failed" }), .{});
    defer allocator.free(bytes);
    try testing.expectEqualStrings(
        "{\"code\":\"INTEGRATION_ERROR\",\"summary\":\"poll failed\",\"docsUrl\":\"" ++ reference ++
            "\",\"details\":{\"reason\":\"transport\",\"context\":{\"2\":0.000001,\"10\":1e+21,\"before\":0,\"01\":\"updated\"}," ++
            "\"__proto__\":{\"documented\":true},\"text\":\"fixture\"},\"_tag\":\"IntegrationError\",\"reason\":\"poll-failed\"}",
        bytes,
    );
}

test "Smithers JSON distinguishes absent context from empty context and retains defined falsy causes" {
    const allocator = testing.allocator;
    const causes: []const std.json.Value = &.{ .null, .{ .bool = false }, .{ .integer = 0 }, .{ .string = "" } };
    for (causes) |cause| {
        var failure = try errors.SmithersError.make(allocator, .INVALID_INPUT, "x", null, .{ .cause = cause });
        defer failure.deinit();
        try testing.expectEqualDeep(cause, failure.cause.?);
        const encoded = try std.json.Stringify.valueAlloc(allocator, failure, .{});
        defer allocator.free(encoded);
        try testing.expectEqualStrings("{\"code\":\"INVALID_INPUT\",\"summary\":\"x\",\"docsUrl\":\"" ++ reference ++ "\",\"_tag\":\"SmithersError\"}", encoded);
    }
    var empty = try errors.SmithersError.make(allocator, .INVALID_INPUT, "x", .empty, .{});
    defer empty.deinit();
    try testing.expect(empty.cause == null);
    const encoded = try std.json.Stringify.valueAlloc(allocator, empty, .{});
    defer allocator.free(encoded);
    try testing.expectEqualStrings("{\"code\":\"INVALID_INPUT\",\"summary\":\"x\",\"docsUrl\":\"" ++ reference ++ "\",\"details\":{},\"_tag\":\"SmithersError\"}", encoded);
}

test "Smithers native metadata serialization writes shared references and reports cycles" {
    const allocator = testing.allocator;
    var shared: std.json.Array = .init(allocator);
    defer shared.deinit();
    try shared.append(.{ .float = std.math.nan(f64) });
    try shared.append(.{ .integer = 9_007_199_254_740_993 });
    var root: std.json.ObjectMap = .empty;
    defer root.deinit(allocator);
    try root.put(allocator, "a", .{ .array = shared });
    try root.put(allocator, "b", .{ .array = shared });
    var failure = try errors.SmithersError.make(allocator, .INVALID_INPUT, "fixture", root, .{});
    defer failure.deinit();
    const encoded = try std.json.Stringify.valueAlloc(allocator, failure, .{});
    defer allocator.free(encoded);
    try testing.expect(std.mem.indexOf(u8, encoded, "\"details\":{\"a\":[null,9007199254740992],\"b\":[null,9007199254740992]}") != null);
    shared.items[0] = .{ .array = shared };
    var out = std.Io.Writer.Allocating.init(allocator);
    defer out.deinit();
    try testing.expectError(error.WriteFailed, std.json.Stringify.value(failure, .{}, &out.writer));
}

test "Smithers frees the tag when an empty summary needs no arena storage" {
    var failure = try errors.SmithersError.make(testing.allocator, .INVALID_INPUT, "", null, .{});
    defer failure.deinit();
    try testing.expectEqualStrings(errors.smithers_error_tag, failure.tag);
}

test "Smithers adapter array indices precede base fields in JavaScript property order" {
    const allocator = testing.allocator;
    var failure = try errors.SmithersError.make(allocator, .INTEGRATION_ERROR, "poll failed", null, .{});
    defer failure.deinit();
    const bytes = try std.json.Stringify.valueAlloc(allocator, failure.withFields(.{
        .reason = "transport",
        .@"10" = "ten",
        .@"01" = "leading zero",
        .@"4294967295" = "not an index",
        .@"2" = std.json.Value{ .integer = 2 },
        .@"4294967294" = "last index",
        .@"0" = "zero",
    }), .{});
    defer allocator.free(bytes);
    try testing.expectEqualStrings(
        "{\"0\":\"zero\",\"2\":2,\"10\":\"ten\",\"4294967294\":\"last index\"," ++
            "\"code\":\"INTEGRATION_ERROR\",\"summary\":\"poll failed\",\"docsUrl\":\"" ++ reference ++
            "\",\"_tag\":\"SmithersError\",\"reason\":\"transport\",\"01\":\"leading zero\",\"4294967295\":\"not an index\"}",
        bytes,
    );
}
