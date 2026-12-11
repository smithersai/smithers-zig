// SPDX-License-Identifier: AGPL-3.0-or-later
const std = @import("std");
const status = @import("../working_status.zig");
const campaign = @import("status_campaign.zig");
const testing = std.testing;

const fixture_path = "/fixture/雪🚀";
const snapshot: status.Snapshot = .{ .backend = .git, .change_id = "shortid", .working_commit = "cafebabe", .parents = &.{"deadbeef"}, .changes = &.{} };
const clean = "{\"backend\":\"git\",\"branch\":\"shortid\",\"head\":\"shortid\",\"changes\":[]}";

test "FFI synthetic status corpus preserves logical line counts and owns each stable snapshot result" {
    const report = try campaign.run(testing.allocator, testing.io, .{});
    try testing.expectEqual(campaign.default_seed, report.seed);
    try testing.expectEqual(campaign.default_cases, report.cases);
    try testing.expectEqual(campaign.default_cases * 2, report.reads);
    // Independently calculated from the seeded line model and length-prefixed JSON.
    const fingerprint = std.fmt.bytesToHex(report.response_sha256, .lower);
    try testing.expectEqualStrings("0dfa2b3940e6b9e694d3f3507859e23fbee633efc2dbfa269849035f13c3850e", &fingerprint);
    const replay = try campaign.run(testing.allocator, testing.io, .{});
    try testing.expectEqualDeep(report, replay);
    const alternate = try campaign.run(testing.allocator, testing.io, .{ .seed = 13 });
    try testing.expect(!std.mem.eql(u8, &report.response_sha256, &alternate.response_sha256));
    try testing.expectError(error.InvalidCaseCount, campaign.run(testing.allocator, testing.io, .{ .cases = 0 }));
}

test "FFI nullable, invalid UTF-8 and first terminator are distinguished on owned path storage" {
    const allocator = testing.allocator;
    var fixture: campaign.Fixture = .{ .expected_path = fixture_path, .outcome = .{ .snapshot = snapshot } };
    const abi = fixture.abi(allocator, testing.io);
    const absent = abi.workingTreeStatus(null) orelse return error.NullResponse;
    defer abi.freeString(absent);
    try testing.expectEqualStrings("{\"error\":\"store_path must not be null\",\"code\":\"invalid_argument\"}", std.mem.span(absent));
    const invalid = try allocator.dupeSentinel(u8, "/fixture/\xff", 0);
    defer allocator.free(invalid);
    const refused = abi.workingTreeStatus(invalid.ptr) orelse return error.NullResponse;
    defer abi.freeString(refused);
    try testing.expectEqualStrings("{\"error\":\"store_path must contain valid UTF-8\",\"code\":\"invalid_argument\"}", std.mem.span(refused));
    try testing.expectEqual(@as(u32, 0), fixture.reads);
    const suffix = try allocator.dupeSentinel(u8, fixture_path ++ "\x00unused", 0);
    defer allocator.free(suffix);
    const accepted = abi.workingTreeStatus(suffix.ptr) orelse return error.NullResponse;
    defer abi.freeString(accepted);
    try testing.expectEqualStrings(clean, std.mem.span(accepted));
    try testing.expectEqualStrings(fixture_path ++ "\x00unused", suffix);
    try testing.expectEqual(@as(u32, 1), fixture.reads);
    abi.freeString(null);
}

test "FFI status scans an owned C string up to its exact admitted byte length" {
    const allocator = testing.allocator;
    var fixture: campaign.Fixture = .{ .expected_path = "", .outcome = .{ .snapshot = snapshot } };
    const abi = fixture.abi(allocator, testing.io);
    const cases = [_]struct { len: usize, valid: bool }{
        .{ .len = 0, .valid = true },
        .{ .len = 65_535, .valid = true },
        .{ .len = 65_536, .valid = true },
        .{ .len = 65_537, .valid = false },
    };
    for (cases) |case| {
        const allocated = try allocator.allocSentinel(u8, case.len, 0);
        defer allocator.free(allocated);
        @memset(allocated, 'p');
        if (allocated.len != 0) allocated[0] = '/';
        fixture.expected_path = allocated;
        const before = fixture.reads;
        const result = abi.workingTreeStatus(allocated.ptr) orelse return error.NullResponse;
        defer abi.freeString(result);
        if (case.valid) {
            try testing.expectEqualStrings(clean, std.mem.span(result));
            try testing.expectEqual(before + 1, fixture.reads);
        } else {
            try testing.expectEqualStrings("{\"error\":\"store_path exceeds the length limit\",\"code\":\"invalid_argument\"}", std.mem.span(result));
            try testing.expectEqual(before, fixture.reads);
        }
    }
}

test "FFI status returns every pinned typed error with its complete message and releases ownership" {
    const allocator = testing.allocator;
    const cases = [_]struct { code: status.FfiErrorCode, wire_code: []const u8, message: []const u8 }{
        .{ .code = .file_not_found, .wire_code = "file_not_found", .message = "file not found in change" },
        .{ .code = .workspace_source_missing, .wire_code = "workspace_source_missing", .message = "workspace source not retained" },
        .{ .code = .landing_receipt_missing, .wire_code = "landing_receipt_missing", .message = "landing receipt not found" },
        .{ .code = .invalid_argument, .wire_code = "invalid_argument", .message = "invalid path" },
        .{ .code = .bad_request, .wire_code = "bad_request", .message = "could not read the requested snapshot" },
        .{ .code = .not_found, .wire_code = "not_found", .message = "repository not found" },
        .{ .code = .unprocessable_entity, .wire_code = "unprocessable_entity", .message = "unsupported fixture backend" },
        .{ .code = .conflict, .wire_code = "conflict", .message = "working copy observation conflicted" },
        .{ .code = .internal, .wire_code = "internal", .message = "fixture observation failed" },
    };
    const path = try allocator.dupeSentinel(u8, fixture_path, 0);
    defer allocator.free(path);
    var fixture: campaign.Fixture = .{ .expected_path = path, .outcome = .{ .snapshot = snapshot } };
    const abi = fixture.abi(allocator, testing.io);
    for (cases) |case| {
        fixture.outcome = .{ .err = .{ .code = case.code, .message = case.message } };
        const response = abi.workingTreeStatus(path.ptr) orelse return error.NullResponse;
        defer abi.freeString(response);
        const expected = try std.fmt.allocPrint(allocator, "{{\"error\":\"{s}\",\"code\":\"{s}\"}}", .{ case.message, case.wire_code });
        defer allocator.free(expected);
        try testing.expectEqualStrings(expected, std.mem.span(response));
    }
    try testing.expectEqual(@as(u32, cases.len), fixture.reads);
    fixture.outcome = .{ .err = .{ .code = .internal, .message = "invalid evidence \xff" } };
    const malformed = abi.workingTreeStatus(path.ptr) orelse return error.NullResponse;
    defer abi.freeString(malformed);
    try testing.expectEqualStrings("{\"error\":\"repository operation failed\",\"code\":\"internal\"}", std.mem.span(malformed));
    fixture.outcome = error.Canceled;
    const canceled = abi.workingTreeStatus(path.ptr) orelse return error.NullResponse;
    defer abi.freeString(canceled);
    try testing.expectEqualStrings("{\"error\":\"working-tree status read was interrupted\",\"code\":\"internal\"}", std.mem.span(canceled));
    fixture.outcome = error.OutOfMemory;
    try testing.expect(abi.workingTreeStatus(path.ptr) == null);
    fixture.outcome = .{ .snapshot = snapshot };
    const healthy = abi.workingTreeStatus(path.ptr) orelse return error.NullResponse;
    defer abi.freeString(healthy);
    try testing.expectEqualStrings(clean, std.mem.span(healthy));
}

test "FFI working status preserves repeated and reordered line deltas and sorted change kinds" {
    const allocator = testing.allocator;
    const path = try allocator.dupeSentinel(u8, fixture_path, 0);
    defer allocator.free(path);
    var observed = snapshot;
    observed.changes = &.{
        .{ .path = "reordered.txt", .before = .{ .file = "a\nb\n" }, .after = .{ .file = "b\na\n" } },
        .{ .path = "new.md", .after = .{ .file = "alpha\r\nbeta" } },
        .{ .path = "duplicates.txt", .before = .{ .file = "a\na\nb\n" }, .after = .{ .file = "a\nb\na\n" } },
        .{ .path = "deleted.bin", .before = .{ .file = "\xff" } },
        .{ .path = "link", .before = .non_file, .after = .non_file },
    };
    var fixture: campaign.Fixture = .{ .expected_path = path, .outcome = .{ .snapshot = observed } };
    const abi = fixture.abi(allocator, testing.io);
    const response = abi.workingTreeStatus(path.ptr) orelse return error.NullResponse;
    defer abi.freeString(response);
    try testing.expectEqualStrings(
        "{\"backend\":\"git\",\"branch\":\"shortid\",\"head\":\"shortid\",\"changes\":[" ++
            "{\"path\":\"deleted.bin\",\"status\":\"deleted\",\"staged\":true,\"add\":0,\"del\":0}," ++
            "{\"path\":\"duplicates.txt\",\"status\":\"modified\",\"staged\":true,\"add\":1,\"del\":1}," ++
            "{\"path\":\"link\",\"status\":\"modified\",\"staged\":true,\"add\":0,\"del\":0}," ++
            "{\"path\":\"new.md\",\"status\":\"added\",\"staged\":true,\"add\":2,\"del\":0}," ++
            "{\"path\":\"reordered.txt\",\"status\":\"modified\",\"staged\":true,\"add\":1,\"del\":1}]}",
        std.mem.span(response),
    );
    observed.changes = &.{ observed.changes[0], observed.changes[0] };
    fixture.outcome = .{ .snapshot = observed };
    const duplicate = abi.workingTreeStatus(path.ptr) orelse return error.NullResponse;
    defer abi.freeString(duplicate);
    try testing.expectEqualStrings("{\"error\":\"repository returned an invalid status snapshot\",\"code\":\"internal\"}", std.mem.span(duplicate));
}
