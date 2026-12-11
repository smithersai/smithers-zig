// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const proto = @import("proto.zig");
const testing = std.testing;

test "SimpleBackend Tree and File fields match pinned SimpleStore bytes" {
    const allocator = testing.allocator;
    var file = proto.Encoder.init(allocator);
    defer file.deinit();
    try file.bytes(1, "\xff\x00");
    try file.varint(2, 1);
    const file_bytes = try file.finish();
    defer allocator.free(file_bytes);
    var value = proto.Encoder.init(allocator);
    defer value.deinit();
    try value.bytes(2, file_bytes);
    const value_bytes = try value.finish();
    defer allocator.free(value_bytes);
    var entry = proto.Encoder.init(allocator);
    defer entry.deinit();
    try entry.bytes(1, "a");
    try entry.bytes(2, value_bytes);
    const entry_bytes = try entry.finish();
    defer allocator.free(entry_bytes);
    var tree = proto.Encoder.init(allocator);
    defer tree.deinit();
    try tree.bytes(1, entry_bytes);
    const encoded = try tree.finish();
    defer allocator.free(encoded);
    try testing.expectEqualSlices(u8, "\x0a\x0d\x0a\x01a\x12\x08\x12\x06\x0a\x02\xff\x00\x10\x01", encoded);

    var read_tree: proto.Decoder = .{ .bytes = encoded };
    const child = (try read_tree.next()).?;
    try testing.expectEqual(@as(u29, 1), child.tag);
    var read_entry: proto.Decoder = .{ .bytes = child.value.bytes };
    try testing.expectEqualStrings("a", (try read_entry.next()).?.value.bytes);
    var read_value: proto.Decoder = .{ .bytes = (try read_entry.next()).?.value.bytes };
    const oneof_field = (try read_value.next()).?;
    try testing.expectEqual(@as(u29, 2), oneof_field.tag);
    var read_file: proto.Decoder = .{ .bytes = oneof_field.value.bytes };
    const id = (try read_file.next()).?;
    try testing.expectEqual(@as(u29, 1), id.tag);
    try testing.expectEqualSlices(u8, "\xff\x00", id.value.bytes);
    try testing.expectEqual(encoded[11..13].ptr, id.value.bytes.ptr);
    const executable = (try read_file.next()).?;
    try testing.expectEqual(@as(u29, 2), executable.tag);
    try testing.expectEqual(@as(u64, 1), executable.value.varint);
    try testing.expect(try read_file.next() == null);
    try testing.expect(try read_value.next() == null);
    try testing.expect(try read_entry.next() == null);
    try testing.expect(try read_tree.next() == null);
}

test "SimpleBackend operation timestamps and optional empty fields retain their wire presence" {
    const allocator = testing.allocator;
    var timestamp = proto.Encoder.init(allocator);
    defer timestamp.deinit();
    try timestamp.varint(1, @bitCast(@as(i64, -1)));
    try timestamp.varint(2, @bitCast(@as(i64, -480)));
    const time_bytes = try timestamp.finish();
    defer allocator.free(time_bytes);
    const expected_time = "\x08\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01" ++
        "\x10\xa0\xfc\xff\xff\xff\xff\xff\xff\xff\x01";
    try testing.expectEqualSlices(u8, expected_time, time_bytes);
    var operation = proto.Encoder.init(allocator);
    defer operation.deinit();
    try operation.bytes(1, time_bytes);
    try operation.bytes(3, "recorded");
    try operation.bytes(8, "");
    const metadata = try operation.finish();
    defer allocator.free(metadata);
    try testing.expectEqualSlices(u8, "\x0a\x16" ++ expected_time ++ "\x1a\x08recorded\x42\x00", metadata);
    var read: proto.Decoder = .{ .bytes = metadata };
    var read_time: proto.Decoder = .{ .bytes = (try read.next()).?.value.bytes };
    try testing.expectEqual(@as(i64, -1), @as(i64, @bitCast((try read_time.next()).?.value.varint)));
    try testing.expectEqual(@as(i32, -480), @as(i32, @bitCast(@as(u32, @truncate((try read_time.next()).?.value.varint)))));
    try testing.expectEqualStrings("recorded", (try read.next()).?.value.bytes);
    const empty = (try read.next()).?;
    try testing.expectEqual(@as(u29, 8), empty.tag);
    try testing.expectEqual(@as(usize, 0), empty.value.bytes.len);
    try testing.expect(try read.next() == null);
    // finish starts an independent message. Commit.secure_sig can be present and empty.
    try operation.bytes(9, "");
    const signature = try operation.finish();
    defer allocator.free(signature);
    try testing.expectEqualSlices(u8, "\x4a\x00", signature);
    const empty_message = try operation.finish();
    defer allocator.free(empty_message);
    try testing.expectEqual(@as(usize, 0), empty_message.len);
}

test "SimpleBackend field iterator retains exact unsigned width and little-endian fixed values" {
    const allocator = testing.allocator;
    const last = std.math.maxInt(u29);
    var encoder = proto.Encoder.init(allocator);
    defer encoder.deinit();
    try encoder.varint(1, 0);
    try encoder.fixed64(2, 0x0807060504030201);
    try encoder.fixed32(3, 0xfedcba98);
    try encoder.varint(last, std.math.maxInt(u64));
    const encoded = try encoder.finish();
    defer allocator.free(encoded);
    try testing.expectEqualSlices(
        u8,
        "\x08\x00\x11\x01\x02\x03\x04\x05\x06\x07\x08\x1d\x98\xba\xdc\xfe" ++
            "\xf8\xff\xff\xff\x0f\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01",
        encoded,
    );
    var decoder: proto.Decoder = .{ .bytes = encoded };
    try testing.expectEqual(@as(u64, 0), (try decoder.next()).?.value.varint);
    try testing.expectEqual(@as(u64, 0x0807060504030201), (try decoder.next()).?.value.fixed64);
    try testing.expectEqual(@as(u32, 0xfedcba98), (try decoder.next()).?.value.fixed32);
    const maximal = (try decoder.next()).?;
    try testing.expectEqual(last, maximal.tag);
    try testing.expectEqual(std.math.maxInt(u64), maximal.value.varint);
    try testing.expect(try decoder.next() == null);
    var nonminimal: proto.Decoder = .{ .bytes = "\x88\x00\x80\x00" };
    try testing.expectEqual(@as(u64, 0), (try nonminimal.next()).?.value.varint);
    try testing.expect(try nonminimal.next() == null);
}

test "SimpleBackend wire errors leave the failed field unconsumed" {
    const cases = [_]struct { bytes: []const u8, failure: proto.DecodeError }{
        .{ .bytes = "\x00", .failure = error.InvalidFieldNumber },
        .{ .bytes = "\x80\x80\x80\x80\x10", .failure = error.InvalidFieldNumber },
        .{ .bytes = "\x0b", .failure = error.InvalidWireType },
        .{ .bytes = "\x0e", .failure = error.InvalidWireType },
        .{ .bytes = "\x80", .failure = error.UnexpectedEnd },
        .{ .bytes = "\x08\x80", .failure = error.UnexpectedEnd },
        .{ .bytes = "\x0a", .failure = error.UnexpectedEnd },
        .{ .bytes = "\x0a\x02x", .failure = error.UnexpectedEnd },
        .{ .bytes = "\x0d\x01\x02\x03", .failure = error.UnexpectedEnd },
        .{ .bytes = "\x09\x01\x02\x03\x04\x05\x06\x07", .failure = error.UnexpectedEnd },
        .{ .bytes = "\x08\xff\xff\xff\xff\xff\xff\xff\xff\xff\x02", .failure = error.VarintOverflow },
        .{ .bytes = "\x08\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80", .failure = error.VarintOverflow },
    };
    for (cases) |case| {
        var read: proto.Decoder = .{ .bytes = case.bytes };
        try testing.expectError(case.failure, read.next());
        try testing.expectEqual(@as(usize, 0), read.offset);
    }
    var read: proto.Decoder = .{ .bytes = "\x08\x00\x12\x02x" };
    try testing.expectEqual(@as(u64, 0), (try read.next()).?.value.varint);
    try testing.expectError(error.UnexpectedEnd, read.next());
    try testing.expectEqual(@as(usize, 2), read.offset);
}

test "SimpleBackend message cap includes both the field header and its body" {
    const allocator = testing.allocator;
    const limit = proto.max_message_bytes;
    const payload = try allocator.alloc(u8, limit + 1);
    defer allocator.free(payload);
    @memset(payload, 'a');
    var enc = proto.Encoder.init(allocator);
    defer enc.deinit();
    try testing.expectError(error.InvalidFieldNumber, enc.varint(0, 1));
    try testing.expectError(error.MessageTooLarge, enc.bytes(1, payload));
    try testing.expectError(error.MessageTooLarge, enc.bytes(1, payload[0 .. limit - 4]));
    try enc.bytes(1, payload[0 .. limit - 5]);
    try testing.expectError(error.MessageTooLarge, enc.varint(2, 0));
    const frozen = try enc.finish();
    defer allocator.free(frozen);
    try testing.expectEqual(limit, frozen.len);
    var decoder: proto.Decoder = .{ .bytes = frozen };
    try testing.expectEqual(limit - 5, (try decoder.next()).?.value.bytes.len);
    try testing.expect(try decoder.next() == null);
    var oversized: proto.Decoder = .{ .bytes = payload };
    try testing.expectError(error.MessageTooLarge, oversized.next());
}

test "SimpleBackend failed allocation preserves previously written fields" {
    var failure = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 1, .resize_fail_index = 0 });
    var enc = proto.Encoder.init(failure.allocator());
    defer enc.deinit();
    try enc.varint(1, 127);
    const next: [40]u8 = @splat('a');
    try testing.expectError(error.OutOfMemory, enc.bytes(2, &next));
    try testing.expectEqualSlices(u8, "\x08\x7f", enc.buffer.items);
    try enc.varint(3, 1);
    try testing.expectEqualSlices(u8, "\x08\x7f\x18\x01", enc.buffer.items);
}
