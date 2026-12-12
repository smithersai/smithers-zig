//! Strict text and byte input for Smithers' one-way SHA-256 boundary.
const std = @import("std");
const crypto = @import("../crypto.zig");
const host = @import("host.zig");
const incremental = @import("incremental.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const Digest = [64]u8;
pub const error_tag = "@smthrs/crypto/Sha256Error";
pub const schema_id = "@smthrs/crypto/Sha256";
pub const digest_brand = schema_id ++ "/Digest";
pub const Sha256Error = crypto.Sha256Error || error{ InvalidInput, TextEncodingFailed };
pub const Sha256ErrorCode = enum {
    invalid_input,
    invalid_text,
    text_encoding_failed,
    digest_failed,
    invalid_digest,

    pub fn fromError(err: Sha256Error) Sha256ErrorCode {
        return switch (err) {
            error.InvalidInput => .invalid_input,
            error.InvalidText => .invalid_text,
            error.TextEncodingFailed => .text_encoding_failed,
            error.DigestFailed => .digest_failed,
            error.InvalidDigest => .invalid_digest,
        };
    }
};

/// Supplies the synchronous SHA-256-only digest service to callers that
/// already accept injected host hashing.
pub const sync_crypto: host.Digests = .{ .compute = syncDigest };

fn syncDigest(_: ?*anyopaque, io: Io, algorithm: host.Algorithm, data: []const u8, output: []u8) (crypto.DigestError || Io.Cancelable)!void {
    if (algorithm != .sha256 or output.len != 32) return error.DigestFailed;
    host.Digests.standard.bytes(io, .sha256, data, output) catch |err| switch (err) {
        error.InvalidDigest => return error.DigestFailed,
        else => |cause| return cause,
    };
}

pub const Input = union(enum) {
    text: []const u8,
    bytes: []const u8,

    fn view(input: Input) Sha256Error![]const u8 {
        switch (input) {
            .bytes => |bytes| return bytes,
            .text => |text| {
                if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidText;
                return text;
            },
        }
    }
};

pub fn parse(value: []const u8) Sha256Error!Digest {
    return crypto.parseDigest(value);
}

pub fn digestSync(input: Input) Sha256Error!Digest {
    var state: incremental.State = .{};
    try state.update(try input.view());
    return state.finish();
}

/// Give the host a private snapshot until the injected digest operation ends.
pub fn digest(allocator: Allocator, io: Io, digests: host.Digests, input: Input) (Sha256Error || Allocator.Error || Io.Cancelable)!Digest {
    return switch (try decode(allocator, io, digests, input)) {
        .value => |value| value,
        .issue => |issue| switch (issue) {
            .invalid_value => |failure| switch (failure.code) {
                .invalid_input => error.InvalidInput,
                .invalid_text => error.InvalidText,
                .text_encoding_failed => error.TextEncodingFailed,
                .digest_failed => error.DigestFailed,
                .invalid_digest => error.InvalidDigest,
            },
            .expected_input, .forbidden => error.InvalidInput,
        },
    };
}

pub const Failure = struct {
    pub const tag = error_tag;
    code: Sha256ErrorCode,
    cause: ?anyerror = null,
    digest_bytes: ?usize = null,
    unpaired_surrogate: bool = false,

    pub fn writeMessage(failure: Failure, writer: *Io.Writer) Io.Writer.Error!void {
        try writer.print("[{s}] ", .{@tagName(failure.code)});
        switch (failure.code) {
            .invalid_input => try writer.writeAll("SHA-256 input must be a string or Uint8Array"),
            .invalid_text => try writer.writeAll(if (failure.unpaired_surrogate)
                "SHA-256 text input contains an unpaired UTF-16 surrogate"
            else
                "SHA-256 text input must be well-formed UTF-8"),
            .text_encoding_failed => try writer.writeAll("SHA-256 text input could not be encoded as UTF-8"),
            .digest_failed => try writer.writeAll("The injected Crypto service failed to compute SHA-256"),
            .invalid_digest => if (failure.digest_bytes) |count|
                try writer.print("The injected Crypto service returned {d} SHA-256 bytes; expected 32", .{count})
            else
                try writer.writeAll("The injected Crypto service returned an invalid SHA-256 digest"),
        }
    }
};

pub const SchemaIssue = union(enum) {
    expected_input,
    invalid_value: Failure,
    forbidden,

    pub fn writeMessage(issue: SchemaIssue, writer: *Io.Writer) Io.Writer.Error!void {
        switch (issue) {
            .expected_input => try writer.writeAll("Expected Uint8Array"),
            .invalid_value => |failure| try failure.writeMessage(writer),
            .forbidden => try writer.writeAll("A digest cannot be converted back into its source bytes"),
        }
    }
};

pub const Decoded = union(enum) { value: Digest, issue: SchemaIssue };
pub const Encoded = union(enum) { json: std.json.Value, bytes: []const u8 };

/// A JSON string or an explicit byte view can be decoded. Issue values own
/// no input bytes and never store an original JSON value.
pub fn decodeUnknown(allocator: Allocator, io: Io, digests: host.Digests, input: Encoded) (Allocator.Error || Io.Cancelable)!Decoded {
    return switch (input) {
        .bytes => |bytes| decode(allocator, io, digests, .{ .bytes = bytes }),
        .json => |json| switch (json) {
            .string => |text| decode(allocator, io, digests, .{ .text = text }),
            else => .{ .issue = .expected_input },
        },
    };
}

pub fn encode(_: Digest) SchemaIssue {
    return .forbidden;
}

fn decode(allocator: Allocator, io: Io, digests: host.Digests, input: Input) (Allocator.Error || Io.Cancelable)!Decoded {
    try io.checkCancel();
    const source = input.view() catch |err| return .{ .issue = .{ .invalid_value = .{
        .code = Sha256ErrorCode.fromError(err),
        .unpaired_surrogate = input == .text and std.unicode.wtf8ValidateSlice(input.text),
    } } };
    const data = try allocator.dupe(u8, source);
    defer allocator.free(data);
    defer std.crypto.secureZero(u8, data);
    var output: [32]u8 = undefined;
    const count = digests.measure(io, .sha256, data, &output) catch |err| {
        if (err == error.Canceled) return error.Canceled;
        return .{ .issue = .{ .invalid_value = .{ .code = .digest_failed, .cause = err } } };
    };
    if (count != output.len) return .{ .issue = .{ .invalid_value = .{ .code = .invalid_digest, .digest_bytes = count } } };
    return .{ .value = std.fmt.bytesToHex(output, .lower) };
}

test "SHA-256 snapshots the supplied view before handing it to the host" {
    const Fixture = struct {
        fn digestBytes(_: ?*anyopaque, _: Io, algorithm: host.Algorithm, data: []const u8, output: []u8) crypto.DigestError!void {
            if (algorithm != .sha256 or !std.mem.eql(u8, data, "abc")) return error.DigestFailed;
            // The host receives only the transient private allocation.
            @constCast(data)[0] = 'z';
            @memset(output, 0x1e);
        }
    };
    const expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    try std.testing.expectEqualStrings(expected, &(try digestSync(.{ .text = "abc" })));
    try std.testing.expectEqualStrings(expected, &(try digestSync(.{ .bytes = "zabcz"[1..4] })));
    var bytes = "abc".*;
    const service: host.Digests = .{ .compute = Fixture.digestBytes };
    const result = try digest(std.testing.allocator, std.testing.io, service, .{ .bytes = &bytes });
    const injected: [32]u8 = @splat(0x1e);
    try std.testing.expectEqualStrings(&std.fmt.bytesToHex(injected, .lower), &result);
    try std.testing.expectEqualStrings("abc", &bytes);
    try std.testing.expectEqual(result, try parse(&result));
    try std.testing.expectError(error.InvalidText, digest(std.testing.allocator, std.testing.io, service, .{ .text = "\xed\xa0\x80" }));
    try std.testing.expectError(error.DigestFailed, digest(std.testing.allocator, std.testing.io, service, .{ .text = "different" }));
}

test "synchronous SHA-256 service admits only the SHA-256 algorithm" {
    const io = std.testing.io;
    var bytes: [32]u8 = undefined;
    try sync_crypto.bytes(io, .sha256, "abc", &bytes);
    try std.testing.expectEqualStrings(&(try digestSync(.{ .text = "abc" })), &std.fmt.bytesToHex(bytes, .lower));
    const algorithms = [_]host.Algorithm{ .md5, .sha1, .sha384, .sha512 };
    var output: [64]u8 = @splat(0xac);
    for (algorithms) |algorithm| {
        try std.testing.expectError(error.DigestFailed, sync_crypto.bytes(io, algorithm, "abc", output[0..algorithm.size()]));
    }
    try std.testing.expect(std.mem.allEqual(u8, &output, 0xac));
}

test "SHA-256 schema matches input-private digests and Effect issue messages" {
    const Fixture = struct {
        count: usize = 32,
        failure: ?anyerror = null,
        calls: usize = 0,

        fn measure(context: ?*anyopaque, _: Io, algorithm: host.Algorithm, bytes: []const u8, out: []u8) anyerror!usize {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.MissingFixture));
            fixture.calls += 1;
            if (algorithm != .sha256 or !std.mem.eql(u8, bytes, "lookup-material")) return error.BadRequest;
            if (fixture.failure) |cause| return cause;
            @memset(out, 0x1e);
            return fixture.count;
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const encoded: Encoded = .{ .json = .{ .string = "lookup-material" } };
    var fixture: Fixture = .{};
    const digests: host.Digests = .{ .context = &fixture, .measured = Fixture.measure };
    const result = try decodeUnknown(allocator, io, digests, encoded);
    try std.testing.expect(result == .value);
    const bytes: [32]u8 = @splat(0x1e);
    try std.testing.expectEqualStrings(&std.fmt.bytesToHex(bytes, .lower), &result.value);

    var message: [160]u8 = undefined;
    const malformed = [_]struct { count: usize, message: []const u8 }{
        .{ .count = 31, .message = "[invalid_digest] The injected Crypto service returned 31 SHA-256 bytes; expected 32" },
        .{ .count = 33, .message = "[invalid_digest] The injected Crypto service returned 33 SHA-256 bytes; expected 32" },
    };
    for (malformed) |sample| {
        fixture.count = sample.count;
        const broken = try decodeUnknown(allocator, io, digests, encoded);
        try std.testing.expect(broken == .issue and broken.issue == .invalid_value);
        try std.testing.expectEqual(Sha256ErrorCode.invalid_digest, broken.issue.invalid_value.code);
        try std.testing.expectEqual(sample.count, broken.issue.invalid_value.digest_bytes.?);
        var writer = Io.Writer.fixed(&message);
        try broken.issue.writeMessage(&writer);
        try std.testing.expectEqualStrings(sample.message, writer.buffered());
        var output: [32]u8 = @splat(0xac);
        try std.testing.expectError(error.InvalidDigest, digests.bytes(io, .sha256, encoded.json.string, &output));
        try std.testing.expect(std.mem.allEqual(u8, &output, 0xac));
    }

    fixture.failure = error.FixtureCause;
    const failed = try decodeUnknown(allocator, io, digests, encoded);
    try std.testing.expect(failed == .issue and failed.issue == .invalid_value);
    try std.testing.expectEqual(error.FixtureCause, failed.issue.invalid_value.cause.?);
    try std.testing.expectEqualStrings("@smthrs/crypto/Sha256Error", Failure.tag);
    var writer = Io.Writer.fixed(&message);
    try failed.issue.writeMessage(&writer);
    try std.testing.expectEqualStrings("[digest_failed] The injected Crypto service failed to compute SHA-256", writer.buffered());
    try std.testing.expectError(error.DigestFailed, digest(allocator, io, digests, .{ .bytes = "lookup-material" }));
    fixture.failure = error.Canceled;
    try std.testing.expectError(error.Canceled, decodeUnknown(allocator, io, digests, encoded));

    const count = fixture.calls;
    const surrogate = try decodeUnknown(allocator, io, digests, .{ .json = .{ .string = "\xed\xa0\x80" } });
    try std.testing.expect(surrogate == .issue and surrogate.issue == .invalid_value);
    writer = Io.Writer.fixed(&message);
    try surrogate.issue.writeMessage(&writer);
    try std.testing.expectEqualStrings("[invalid_text] SHA-256 text input contains an unpaired UTF-16 surrogate", writer.buffered());
    const invalid = try decodeUnknown(allocator, io, digests, .{ .json = .{ .integer = 4 } });
    try std.testing.expect(invalid == .issue and invalid.issue == .expected_input);
    writer = Io.Writer.fixed(&message);
    try invalid.issue.writeMessage(&writer);
    try std.testing.expectEqualStrings("Expected Uint8Array", writer.buffered());
    writer = Io.Writer.fixed(&message);
    try encode(result.value).writeMessage(&writer);
    try std.testing.expectEqualStrings("A digest cannot be converted back into its source bytes", writer.buffered());
    try std.testing.expectEqual(count, fixture.calls);
}
