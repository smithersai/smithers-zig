//! Stable callback identities over explicit source declarations and inert captures.
const std = @import("std");
const crypto = @import("../crypto.zig");
const captures = @import("captures.zig");
const zig_shape = @import("zig_source_shape.zig");

const Allocator = std.mem.Allocator;
pub const Container = captures.Container;
pub const Member = captures.Member;
pub const Value = captures.Value;
pub const normalizeZigSource = zig_shape.normalize;

pub const Algorithm = enum {
    @"sha256-source-ephemeral/v4",
    @"sha256-source-captures/v5",
};

/// The declaration contributes its exact bytes to the cache identity. Zig
/// callers can derive resume material from the source with fromZig().
pub const Revision = struct {
    source: []const u8,
    resume_source: ?[]const u8 = null,
    syntax: enum { explicit, zig } = .explicit,

    pub fn fromZig(source: []const u8) Revision {
        return .{ .source = source, .syntax = .zig };
    }

    fn validate(revision: Revision) error{ InvalidSource, InvalidText }!void {
        if (revision.source.len == 0) return error.InvalidSource;
        if (!std.unicode.utf8ValidateSlice(revision.source)) return error.InvalidText;
        if (revision.resume_source) |normalized| {
            if (revision.syntax == .zig) return error.InvalidSource;
            if (normalized.len == 0) return error.InvalidSource;
            if (!std.unicode.utf8ValidateSlice(normalized)) return error.InvalidText;
        }
    }
};

pub const FunctionIdentity = struct {
    algorithm: Algorithm,
    digest: [64]u8,
    resume_digest: ?[64]u8 = null,

    pub fn writeJson(identity: FunctionIdentity, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try std.json.Stringify.value(.{
            ._tag = "FunctionIdentity",
            .algorithm = @tagName(identity.algorithm),
            .digest = identity.digest,
            .resumeDigest = identity.resume_digest,
        }, .{ .emit_null_optional_fields = false }, writer);
    }
};

pub const CaptureError = Allocator.Error || crypto.Sha256Error || error{
    CaptureCycle,
    CaptureDepthExceeded,
    InvalidCapture,
    InvalidSource,
};

pub const Capture = struct {
    arena: std.heap.ArenaAllocator,
    declaration: *const Container,
    identity: FunctionIdentity,

    /// For nested capture, pass declarations in outer-to-inner order.
    /// The callback receives the innermost detached snapshot.
    pub fn init(allocator: Allocator, digest: crypto.Digest, revision: Revision, declarations: []const *const Container) CaptureError!Capture {
        try revision.validate();
        if (declarations.len == 0) return error.InvalidCapture;
        if (nativeSource(revision.source)) return error.InvalidSource;
        const derived = if (revision.syntax == .zig) try zig_shape.normalize(allocator, revision.source) else null;
        defer if (derived) |source| allocator.free(source);
        const resume_material: ?[]const u8 = revision.resume_source orelse derived;
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        var encoded: std.Io.Writer.Allocating = .init(allocator);
        defer encoded.deinit();
        var declaration: *const Container = undefined;
        const nested = declarations.len - 1;
        for (declarations, 0..) |root, index| {
            if (index < nested) encoded.writer.writeAll("[\"nested\",") catch return error.OutOfMemory;
            declaration = captures.snapshot(allocator, &arena, &encoded.writer, root) catch |err| switch (err) {
                error.WriteFailed => return error.OutOfMemory,
                else => |e| return e,
            };
            if (index < nested) encoded.writer.writeByte(',') catch return error.OutOfMemory;
        }
        encoded.writer.splatByteAll(']', nested) catch return error.OutOfMemory;
        const body = encoded.written();
        return .{
            .arena = arena,
            .declaration = declaration,
            .identity = .{
                .algorithm = .@"sha256-source-captures/v5",
                .digest = try digestDeclaration(allocator, digest, revision.source, body),
                .resume_digest = if (resume_material) |normalized|
                    try digestDeclaration(allocator, digest, normalized, body)
                else
                    null,
            },
        };
    }

    pub fn deinit(capture: *Capture) void {
        capture.arena.deinit();
        capture.* = undefined;
    }
};

/// Own the capture while keeping the callback and argument type explicit.
pub fn Captured(comptime Args: type, comptime Result: type) type {
    return struct {
        capture: Capture,
        operation: *const fn (*const Container, Args) Result,

        const Self = @This();

        pub fn init(
            allocator: Allocator,
            digest: crypto.Digest,
            revision: Revision,
            declarations: []const *const Container,
            operation: *const fn (*const Container, Args) Result,
        ) CaptureError!Self {
            return .{ .capture = try Capture.init(allocator, digest, revision, declarations), .operation = operation };
        }

        pub fn deinit(callback: *Self) void {
            callback.capture.deinit();
            callback.* = undefined;
        }

        pub fn call(callback: *const Self, args: Args) Result {
            return callback.operation(callback.capture.declaration, args);
        }
    };
}

pub const Entropy = struct {
    context: ?*anyopaque = null,
    fill: *const fn (?*anyopaque, std.Io, *[16]u8) std.Io.RandomSecureError!void,

    pub const secure: Entropy = .{ .fill = system };

    fn system(_: ?*anyopaque, io: std.Io, bytes: *[16]u8) std.Io.RandomSecureError!void {
        return io.randomSecure(bytes);
    }
};

pub const IdentityError = Allocator.Error || crypto.Sha256Error || std.Io.RandomSecureError || error{ InvalidSource, OrdinalExhausted };

/// Keep one session for the lifetime of a native callback registry.
/// The owner serializes access when sharing it across threads.
pub const IdentitySession = struct {
    entropy: Entropy,
    nonce: ?[32]u8 = null,
    next_ordinal: u64 = 0,

    pub fn init(entropy: Entropy) IdentitySession {
        return .{ .entropy = entropy };
    }

    pub fn processNonce(session: *IdentitySession, io: std.Io) std.Io.RandomSecureError![32]u8 {
        if (session.nonce) |nonce| return nonce;
        var bytes: [16]u8 = undefined;
        try session.entropy.fill(session.entropy.context, io, &bytes);
        const nonce = std.fmt.bytesToHex(bytes, .lower);
        session.nonce = nonce;
        return nonce;
    }

    /// Register once per callback and retain the returned identity for that callback.
    /// Each registration receives a fresh ordinal, even for identical source.
    pub fn register(session: *IdentitySession, allocator: Allocator, io: std.Io, digest: crypto.Digest, revision: Revision) IdentityError!FunctionIdentity {
        try revision.validate();
        const derived = if (revision.syntax == .zig) try zig_shape.normalize(allocator, revision.source) else null;
        defer if (derived) |source| allocator.free(source);
        const resume_material: ?[]const u8 = if (nativeSource(revision.source)) null else revision.resume_source orelse derived;
        const ordinal = session.next_ordinal;
        if (ordinal == std.math.maxInt(u64)) return error.OrdinalExhausted;
        const nonce = try session.processNonce(io);
        const input = try std.fmt.allocPrint(allocator, "{s}\x00{s}:{d}", .{ revision.source, &nonce, ordinal });
        defer allocator.free(input);
        const identity: FunctionIdentity = .{
            .algorithm = .@"sha256-source-ephemeral/v4",
            .digest = try digest.digest(input),
            .resume_digest = if (resume_material) |normalized| try digest.digest(normalized) else null,
        };
        session.next_ordinal += 1;
        return identity;
    }
};

fn digestDeclaration(allocator: Allocator, digest: crypto.Digest, source: []const u8, capture: []const u8) (Allocator.Error || crypto.DigestError)![64]u8 {
    const input = try std.mem.concat(allocator, u8, &.{ source, "\x00", capture });
    defer allocator.free(input);
    return digest.digest(input);
}

fn nativeSource(source: []const u8) bool {
    const brace = std.mem.lastIndexOfScalar(u8, source, '{') orelse return false;
    var tail = skipWhitespace(source[brace + 1 ..]);
    if (!std.mem.startsWith(u8, tail, "[")) return false;
    tail = skipWhitespace(tail[1..]);
    if (!std.mem.startsWith(u8, tail, "native")) return false;
    const suffix = tail["native".len..];
    tail = skipWhitespace(suffix);
    if (tail.len == suffix.len or !std.mem.startsWith(u8, tail, "code")) return false;
    tail = skipWhitespace(tail["code".len..]);
    if (!std.mem.startsWith(u8, tail, "]")) return false;
    tail = skipWhitespace(tail[1..]);
    return std.mem.startsWith(u8, tail, "}") and skipWhitespace(tail[1..]).len == 0;
}

fn skipWhitespace(text: []const u8) []const u8 {
    var at: usize = 0;
    while (at < text.len) {
        const width = std.unicode.utf8ByteSequenceLength(text[at]) catch break;
        if (width > text.len - at) break;
        const point = std.unicode.utf8Decode(text[at..][0..width]) catch break;
        switch (point) {
            ' ', 0x09...0x0d, 0xa0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => at += width,
            else => break,
        }
    }
    return text[at..];
}

test {
    _ = @import("conformance.zig");
}
