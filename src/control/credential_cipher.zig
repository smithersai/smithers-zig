//! Native AES-256-GCM with the Smithers WebCrypto credential wire format.
const std = @import("std");
const canonical = @import("../canonical.zig");
const protocol = @import("protocol.zig");
pub const Redacted = @import("../secrets/binding.zig").Redacted;

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Gcm = std.crypto.aead.aes_gcm.Aes256Gcm;
const base64 = std.base64.standard;
pub const max_secret = 256 * 1024;
const max_meta = 16 * 1024;

pub const SealError = Allocator.Error || Io.Cancelable || error{ Unavailable, InvalidInput };
pub const OpenError = Allocator.Error || Io.Cancelable || error{ Unavailable, PersistenceError };

pub const Context = struct { id: []const u8, name: []const u8, version: u64 };
pub const Sealed = struct { ciphertext: []const u8, nonce: []const u8 };

pub const Secret = struct {
    bytes: []u8,
    offset: usize = 0,

    pub fn deinit(secret: *Secret, allocator: Allocator) void {
        std.crypto.secureZero(u8, secret.bytes);
        allocator.free(secret.bytes);
        secret.* = undefined;
    }

    pub fn redacted(secret: Secret) Redacted {
        return Redacted.init(secret.bytes[secret.offset..]);
    }

    pub fn format(secret: Secret, writer: *Io.Writer) Io.Writer.Error!void {
        try secret.redacted().format(writer);
    }

    pub fn jsonStringify(secret: Secret, stream: *std.json.Stringify) Io.Writer.Error!void {
        try secret.redacted().jsonStringify(stream);
    }
};

pub const Envelope = struct {
    ciphertext: []u8,
    nonce: [base64.Encoder.calcSize(Gcm.nonce_length)]u8,

    pub fn deinit(envelope: *Envelope, allocator: Allocator) void {
        allocator.free(envelope.ciphertext);
        envelope.* = undefined;
    }

    pub fn sealed(envelope: *const Envelope) Sealed {
        return .{ .ciphertext = envelope.ciphertext, .nonce = &envelope.nonce };
    }
};

pub const Cipher = struct {
    context: *const anyopaque,
    seal: *const fn (*const anyopaque, Allocator, Io, Redacted, Context) SealError!Envelope,
    open: *const fn (*const anyopaque, Allocator, Io, Sealed, Context) OpenError!Secret,
};

pub const Nonce = struct {
    context: ?*anyopaque = null,
    fill: *const fn (?*anyopaque, Io, []u8) (Io.Cancelable || error{Unavailable})!void,

    pub const system: Nonce = .{ .fill = secure };

    fn secure(_: ?*anyopaque, io: Io, bytes: []u8) (Io.Cancelable || error{Unavailable})!void {
        return io.randomSecure(bytes) catch |err| switch (err) {
            error.EntropyUnavailable => error.Unavailable,
            error.Canceled => error.Canceled,
        };
    }
};

pub const OpenFailure = enum { malformed_nonce, authentication_failed };
pub const Diagnostics = struct {
    context: ?*anyopaque,
    record: *const fn (?*anyopaque, OpenFailure) void,
};

pub const Native = struct {
    key: [Gcm.key_length]u8,
    nonce: Nonce,
    diagnostics: ?Diagnostics,

    pub fn init(native: *Native, key: Redacted, nonce: Nonce, diagnostics: ?Diagnostics) error{InvalidInput}!void {
        var material: [Gcm.key_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &material);
        const text = key.reveal();
        if (text.len > 128) return error.InvalidInput;
        const length = decode64(&material, text) catch return error.InvalidInput;
        if (length != material.len) return error.InvalidInput;
        native.* = .{ .key = material, .nonce = nonce, .diagnostics = diagnostics };
    }

    pub fn deinit(native: *Native) void {
        std.crypto.secureZero(u8, &native.key);
        native.* = undefined;
    }

    pub fn jsonStringify(_: Native, stream: *std.json.Stringify) Io.Writer.Error!void {
        try stream.write("<redacted>");
    }

    pub fn format(_: Native, writer: *Io.Writer) Io.Writer.Error!void {
        try writer.writeAll("<redacted>");
    }

    pub fn service(native: *const Native) Cipher {
        return .{ .context = native, .seal = seal, .open = open };
    }

    fn seal(context: *const anyopaque, allocator: Allocator, io: Io, plaintext: Redacted, metadata: Context) SealError!Envelope {
        const native: *const Native = @ptrCast(@alignCast(context));
        try io.checkCancel();
        const plain = plaintext.reveal();
        if (plain.len > max_secret or !std.unicode.utf8ValidateSlice(plain)) return error.InvalidInput;
        const aad = try additionalData(allocator, metadata);
        defer allocator.free(aad);
        var nonce: [Gcm.nonce_length]u8 = undefined;
        try native.nonce.fill(native.nonce.context, io, &nonce);
        const raw = try allocator.alloc(u8, plain.len + Gcm.tag_length);
        defer allocator.free(raw);
        Gcm.encrypt(raw[0..plain.len], raw[plain.len..][0..Gcm.tag_length], plain, aad, nonce, native.key);
        try io.checkCancel();
        const encoded = try allocator.alloc(u8, base64.Encoder.calcSize(raw.len));
        _ = base64.Encoder.encode(encoded, raw);
        var result: Envelope = .{ .ciphertext = encoded, .nonce = undefined };
        _ = base64.Encoder.encode(&result.nonce, &nonce);
        return result;
    }

    fn open(context: *const anyopaque, allocator: Allocator, io: Io, sealed: Sealed, metadata: Context) OpenError!Secret {
        const native: *const Native = @ptrCast(@alignCast(context));
        try io.checkCancel();
        const aad = try additionalData(allocator, metadata);
        defer allocator.free(aad);
        var nonce: [Gcm.nonce_length]u8 = undefined;
        if (sealed.nonce.len > 128) return native.failed(.malformed_nonce);
        const nonce_len = decode64(&nonce, sealed.nonce) catch return native.failed(.malformed_nonce);
        if (nonce_len != nonce.len) return native.failed(.malformed_nonce);
        if (sealed.ciphertext.len > base64.Encoder.calcSize(max_secret + Gcm.tag_length) + 1024)
            return native.failed(.authentication_failed);
        const raw = try allocator.alloc(u8, @min(max_secret + Gcm.tag_length, sealed.ciphertext.len));
        defer allocator.free(raw);
        const length = decode64(raw, sealed.ciphertext) catch return native.failed(.authentication_failed);
        if (length < Gcm.tag_length) return native.failed(.authentication_failed);
        const size = length - Gcm.tag_length;
        var secret: Secret = .{ .bytes = try allocator.alloc(u8, size) };
        errdefer secret.deinit(allocator);
        Gcm.decrypt(secret.bytes, raw[0..size], raw[size..][0..Gcm.tag_length].*, aad, nonce, native.key) catch
            return native.failed(.authentication_failed);
        if (!std.unicode.utf8ValidateSlice(secret.bytes)) return native.failed(.authentication_failed);
        if (std.mem.startsWith(u8, secret.bytes, "\xef\xbb\xbf")) secret.offset = 3;
        try io.checkCancel();
        return secret;
    }

    fn failed(native: *const Native, reason: OpenFailure) error{PersistenceError} {
        if (native.diagnostics) |diagnostics| diagnostics.record(diagnostics.context, reason);
        return error.PersistenceError;
    }
};

fn additionalData(allocator: Allocator, metadata: Context) (Allocator.Error || error{Unavailable})![]u8 {
    if (metadata.id.len > max_meta or metadata.name.len > max_meta or metadata.version > protocol.max_safe_integer or
        !std.unicode.utf8ValidateSlice(metadata.id) or !std.unicode.utf8ValidateSlice(metadata.name))
        return error.Unavailable;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const value = protocol.objectFrom(scratch, .{
        .formatVersion = @as(u8, 1),
        .id = metadata.id,
        .name = metadata.name,
        .version = metadata.version,
    }) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.Unavailable,
    };
    return canonical.serialize(allocator, value) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.Unavailable,
    };
}

// WebCrypto's atob accepts ASCII whitespace, optional padding and unused bits.
fn decode64(out: []u8, text: []const u8) error{InvalidBase64}!usize {
    var bits: u4 = 0;
    var accum: u12 = 0;
    var written: usize = 0;
    var sextets: usize = 0;
    var padding: usize = 0;
    for (text) |byte| {
        if (byte == ' ' or byte == '\t' or byte == '\r' or byte == '\n' or byte == '\x0c') continue;
        if (byte == '=') {
            if (padding == 2) return error.InvalidBase64;
            padding += 1;
            continue;
        }
        if (padding != 0) return error.InvalidBase64;
        const value = base64.Decoder.char_to_index[byte];
        if (value > 63) return error.InvalidBase64;
        sextets += 1;
        accum = (accum << 6) | value;
        bits += 6;
        if (bits >= 8) {
            if (written == out.len) return error.InvalidBase64;
            bits -= 8;
            out[written] = @truncate(accum >> bits);
            written += 1;
        }
    }
    if (sextets % 4 == 1 or (padding != 0 and (sextets + padding) % 4 != 0)) return error.InvalidBase64;
    return written;
}

test "native credential cipher matches the pinned Effect WebCrypto wire vector" {
    const Fixture = struct {
        calls: usize = 0,
        reason: ?OpenFailure = null,

        fn nonce(context: ?*anyopaque, _: Io, bytes: []u8) error{Unavailable}!void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.Unavailable));
            fixture.calls += 1;
            for (bytes, 0..) |*byte, index| byte.* = 0xa0 + @as(u8, @intCast(index));
        }

        fn diagnostic(context: ?*anyopaque, reason: OpenFailure) void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return));
            fixture.reason = reason;
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = .{};
    var native: Native = undefined;
    const source: Nonce = .{ .context = &fixture, .fill = Fixture.nonce };
    try std.testing.expectError(error.InvalidInput, native.init(Redacted.init("fixture"), source, null));
    const key = Redacted.init("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8");
    try native.init(key, source, .{ .context = &fixture, .record = Fixture.diagnostic });
    defer native.deinit();
    const cipher = native.service();
    const metadata: Context = .{ .id = "fixture:α", .name = "Quote\" and 🙂", .version = 7 };
    const plain = "synthetic\x00fixture🙂";
    var encrypted = try cipher.seal(cipher.context, allocator, io, Redacted.init(plain), metadata);
    defer encrypted.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), fixture.calls);
    try std.testing.expectEqualStrings("lWESWS2udtYBZeG6fw61rBVcxokQNIixXngXE9BfXLvQAeKWIA==", encrypted.ciphertext);
    try std.testing.expectEqualStrings("oKGio6Slpqeoqaqr", &encrypted.nonce);
    var opened = try cipher.open(cipher.context, allocator, io, encrypted.sealed(), metadata);
    defer opened.deinit(allocator);
    try std.testing.expect(std.mem.eql(u8, plain, opened.redacted().reveal()));
    const formatted = try std.json.Stringify.valueAlloc(allocator, opened, .{});
    defer allocator.free(formatted);
    try std.testing.expectEqualStrings("\"<redacted>\"", formatted);
    var changed = metadata;
    changed.version += 1;
    try std.testing.expectError(error.PersistenceError, cipher.open(cipher.context, allocator, io, encrypted.sealed(), changed));
    try std.testing.expectEqual(.authentication_failed, fixture.reason.?);
    var broken = encrypted.sealed();
    broken.nonce = "invalid==";
    try std.testing.expectError(error.PersistenceError, cipher.open(cipher.context, allocator, io, broken, metadata));
    try std.testing.expectEqual(.malformed_nonce, fixture.reason.?);
    try std.testing.expectError(error.InvalidInput, cipher.seal(cipher.context, allocator, io, Redacted.init("\xed\xa0\x80"), metadata));
    try std.testing.expectEqual(@as(usize, 1), fixture.calls);
}
