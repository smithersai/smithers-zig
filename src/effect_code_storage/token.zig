//! Repository-scoped ES256 credentials and the pinned PKCS#8 key format.
const std = @import("std");
const model = @import("model.zig");
const asn1 = std.crypto.codecs.asn1;
const P256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const encode64 = std.base64.url_safe_no_pad.Encoder;
const Allocator = std.mem.Allocator;

pub const subject = "@smthrs/effect-code-storage";
pub const ttl_seconds = 300;
pub const SignError = error{ SigningFailed, Canceled };
pub const Signer = struct {
    context: ?*const anyopaque = null,
    sign: *const fn (?*const anyopaque, std.Io, []const u8) SignError![64]u8,
};
pub const Claims = struct { org: []const u8, repo: []const u8, scope: model.Scope, issuedAt: i64 };

/// The caller owns the token and should erase its storage after transport use.
pub fn issue(allocator: Allocator, io: std.Io, signer: Signer, claims: Claims) (model.HostError || SignError)![]u8 {
    const header = comptime blk: {
        const json = "{\"alg\":\"ES256\",\"typ\":\"JWT\"}";
        var bytes: [encode64.calcSize(json.len)]u8 = undefined;
        _ = encode64.encode(&bytes, json);
        break :blk bytes;
    };
    const body = try std.json.Stringify.valueAlloc(allocator, .{
        .iss = claims.org,
        .sub = subject,
        .repo = claims.repo,
        .scopes = &.{claims.scope},
        .iat = claims.issuedAt,
        .exp = claims.issuedAt +| ttl_seconds,
    }, .{});
    defer allocator.free(body);
    const payload_size = encode64.calcSize(body.len);
    const signature_size = encode64.calcSize(64);
    const unsigned_len = header.len + 1 + payload_size;
    const bytes = try allocator.alloc(u8, unsigned_len + 1 + signature_size);
    errdefer {
        std.crypto.secureZero(u8, bytes);
        allocator.free(bytes);
    }
    @memcpy(bytes[0..header.len], &header);
    bytes[header.len] = '.';
    _ = encode64.encode(bytes[header.len + 1 .. unsigned_len], body);
    const signed = try signer.sign(signer.context, io, bytes[0..unsigned_len]);
    bytes[unsigned_len] = '.';
    _ = encode64.encode(bytes[unsigned_len + 1 ..], &signed);
    return bytes;
}

pub const NativeSigner = struct {
    pair: P256.KeyPair,

    /// Accepts the production PKCS#8 PEM and a PEM with escaped line breaks.
    pub fn fromPem(raw: model.Redacted) error{InvalidKey}!NativeSigner {
        const begin = "-----BEGIN PRIVATE KEY-----";
        const end = "-----END PRIVATE KEY-----";
        if (raw.value.len > 8192) return error.InvalidKey;
        var normalized: [8192]u8 = undefined;
        defer std.crypto.secureZero(u8, &normalized);
        var n: usize = 0;
        var index: usize = 0;
        while (index < raw.value.len) {
            if (std.mem.startsWith(u8, raw.value[index..], "\\n")) {
                normalized[n] = '\n';
                index += 2;
            } else {
                normalized[n] = raw.value[index];
                index += 1;
            }
            n += 1;
        }
        const pem = std.mem.trim(u8, normalized[0..n], " \t\r\n");
        if (!std.mem.startsWith(u8, pem, begin) or !std.mem.endsWith(u8, pem, end) or pem.len < begin.len + end.len)
            return error.InvalidKey;
        var encoded: [8192]u8 = undefined;
        defer std.crypto.secureZero(u8, &encoded);
        n = 0;
        for (pem[begin.len .. pem.len - end.len]) |byte| {
            if (std.ascii.isWhitespace(byte)) continue;
            encoded[n] = byte;
            n += 1;
        }
        const decode64 = std.base64.standard.Decoder;
        var input: [6144]u8 = undefined;
        defer std.crypto.secureZero(u8, &input);
        const size = decode64.calcSizeForSlice(encoded[0..n]) catch return error.InvalidKey;
        decode64.decode(input[0..size], encoded[0..n]) catch return error.InvalidKey;
        const pair = parsePrivate(input[0..size]) catch return error.InvalidKey;
        return .{ .pair = pair };
    }

    pub fn deinit(key: *NativeSigner) void {
        std.crypto.secureZero(u8, &key.pair.secret_key.bytes);
    }

    pub fn service(key: *const NativeSigner) Signer {
        return .{ .context = key, .sign = sign };
    }

    fn sign(context: ?*const anyopaque, io: std.Io, message: []const u8) SignError![64]u8 {
        const key: *const NativeSigner = @ptrCast(@alignCast(context.?));
        var noise: [P256.noise_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &noise);
        io.randomSecure(&noise) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => return error.SigningFailed,
        };
        const signed = key.pair.sign(message, noise) catch return error.SigningFailed;
        return signed.toBytes();
    }
};

fn parsePrivate(input: []const u8) !P256.KeyPair {
    const tag = asn1.ExpectedTag.init;
    const ec_public_key = asn1.Oid.fromDotComptime("1.2.840.10045.2.1").encoded;
    const p256_oid = asn1.Oid.fromDotComptime("1.2.840.10045.3.1.7").encoded;
    var root: asn1.der.Decoder = .{ .bytes = input };
    const sequence = try root.sequence();
    if (sequence.slice.end != input.len) return error.InvalidKey;
    var fields: asn1.der.Decoder = .{ .bytes = root.view(sequence) };
    if (try fields.any(u8) != 0) return error.InvalidKey;
    const alg = try fields.sequence();
    var parameters: asn1.der.Decoder = .{ .bytes = fields.view(alg) };
    fields.index = alg.slice.end;
    if (!std.mem.eql(u8, (try parameters.any(asn1.Oid)).encoded, ec_public_key) or
        !std.mem.eql(u8, (try parameters.any(asn1.Oid)).encoded, p256_oid) or parameters.index != parameters.bytes.len) return error.InvalidKey;
    const bytes = try fields.element(tag(.octetstring, false, .universal));
    if (fields.index != fields.bytes.len) return error.InvalidKey;
    var key: asn1.der.Decoder = .{ .bytes = fields.view(bytes) };
    const sec = try key.sequence();
    if (sec.slice.end != key.bytes.len) return error.InvalidKey;
    if (try key.any(u8) != 1) return error.InvalidKey;
    const scalar = key.view(try key.element(tag(.octetstring, false, .universal)));
    if (scalar.len != P256.SecretKey.encoded_length) return error.InvalidKey;
    const secret = try P256.SecretKey.fromBytes(scalar[0..P256.SecretKey.encoded_length].*);
    const pair = try P256.KeyPair.fromSecretKey(secret);

    if (key.index < key.bytes.len and key.bytes[key.index] == 0xa0) {
        const param = try key.element(tag(@fromBackingInt(@intCast(0)), true, .context_specific));
        var decoder: asn1.der.Decoder = .{ .bytes = key.view(param) };
        if (!std.mem.eql(u8, (try decoder.any(asn1.Oid)).encoded, p256_oid) or decoder.index != decoder.bytes.len) return error.InvalidKey;
        key.index = param.slice.end;
    }
    if (key.index < key.bytes.len) {
        const public = try key.element(tag(@fromBackingInt(@intCast(1)), true, .context_specific));
        var decoder: asn1.der.Decoder = .{ .bytes = key.view(public) };
        const bits = decoder.view(try decoder.element(tag(.bitstring, false, .universal)));
        if (bits.len < 2 or bits[0] != 0 or decoder.index != decoder.bytes.len) return error.InvalidKey;
        const actual = bits[1..];
        if (!std.mem.eql(u8, actual, &pair.public_key.toUncompressedSec1()) and
            !std.mem.eql(u8, actual, &pair.public_key.toCompressedSec1())) return error.InvalidKey;
        key.index = public.slice.end;
    }
    if (key.index != key.bytes.len) return error.InvalidKey;
    return pair;
}
