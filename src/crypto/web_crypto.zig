//! Compose digest and entropy over a caller-provided WebCrypto host.
const std = @import("std");
const host = @import("host.zig");

const Io = std.Io;

pub const Binding = struct {
    context: ?*anyopaque = null,
    subtle_digest: ?*const fn (?*anyopaque, Io, []const u8, []const u8, []u8) anyerror!usize = null,
    get_random_values: *const fn (?*anyopaque, Io, []u8) host.EntropyError!void,
};

/// The binding and its context outlive the returned services. Service
/// construction never invokes the host and never reads ambient globals.
pub fn make(binding: *Binding) host.Services {
    return .{
        .digests = .{ .context = binding, .measured = digest },
        .random = .{ .context = binding.context, .draw = binding.get_random_values },
    };
}

fn digest(context: ?*anyopaque, io: Io, algorithm: host.Algorithm, input: []const u8, output: []u8) anyerror!usize {
    if (algorithm == .md5) {
        try host.Digests.standard.bytes(io, .md5, input, output);
        return output.len;
    }
    const binding: *const Binding = @ptrCast(@alignCast(context orelse return error.WebCryptoUnavailable));
    const compute = binding.subtle_digest orelse return error.SubtleUnavailable;
    return compute(binding.context, io, algorithm.name(), input, output);
}

test "injected WebCrypto draws only on demand and keeps MD5 independent of subtle" {
    const Fixture = struct {
        sizes: [3]usize = undefined,
        draws: usize = 0,
        digests: usize = 0,

        fn random(context: ?*anyopaque, _: Io, bytes: []u8) host.EntropyError!void {
            const state: *@This() = @ptrCast(@alignCast(context orelse return error.EntropyUnavailable));
            if (state.draws == state.sizes.len) return error.EntropyUnavailable;
            state.sizes[state.draws] = bytes.len;
            state.draws += 1;
            @memset(bytes, 0x42);
        }

        fn subtle(context: ?*anyopaque, io: Io, name: []const u8, input: []const u8, bytes: []u8) anyerror!usize {
            const state: *@This() = @ptrCast(@alignCast(context orelse return error.SubtleUnavailable));
            if (!std.mem.eql(u8, name, "SHA-256") or !std.mem.eql(u8, input, "abc")) return error.UnexpectedDigest;
            state.digests += 1;
            try host.Digests.standard.bytes(io, .sha256, input, bytes);
            return bytes.len;
        }
    };

    var fixture: Fixture = .{};
    var binding: Binding = .{ .context = &fixture, .get_random_values = Fixture.random, .subtle_digest = Fixture.subtle };
    const services = make(&binding);
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    try std.testing.expectEqual(0, fixture.draws);
    try std.testing.expectEqual(0, fixture.digests);
    var hash: [64]u8 = undefined;
    try services.digests.hex(io, .md5, "abc", hash[0..32]);
    try std.testing.expectEqualStrings("900150983cd24fb0d6963f7d28e17f72", hash[0..32]);
    try std.testing.expectEqual(0, fixture.digests);
    try services.digests.hex(io, .sha256, "abc", &hash);
    try std.testing.expectEqualStrings("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", &hash);
    try std.testing.expectEqual(1, fixture.digests);

    const data = try services.random.bytes(allocator, io, 65_537);
    defer allocator.free(data);
    try std.testing.expect(std.mem.allEqual(u8, data, 0x42));
    try std.testing.expectEqualSlices(usize, &.{ 65_536, 1 }, fixture.sizes[0..fixture.draws]);
    const id = try services.random.uuidV4(io);
    try std.testing.expectEqualStrings("42424242-4242-4242-8242-424242424242", &id.text());
    try std.testing.expectEqualSlices(usize, &.{ 65_536, 1, 16 }, fixture.sizes[0..fixture.draws]);

    var no_subtle: Binding = .{ .context = &fixture, .get_random_values = Fixture.random };
    const service = make(&no_subtle);
    var raw: [32]u8 = undefined;
    try std.testing.expectError(error.SubtleUnavailable, service.digests.measure(io, .sha256, "abc", &raw));
    try service.digests.hex(io, .md5, "abc", hash[0..32]);
    try std.testing.expectEqualStrings("900150983cd24fb0d6963f7d28e17f72", hash[0..32]);
}
