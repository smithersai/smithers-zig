const std = @import("std");
const sandbox = @import("../sandbox.zig");
const crypto = @import("../crypto.zig");

fn repeat(comptime byte: u8, comptime count: usize) [count]u8 {
    return @splat(byte);
}

test "network policy admission distinguishes host grammar from enforceability" {
    const open_only: sandbox.ProviderCapabilities = .{};
    try open_only.admit(null, .{});
    try open_only.admit(.open, .{});
    try std.testing.expectError(error.UnsupportedNetworkPolicy, open_only.admit(.none, .{}));
    try std.testing.expectError(error.UnsupportedNetworkPolicy, open_only.admit(.{ .allow = &.{} }, .{}));
    try std.testing.expectError(error.InvalidNetworkPolicy, open_only.admit(.{ .allow = &.{"service:443"} }, .{}));

    const provider: sandbox.ProviderCapabilities = .{ .network_none = true, .network_allowlist = true };
    try provider.admit(.none, .{});
    try provider.admit(.{ .allow = &.{} }, .{});
    try provider.admit(.{ .allow = &.{ "registry.example", "*.example", "UPPER.Example", "a-0", "127.0.0.1" } }, .{});
    for ([_][]const u8{ "", "*.", "foo..bar", "a.*.b", "*", "-bad", "bad-", "bad_foo", "host/path", "service\n", "example." }) |host| {
        try std.testing.expectError(error.InvalidNetworkPolicy, provider.admit(.{ .allow = &.{host} }, .{}));
    }
    const long = repeat('x', 64);
    try std.testing.expectError(error.InvalidNetworkPolicy, sandbox.validateNetworkPolicy(.{ .allow = &.{&long} }));
    const longest = repeat('a', 63) ++ ".".* ++ repeat('b', 63) ++ ".".* ++ repeat('c', 63) ++ ".".* ++ repeat('d', 61);
    try sandbox.validateNetworkPolicy(.{ .allow = &.{&longest} });
    try std.testing.expectError(error.InvalidNetworkPolicy, sandbox.validateNetworkPolicy(.{ .allow = &.{&(longest ++ "e".*)} }));
}

test "resource and environment admission enforce whole and optional values" {
    const whole: sandbox.ProviderCapabilities = .{ .cpus = .whole, .memory = true };
    try whole.admit(null, .{ .cpus = 1, .memory_mib = 4096 });
    try std.testing.expectError(error.UnsupportedResourceLimits, whole.admit(null, .{ .cpus = 1.5 }));
    try std.testing.expectError(error.UnsupportedResourceLimits, whole.admit(null, .{ .timeout_secs = 300 }));
    try std.testing.expectError(error.InvalidResourceLimits, whole.admit(null, .{ .memory_mib = 64.5 }));
    try std.testing.expectError(error.InvalidResourceLimits, sandbox.validateResourceLimits(.{ .timeout_secs = -1 }));
    try std.testing.expectError(error.InvalidResourceLimits, sandbox.validateResourceLimits(.{ .cpus = std.math.nan(f64) }));
    try std.testing.expectError(error.InvalidResourceLimits, sandbox.validateResourceLimits(.{ .cpus = std.math.inf(f64) }));
    const fractional: sandbox.ProviderCapabilities = .{ .cpus = .fractional, .lifetime = true };
    try fractional.admit(.open, .{ .cpus = 0.5, .timeout_secs = 120 });

    try sandbox.checkEnvironmentNames(&.{
        .{ .name = "UNUSED-BAD-NAME", .value = null },
        .{ .name = "_VALID1", .value = "" },
        .{ .name = "A1", .value = "sample" },
    });
    for ([_][]const u8{ "", "0LEADING", "A-B", "A.B", "Š", "A\x00B" }) |invalid| {
        try std.testing.expectError(error.SpawnError, sandbox.checkEnvironmentNames(&.{.{ .name = invalid, .value = "sample" }}));
    }
    try std.testing.expectEqual(sandbox.ProviderErrorCode.spawn_error, sandbox.ProviderErrorCode.of(error.SpawnError).?);
}

test "raw session keys use JavaScript UTF-16 and preserve legacy lookup names" {
    const allocator = std.testing.allocator;
    const Vector = struct { key: []const u8, current: []const u8, legacy: ?[]const u8 = null };
    const vectors = [_]Vector{
        .{ .key = "", .current = "-12ae32cb1ec02d01eda3581b127c1fee", .legacy = "-00001505811c9dc5" },
        .{ .key = "a/b", .current = "a-b-f5effa31772a3689cb116700c569f4b7", .legacy = "a-b-0b8855f73a8e75c1" },
        .{ .key = "a-b", .current = "a-b-4a3ef97adbc41a188a7519c6673e9195", .legacy = "a-b-0b8855b52a89df63" },
        .{ .key = "🚀", .current = "---8d4bdd145400e3e242cbdac47a55f729" },
        .{ .key = "x\x00\t\n\"\\", .current = "x------abab6d39e3910ad9d708dd35ac3147ae" },
    };
    for (vectors) |vector| {
        const names = try sandbox.identity.sessionSlugs(allocator, .standard, vector.key);
        try std.testing.expectEqualStrings(vector.current, names.current.text());
        if (vector.legacy) |old| try std.testing.expectEqualStrings(old, names.legacy_lookup.text());
    }
    const lone_high = try sandbox.identity.sessionSlugsUtf16(allocator, .standard, &.{0xd800});
    const lone_low = try sandbox.identity.sessionSlugsUtf16(allocator, .standard, &.{0xdfff});
    try std.testing.expectEqualStrings("--8c0c59dd0d275aadcd462a5fe12eb352", lone_high.current.text());
    try std.testing.expectEqualStrings("--aa68369aff102de57c3da5ad0dd5c241", lone_low.current.text());
    try std.testing.expectError(error.InvalidText, sandbox.identity.sessionSlugs(allocator, .standard, "\xed\xa0\x80"));
    const left = try sandbox.identity.sessionSlugs(allocator, .standard, &(repeat('a', 48) ++ "1r".*));
    const right = try sandbox.identity.sessionSlugs(allocator, .standard, &(repeat('a', 48) ++ "30".*));
    try std.testing.expect(!std.mem.eql(u8, left.current.text(), right.current.text()));
    try std.testing.expectEqual(@as(usize, sandbox.identity.slug_capacity), left.current.text().len);
}

test "machine and Jujutsu names use their distinct grammars and accept only their saved identities" {
    const slugs = try sandbox.identity.sessionSlugs(std.testing.allocator, .standard, "A.B_C");
    const jj = try sandbox.identity.workspaceNames("SMTHRS_", &slugs);
    const machine = try sandbox.identity.machineNames("V_1.", &slugs);
    try std.testing.expect(std.mem.startsWith(u8, jj.current.text(), "smthrs_a-b_c-"));
    try std.testing.expect(std.mem.startsWith(u8, machine.current.text(), "v-1-a-b-c-"));
    try std.testing.expect(jj.recorded(jj.current.text()));
    try std.testing.expect(jj.recorded(jj.legacy_lookup.text()));
    try std.testing.expect(!jj.recorded(machine.legacy_lookup.text()));
    for ([_][]const u8{ "", "-unsafe", ".unsafe", "bad.name", "a/b", &repeat('a', 33) }) |prefix| {
        try std.testing.expectError(error.InvalidWorkspacePrefix, sandbox.identity.workspaceNames(prefix, &slugs));
    }
}

test "configuration fingerprints retain provider-key ordering and nested array order" {
    const allocator = std.testing.allocator;
    const first = "{\"z\":0,\"10\":1,\"2\":2,\"01\":3,\"4294967295\":4,\"4294967294\":5,\"a\":{\"11\":6,\"9\":7}," ++
        "\"env\":{\"B\":\"b\",\"A\":\"a\"},\"args\":[\"x\",\"y\"],\"\u{e000}\":9,\"𐀀\":8}";
    const second = "{\"𐀀\":8,\"\u{e000}\":9,\"args\":[\"x\",\"y\"],\"env\":{\"A\":\"a\",\"B\":\"b\"},\"a\":{\"9\":7,\"11\":6}," ++
        "\"4294967294\":5,\"4294967295\":4,\"01\":3,\"2\":2,\"10\":1,\"z\":0}";
    const input = try std.json.parseFromSlice(std.json.Value, allocator, first, .{});
    defer input.deinit();
    const reordered = try std.json.parseFromSlice(std.json.Value, allocator, second, .{});
    defer reordered.deinit();
    const fingerprint = try sandbox.identity.configurationFingerprint(allocator, .standard, input.value);
    try std.testing.expectEqualStrings("v1-XIdf9H4amTs1wDYEZFT3kBckO8KCecvJr0N3Ib4E9ME", &fingerprint);
    try std.testing.expectEqual(fingerprint, try sandbox.identity.configurationFingerprint(allocator, .standard, reordered.value));
    const changed = reordered.value.object.get("args").?;
    std.mem.swap(std.json.Value, &changed.array.items[0], &changed.array.items[1]);
    const after = try sandbox.identity.configurationFingerprint(allocator, .standard, reordered.value);
    try std.testing.expect(!std.mem.eql(u8, &fingerprint, &after));
}

test "identity derivation propagates an injected digest failure" {
    const Broken = struct {
        fn sha(_: ?*anyopaque, _: []const u8) crypto.DigestError![32]u8 {
            return error.DigestFailed;
        }
    };
    var digest = crypto.Digest.standard;
    digest.sha256_fn = Broken.sha;
    try std.testing.expectError(error.Unavailable, sandbox.identity.configurationFingerprint(std.testing.allocator, digest, .null));
    try std.testing.expectError(error.Unavailable, sandbox.identity.sessionSlugs(std.testing.allocator, digest, "session"));
}

test "guest paths are rooted by the guest dialect and preserve lexical spellings" {
    const allocator = std.testing.allocator;
    const Path = struct { root: []const u8, input: []const u8, expected: []const u8 };
    const paths = [_]Path{
        .{ .root = "/work//", .input = ".//./deep/file/", .expected = "/work/deep/file/" },
        .{ .root = "/work", .input = ".hidden", .expected = "/work/.hidden" },
        .{ .root = "/work", .input = "/absolute", .expected = "/absolute" },
        .{ .root = "///", .input = ".", .expected = "/" },
        .{ .root = "///", .input = "sub", .expected = "/sub" },
        .{ .root = "C:/", .input = "", .expected = "C:/" },
        .{ .root = "C:\\work", .input = ".\\nested\\file", .expected = "C:/work/nested/file" },
        .{ .root = "C:\\work", .input = "D:\\other", .expected = "D:/other" },
        .{ .root = "\\\\server\\share\\work", .input = "nested\\file", .expected = "//server/share/work/nested/file" },
        .{ .root = "/work", .input = "C:\\file", .expected = "/work/C:\\file" },
    };
    for (paths) |vector| {
        const result = try sandbox.rootedAt(allocator, vector.root, vector.input);
        defer allocator.free(result);
        try std.testing.expectEqualStrings(vector.expected, result);
    }
}

test "Jujutsu workspace configuration refuses relative roots, metadata segments, and unsupported isolation" {
    var config: sandbox.workspace.Configuration = .{ .workspaces_root = "/tmp/lanes", .base_revision = &repeat('a', 40) };
    try config.validate();
    config.network = .none;
    try std.testing.expectError(error.UnsupportedNetworkPolicy, config.validate());
    config.network = .open;
    config.limits = .{ .memory_mib = 1024 };
    try std.testing.expectError(error.UnsupportedResourceLimits, config.validate());
    config.limits = .{};
    config.workspaces_root = "C:\\host\\lanes";
    try config.validate();
    for ([_][]const u8{ "relative", "/tmp/.JJ/lane", "C:\\host\\.Git\\lanes", "/tmp/lane\r", "/tmp/lane\n", "/tmp/lane\x00" }) |root| {
        try std.testing.expectError(error.InvalidWorkspaceRoot, sandbox.workspace.validateWorkspaceRoot(root));
    }
    try std.testing.expectError(error.InvalidBaseRevision, sandbox.workspace.validateBaseRevision(&repeat('0', 40), true));
    try std.testing.expectError(error.InvalidBaseRevision, sandbox.workspace.validateBaseRevision("@-", true));
    try sandbox.workspace.validateBaseRevision("@-", false);
    try sandbox.workspace.validateBaseRevision("kmtry", false);
    try sandbox.workspace.validateBaseRevision("a1bc", false);
    try std.testing.expectError(error.InvalidBaseRevision, sandbox.workspace.validateBaseRevision("feature", false));
}
