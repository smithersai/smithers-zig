//! Conformance cases from the pinned crypto package tests and v4/v5 wire rules.
const std = @import("std");
const crypto = @import("../crypto.zig");
const keys = @import("../keys.zig");
const identity = @import("identity.zig");

const Container = identity.Container;
const Member = identity.Member;
const Revision = identity.Revision;
const Capture = identity.Capture;
const expect = std.testing.expect;
const expectEqualStrings = std.testing.expectEqualStrings;
const revision: Revision = .{
    .source = "function(value) { return value + this.offset }",
    .resume_source = "function(native-arg) { return native-arg + this.offset }",
};

test "v5 capture signs the pinned callback and binds its detached declared data" {
    const Fixture = struct {
        fn add(capture: *const Container, value: f64) ?f64 {
            const offset = capture.get("offset") orelse return null;
            if (offset != .number) return null;
            return value + offset.number;
        }
    };
    const nested: Container = .{ .record = &.{.{ .name = "stable", .value = .{ .boolean = true } }} };
    var members: [2]Member = .{
        .{ .name = "offset", .value = .{ .number = 1 } },
        .{ .name = "nested", .value = .{ .container = &nested } },
    };
    const inner: Container = .{ .record = &members };
    var callback = try identity.Captured(f64, ?f64).init(std.testing.allocator, .standard, revision, &.{&inner}, Fixture.add);
    defer callback.deinit();
    members[0].value = .{ .number = 20 };
    try std.testing.expectEqual(@as(f64, 3), callback.call(2).?);
    const fingerprint = callback.capture.identity;
    try expectEqualStrings("6c681387d30784aa2a1a6dc5c4f72cb58f35d48b795907eb63a820a7a1a01d21", &fingerprint.digest);
    try expectEqualStrings("0d75165ad012a4ee5db1c2ce2b2a02edce893640e32db990af17737d7ed47346", &fingerprint.resume_digest.?);
    var output: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer output.deinit();
    try fingerprint.writeJson(&output.writer);
    try expectEqualStrings(
        "{\"_tag\":\"FunctionIdentity\",\"algorithm\":\"sha256-source-captures/v5\",\"digest\":\"6c681387d30784aa2a1a6dc5c4f72cb58f35d48b795907eb63a820a7a1a01d21\",\"resumeDigest\":\"0d75165ad012a4ee5db1c2ce2b2a02edce893640e32db990af17737d7ed47346\"}",
        output.written(),
    );
    const key_material = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, output.written(), .{});
    defer key_material.deinit();
    const key = try keys.deriveKey(std.testing.allocator, .standard, key_material.value);
    try expectEqualStrings("key1_10415c3fa0910137e95eb9ae9429726e69eba4d320674e1f9759b14127315cab", &key.text());
}

test "nested declarations preserve the original callback and include both capture encodings" {
    const Fixture = struct {
        fn get(capture: *const Container, _: void) ?f64 {
            const offset = capture.get("offset") orelse return null;
            if (offset != .number) return null;
            return offset.number;
        }
    };
    const allocator = std.testing.allocator;
    const stable: Container = .{ .record = &.{.{ .name = "stable", .value = .{ .boolean = true } }} };
    const inner: Container = .{ .record = &.{
        .{ .name = "nested", .value = .{ .container = &stable } },
        .{ .name = "offset", .value = .{ .number = 1 } },
    } };
    const outer: Container = .{ .record = &.{
        .{ .name = "outer", .value = .{ .number = 1 } },
    } };
    var nested = try identity.Captured(void, ?f64).init(allocator, .standard, revision, &.{ &outer, &inner }, Fixture.get);
    defer nested.deinit();
    try std.testing.expectEqual(@as(f64, 1), nested.call({}).?);
    try expectEqualStrings("446d295b0195d8d0cd21e46477eac8de6c9e8c389237e80f9427ac44a8f1f0e8", &nested.capture.identity.digest);
    var single = try Capture.init(allocator, .standard, revision, &.{&inner});
    defer single.deinit();
    try expect(!std.mem.eql(u8, &nested.capture.identity.digest, &single.identity.digest));
    try expect(!std.mem.eql(u8, &nested.capture.identity.resume_digest.?, &single.identity.resume_digest.?));
}

test "UTF-16 ordering and negative zero match the capture wire format" {
    const allocator = std.testing.allocator;
    const first: Container = .{ .record = &.{
        .{ .name = "\u{e000}", .value = .{ .string = "é" } },
        .{ .name = "😀", .value = .{ .number = -0.0 } },
    } };
    const reversed: Container = .{ .record = &.{ first.record[1], first.record[0] } };
    const positive: Container = .{ .record = &.{
        .{ .name = "😀", .value = .{ .number = 0.0 } },
        first.record[0],
    } };
    const source: Revision = .{ .source = "callback" };
    var one = try Capture.init(allocator, .standard, source, &.{&first});
    defer one.deinit();
    var same = try Capture.init(allocator, .standard, source, &.{&reversed});
    defer same.deinit();
    var different = try Capture.init(allocator, .standard, source, &.{&positive});
    defer different.deinit();
    try expectEqualStrings("8f915aaa9a756f3f1fa00a97613b622c5461948773737be12fc432e2ed07fe0e", &one.identity.digest);
    try expectEqualStrings(&one.identity.digest, &same.identity.digest);
    try expect(!std.mem.eql(u8, &one.identity.digest, &different.identity.digest));
    try expectEqualStrings("😀", one.declaration.record[0].name);
}

test "shared records stay shared after cloning and change identity relative to copies" {
    const allocator = std.testing.allocator;
    var text = "example".*;
    const item: Container = .{ .array = &.{.{ .string = &text }} };
    const copy: Container = .{ .array = item.array };
    const shared: Container = .{ .record = &.{
        .{ .name = "left", .value = .{ .container = &item } },
        .{ .name = "right", .value = .{ .container = &item } },
    } };
    const independent: Container = .{ .record = &.{
        shared.record[0],
        .{ .name = "right", .value = .{ .container = &copy } },
    } };
    const reordered: Container = .{ .record = &.{ shared.record[1], shared.record[0] } };
    var first = try Capture.init(allocator, .standard, revision, &.{&shared});
    defer first.deinit();
    var second = try Capture.init(allocator, .standard, revision, &.{&independent});
    defer second.deinit();
    var third = try Capture.init(allocator, .standard, revision, &.{&reordered});
    defer third.deinit();
    text[0] = 'E';
    const left = first.declaration.get("left").?.container;
    try expect(left == first.declaration.get("right").?.container);
    try expect(left != &item);
    try expectEqualStrings("example", left.array[0].string);
    try expect(!std.mem.eql(u8, &first.identity.digest, &second.identity.digest));
    try expectEqualStrings(&first.identity.digest, &third.identity.digest);
}

test "admission rejects cycles, ambiguous keys, bad text, and aliases exceeding the depth limit" {
    const allocator = std.testing.allocator;
    const invalid: Container = .{ .record = &.{.{ .name = "data", .value = .{ .number = std.math.inf(f64) } }} };
    try std.testing.expectError(error.InvalidCapture, Capture.init(allocator, .standard, revision, &.{&invalid}));
    const duplicate: Container = .{ .record = &.{ .{ .name = "data", .value = .null }, .{ .name = "data", .value = .null } } };
    try std.testing.expectError(error.InvalidCapture, Capture.init(allocator, .standard, revision, &.{&duplicate}));
    const malformed: Container = .{ .record = &.{.{ .name = "text", .value = .{ .string = "\xed\xa0\x80" } }} };
    try std.testing.expectError(error.InvalidText, Capture.init(allocator, .standard, revision, &.{&malformed}));
    var cycle: Container = undefined;
    const cycle_members: [1]Member = .{.{ .name = "self", .value = .{ .container = &cycle } }};
    cycle = .{ .record = &cycle_members };
    try std.testing.expectError(error.CaptureCycle, Capture.init(allocator, .standard, revision, &.{&cycle}));
    const empty: Container = .{ .record = &.{} };
    var chain: [256]Container = undefined;
    var elements: [256][1]identity.Value = undefined;
    for (&chain, &elements, 0..) |*node, *array, i| {
        array.* = .{.{ .container = if (i == 0) &empty else &chain[i - 1] }};
        node.* = .{ .array = array };
    }
    var roots: [2]Member = .{
        .{ .name = "a", .value = .{ .container = &empty } },
        .{ .name = "z", .value = .{ .container = &chain[254] } },
    };
    const root: Container = .{ .record = &roots };
    var allowed = try Capture.init(allocator, .standard, revision, &.{&root});
    defer allowed.deinit();
    roots[1].value.container = &chain[255];
    try std.testing.expectError(error.CaptureDepthExceeded, Capture.init(allocator, .standard, revision, &.{&root}));
}

test "v4 identity lazily seeds one injected nonce and keeps resume independent of registrations" {
    const Seed = struct {
        calls: usize = 0,
        fail: bool = true,

        fn fill(context: ?*anyopaque, _: std.Io, bytes: *[16]u8) std.Io.RandomSecureError!void {
            const seed: *@This() = @ptrCast(@alignCast(context.?));
            seed.calls += 1;
            if (seed.fail) return error.EntropyUnavailable;
            @memset(bytes, 0xab);
        }
    };
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var seed: Seed = .{};
    var session = identity.IdentitySession.init(.{ .context = &seed, .fill = Seed.fill });
    try std.testing.expectEqual(@as(usize, 0), seed.calls);
    try std.testing.expectError(error.EntropyUnavailable, session.register(allocator, io, .standard, revision));
    seed.fail = false;
    const first = try session.register(allocator, io, .standard, revision);
    const second = try session.register(allocator, io, .standard, revision);
    try std.testing.expectEqual(identity.Algorithm.@"sha256-source-ephemeral/v4", first.algorithm);
    try expectEqualStrings("abababababababababababababababab", &(try session.processNonce(io)));
    try std.testing.expectEqual(@as(usize, 2), seed.calls);
    try expectEqualStrings("7d161502972ad6c402a952c67e866c3e5f00d326232fffb527f86dbbb38af1ca", &first.digest);
    try expectEqualStrings("40b9e023fd74fa87f45068816d1f83263277e61062ed84362bd8e31032303443", &first.resume_digest.?);
    try expect(!std.mem.eql(u8, &first.digest, &second.digest));
    try expectEqualStrings(&first.resume_digest.?, &second.resume_digest.?);
}

test "capture uses injected digest service and frees all allocations on failure" {
    const Fixture = struct {
        fn reject(_: ?*anyopaque, _: []const u8) crypto.DigestError![32]u8 {
            return error.DigestFailed;
        }

        fn make(allocator: std.mem.Allocator) !void {
            const root: Container = .{ .record = &.{.{ .name = "key", .value = .{ .string = "value" } }} };
            var acquisition = try Capture.init(allocator, .standard, revision, &.{&root});
            defer acquisition.deinit();
            try expectEqualStrings("value", acquisition.declaration.get("key").?.string);
        }
    };
    const root: Container = .{ .record = &.{} };
    var digest = crypto.Digest.standard;
    digest.sha256_fn = Fixture.reject;
    try std.testing.expectError(error.DigestFailed, Capture.init(std.testing.allocator, digest, revision, &.{&root}));
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Fixture.make, .{});
}

test "native callback revisions keep exact cache material and derive a normalized resume digest" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const declarations: Container = .{ .record = &.{} };
    const left = Revision.fromZig("fn run(left: u32, right: u32) u32 { const product = left * right; return product + left; }");
    const equivalent = Revision.fromZig("fn run(x: u32, y: u32) u32 { const p=x*y; return p+x; }");
    const swapped = Revision.fromZig("fn run(x: u32, y: u32) u32 { const p=x*y; return p+y; }");
    var a = try identity.Capture.init(allocator, .standard, left, &.{&declarations});
    defer a.deinit();
    var b = try identity.Capture.init(allocator, .standard, equivalent, &.{&declarations});
    defer b.deinit();
    var c = try identity.Capture.init(allocator, .standard, swapped, &.{&declarations});
    defer c.deinit();
    try std.testing.expect(!std.mem.eql(u8, &a.identity.digest, &b.identity.digest));
    try std.testing.expectEqual(a.identity.resume_digest.?, b.identity.resume_digest.?);
    try std.testing.expect(!std.mem.eql(u8, &a.identity.resume_digest.?, &c.identity.resume_digest.?));

    var session = identity.IdentitySession.init(.secure);
    const first = try session.register(allocator, io, .standard, left);
    const second = try session.register(allocator, io, .standard, equivalent);
    try std.testing.expectEqual(first.resume_digest.?, second.resume_digest.?);
    try std.testing.expect(!std.mem.eql(u8, &first.digest, &second.digest));
    try std.testing.expectError(error.InvalidSource, session.register(allocator, io, .standard, Revision.fromZig("fn run() void { _ = @src(); }")));
    try std.testing.expectEqual(2, session.next_ordinal);
}

test "opaque callback sources cannot claim captures or a resume digest" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const declarations: Container = .{ .record = &.{} };
    const opaque_source: Revision = .{ .source = "function bound() { [  native\u{00a0}code  ] }", .resume_source = "claimed shape" };
    try std.testing.expectError(error.InvalidSource, identity.Capture.init(allocator, .standard, opaque_source, &.{&declarations}));
    var session = identity.IdentitySession.init(.secure);
    const registered = try session.register(allocator, io, .standard, opaque_source);
    try std.testing.expectEqual(null, registered.resume_digest);
    try std.testing.expectEqual(identity.Algorithm.@"sha256-source-ephemeral/v4", registered.algorithm);
}
