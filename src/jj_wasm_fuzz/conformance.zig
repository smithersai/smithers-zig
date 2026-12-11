const std = @import("std");
const wire = @import("../jj_wasm.zig");
const corpus = @import("corpus.zig");
const campaign = @import("campaign.zig");
const testing = std.testing;

const health = "{\"op\":\"status\",\"root\":\"/fixture/repo\"}";

test "Jujutsu deterministic grammar visits all eight requests and rejects each malformed request without dispatch" {
    const report = try campaign.run(testing.allocator, testing.io, .{});
    try testing.expectEqual(@as(u32, corpus.default_seed), report.seed);
    try testing.expectEqual(@as(u32, corpus.default_cases), report.raw_cases);
    try testing.expectEqual(report.raw_cases, report.grammar_cases);
    try testing.expectEqual(report.raw_cases, report.rejected_cases);
    try testing.expectEqual(report.grammar_cases, report.authority_calls);
    try testing.expectEqual(report.grammar_cases, report.engine_calls);
    // Pinned Rust LCG and length schedule, independently framed as u32 LE + bytes.
    const hex = std.fmt.bytesToHex(report.raw_sha256, .lower);
    try testing.expectEqualStrings("fea7afc5009e49d29478530812b5293023283bf6671346e330353c2ce23027d0", &hex);
    const replay = try campaign.run(testing.allocator, testing.io, .{});
    try testing.expectEqualDeep(report, replay);
    const alternate = try campaign.run(testing.allocator, testing.io, .{ .seed = 7, .cases = 80 });
    try testing.expect(!std.mem.eql(u8, &report.grammar_sha256, &alternate.grammar_sha256));
    try testing.expectError(error.InvalidCaseCount, campaign.run(testing.allocator, testing.io, .{ .cases = 0 }));
}

test "Jujutsu native consumes the whole JSON string and honors optional snapshot messages" {
    var fixture: campaign.Fixture = .{};
    const call = fixture.call();
    const cases = [_][]const u8{
        "{\"op\":\"snapshot\",\"root\":\"/fixture/repo\"}",
        "{\"op\":\"snapshot\",\"root\":\"/fixture/repo\",\"message\":null}",
        "{\"op\":\"snapshot\",\"root\":\"/fixture/repo\",\"message\":\"\"}\t\r\n ",
    };
    for (cases) |request| {
        const reply = try call.callJson(testing.allocator, testing.io, request);
        defer testing.allocator.free(reply);
        try testing.expectEqualStrings("{\"ok\":{\"commitId\":\"c1\",\"changeId\":\"s1\",\"operationId\":\"op1\"}}", reply);
    }
    const invalids = [_][]const u8{ "[]", "null", "{", health ++ "\x00", "{\"op\":\"status\",\"root\":17}" };
    for (invalids) |request| {
        const reply = try call.callJson(testing.allocator, testing.io, request);
        defer testing.allocator.free(reply);
        try testing.expectEqualStrings(campaign.malformed, reply);
    }
    try testing.expectEqual(@as(u32, cases.len), fixture.authority_calls);
    try testing.expectEqual(@as(u32, cases.len), fixture.engine_calls);
}

test "Jujutsu reactor owns exact allocation ranges and remains live after bounded refusals" {
    var fixture: campaign.Fixture = .{};
    var reactor = wire.reactor.Reactor.init(testing.allocator, testing.io, fixture.call());
    defer reactor.deinit();
    try testing.expect(try reactor.allocate(0) == null);
    const raw_empty = (try reactor.dispatch(0, 0)).?;
    try testing.expectEqualStrings(campaign.malformed, raw_empty);
    try testing.expect(reactor.release(@intFromPtr(raw_empty.ptr), raw_empty.len));
    for ([_]usize{ wire.max_request_bytes + 1, 0x80000000, 0xffffffff }) |size| {
        try testing.expect(try reactor.allocate(size) == null);
    }
    const ping = (try reactor.allocate(health.len)).?;
    @memcpy(ping, health);
    try testing.expect(try reactor.dispatch(@intFromPtr(ping.ptr), ping.len - 1) == null);
    try testing.expect(try reactor.dispatch(@intFromPtr(ping.ptr), ping.len + 1) == null);
    try testing.expectEqual(@as(u32, 0), fixture.authority_calls);
    const large = (try reactor.allocate(wire.max_request_bytes)).?;
    @memset(large, ' ');
    try testing.expectEqualStrings(health, ping);
    try testing.expect(reactor.release(@intFromPtr(large.ptr), large.len));
    const response = (try reactor.dispatch(@intFromPtr(ping.ptr), ping.len)).?;
    try testing.expectEqualStrings(campaign.status_json, response);
    try testing.expectEqual(ping.len + response.len, reactor.bytes_live);
    try testing.expect(reactor.release(@intFromPtr(response.ptr), response.len));
    try testing.expect(reactor.release(@intFromPtr(ping.ptr), ping.len));
    try testing.expectEqual(@as(usize, 0), reactor.bytes_live);
    try testing.expectEqual(@as(u32, 0), reactor.buffers.count());
    try testing.expectEqual(@as(u32, 1), fixture.engine_calls);
}

test "Jujutsu reactor malformed Unicode prefixes and missing fixture refs leave later calls healthy" {
    var fixture: campaign.Fixture = .{};
    var reactor = wire.reactor.Reactor.init(testing.allocator, testing.io, fixture.call());
    defer reactor.deinit();
    const unicode = "{\"op\":\"snapshot\",\"root\":\"/fixture/repo\",\"message\":\"文件🚀\"}";
    for (1..unicode.len) |len| {
        const fragment = (try reactor.allocate(len)).?;
        @memcpy(fragment, unicode[0..len]);
        const reply = (try reactor.dispatch(@intFromPtr(fragment.ptr), fragment.len)).?;
        try testing.expectEqualStrings(campaign.malformed, reply);
        try testing.expect(reactor.release(@intFromPtr(fragment.ptr), fragment.len));
        try testing.expect(reactor.release(@intFromPtr(reply.ptr), reply.len));
    }
    try testing.expectEqual(@as(u32, 0), fixture.authority_calls);
    const exchange = [_]struct { request: []const u8, expected: []const u8 }{
        .{ .request = "{\"op\":\"status\",\"root\":\"/fixture/another\"}", .expected = "{\"err\":{\"code\":\"unknown\",\"message\":\"repository operation denied\",\"command\":\"jj status\"}}" },
        .{ .request = "{\"op\":\"restore\",\"root\":\"/fixture/repo\",\"changeId\":\"missing\"}", .expected = campaign.invalid_ref },
        .{ .request = health, .expected = campaign.status_json },
        .{ .request = unicode, .expected = "{\"ok\":{\"commitId\":\"c1\",\"changeId\":\"s1\",\"operationId\":\"op1\"}}" },
    };
    for (exchange) |case| {
        const input = (try reactor.allocate(case.request.len)).?;
        @memcpy(input, case.request);
        const reply = (try reactor.dispatch(@intFromPtr(input.ptr), input.len)).?;
        try testing.expectEqualStrings(case.expected, reply);
        try testing.expect(reactor.release(@intFromPtr(input.ptr), input.len));
        try testing.expect(reactor.release(@intFromPtr(reply.ptr), reply.len));
    }
    try testing.expectEqual(@as(u32, exchange.len), fixture.authority_calls);
    try testing.expectEqual(@as(u32, exchange.len - 1), fixture.engine_calls);
    try testing.expectEqual(@as(usize, 0), reactor.bytes_live);
    try testing.expectEqual(@as(u32, 0), reactor.buffers.count());
}

test "Jujutsu wasm32 packing retains the high pointer and low length and bounds the full range" {
    const buffer: wire.Buffer = .{ .pointer = 0x10203040, .len = 0x102 };
    const packed_buffer = buffer.pack();
    try testing.expectEqual(@as(u64, 0x1020304000000102), packed_buffer);
    try testing.expectEqual(buffer, wire.Buffer.unpack(packed_buffer, 0x10203142).?);
    try testing.expect(wire.Buffer.unpack(packed_buffer, 0x10203141) == null);
    try testing.expect(wire.Buffer.unpack(0, 1024) == null);
    try testing.expect(wire.Buffer.unpack((wire.Buffer{ .pointer = 0xfffffff0, .len = 16 }).pack(), 1 << 32) != null);
    try testing.expect(wire.Buffer.unpack((wire.Buffer{ .pointer = 0xfffffff0, .len = 17 }).pack(), 1 << 32) == null);
}
