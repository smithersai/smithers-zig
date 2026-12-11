//! Local intake and receipt conformance with synthetic diagnostic values.
const std = @import("std");
const fixture = @import("fixture.zig");
const policy = @import("policy.zig");
const schema = @import("schema.zig");
const service = @import("service.zig");

test "declared and actual body caps protect an exactly sized input" {
    const allocator = std.testing.allocator;
    var reader: std.Io.Reader = .fixed("abc");
    const early: schema.Body = .{ .reader = &reader, .declared_length = 4 };
    try std.testing.expectEqual(@as(u16, 413), (try early.read(allocator, 3)).refused.status());
    const actual: schema.Body = .{ .reader = &reader, .declared_length = 1 };
    const exact = (try actual.read(allocator, 3)).ok;
    defer allocator.free(exact);
    try std.testing.expectEqualStrings("abc", exact);
    reader = .fixed("abcd");
    try std.testing.expectEqual(schema.Code.payload_too_large, (try actual.read(allocator, 3)).refused.code);
}

test "current and legacy bug fields have bounded headlines and stable validation fields" {
    const allocator = std.testing.allocator;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const current = "{\"summary\":\"flow does not start\",\"platform\":\"fixture\",\"node\":null,\"version\":null,\"digest\":true,\"runs\":[]}";
    try std.testing.expect((try schema.parseBug(arena, current)) == .ok);
    try std.testing.expect((try schema.parseBug(arena, fixture.legacy_bug)) == .ok);
    const malformed = (try schema.parseBug(arena, "{\"summary\":1,\"title\":\" \u{a0}\",\"platform\":[],\"version\":99,\"runs\":true}")).refused;
    try std.testing.expectEqual(schema.Code.invalid_bug_report, malformed.code);
    try std.testing.expectEqual(std.EnumSet(schema.Field).initMany(&.{ .summary, .version, .platform, .runs }), malformed.fields);
    try std.testing.expectEqual(schema.Code.body_must_be_json, (try schema.parseBug(arena, "{\"title\":\"first\",\"title\":\"second\"}")).refused.code);
    const emoji = "\u{1f600}";
    const headline = try allocator.alloc(u8, emoji.len * 250);
    defer allocator.free(headline);
    for (0..250) |index| @memcpy(headline[index * emoji.len ..][0..emoji.len], emoji);
    const exactly = try std.fmt.allocPrint(arena, "{{\"summary\":\"{s}\"}}", .{headline});
    try std.testing.expect((try schema.parseBug(arena, exactly)) == .ok);
    const too_long = try std.fmt.allocPrint(arena, "{{\"summary\":\"{s}x\"}}", .{headline});
    try std.testing.expectEqual(schema.Code.invalid_bug_report, (try schema.parseBug(arena, too_long)).refused.code);
}

test "bug intake preserves the legacy envelope, scrubs reports and keeps diagnostic reads private" {
    var host: fixture.Host = .{ .io = std.testing.io };
    const worker = try host.worker();
    const invalid = try fixture.Host.submit(worker, .bug, "{}", "192.0.2.1", null);
    try std.testing.expectEqual(@as(u16, 400), invalid.status());
    try std.testing.expectEqual(@as(usize, 0), host.transactions);
    const outcome = try fixture.Host.submit(worker, .bug, fixture.legacy_bug, "192.0.2.1", null);
    try std.testing.expectEqual(@as(u16, 201), outcome.status());
    const accepted = outcome.accepted;
    try std.testing.expectEqual(@as(usize, 1), host.state.record_count);
    const body = host.state.records[0].body();
    try std.testing.expect(std.mem.find(u8, body, "private-setting-label") == null);
    try std.testing.expect(std.mem.find(u8, body, "\"connectionLabel\":\"[REDACTED]\"") != null);
    try std.testing.expect(std.mem.find(u8, body, "\"platform\":{\"os\":\"example\",\"extra\":true}") != null);
    try std.testing.expect(std.mem.find(u8, body, "\"extra\":17") != null);
    const public = try worker.read(.bug, null, &accepted.id);
    try std.testing.expect(public == .unauthorized);
    try std.testing.expect((try worker.list(.bug, "unprivileged fixture", null)) == .unauthorized);
    try std.testing.expectEqual(@as(usize, 0), host.reads);
    try std.testing.expectEqual(accepted, (try worker.read(.bug, fixture.operator_token, &accepted.id)).found);
    const listing = (try worker.list(.bug, fixture.operator_token, null)).found;
    try std.testing.expectEqual(@as(usize, 1), listing.items().len);
    try std.testing.expectEqual(accepted, listing.items()[0]);
    try std.testing.expectEqual(@as(usize, 1), host.events);
    const logged = try std.json.Stringify.valueAlloc(std.testing.allocator, host.logs[0], .{});
    defer std.testing.allocator.free(logged);
    try std.testing.expect(std.mem.find(u8, logged, "bug_report.accepted") != null);
    try std.testing.expect(std.mem.find(u8, logged, "private-setting-label") == null);
    try std.testing.expect(std.mem.find(u8, logged, "conservative fixture") == null);
    try std.testing.expect(std.mem.find(u8, logged, fixture.operator_token) == null);
}

test "bug budgets are monotone, reserve no capacity on refusal and permit operator bypass" {
    var host: fixture.Host = .{ .io = std.testing.io };
    const worker = try host.worker();
    for (0..policy.client_limit) |_| {
        const one = try fixture.Host.submit(worker, .bug, fixture.legacy_bug, "2001:db8:100:200::1", null);
        try std.testing.expect(one == .accepted);
    }
    host.stamp -= policy.hour_ms;
    try std.testing.expect((try fixture.Host.submit(worker, .bug, fixture.legacy_bug, "2001:db8:100:200::2", null)) == .client_limit);
    try std.testing.expectEqual(policy.client_limit, host.state.quotas[@backingInt(policy.Kind.bug)].global);
    try std.testing.expect((try fixture.Host.submit(worker, .bug, fixture.legacy_bug, "2001:db8:100:200::2", fixture.operator_token)) == .accepted);
    try std.testing.expectEqual(policy.client_limit, host.state.quotas[@backingInt(policy.Kind.bug)].global);
    host.state.quotas[@backingInt(policy.Kind.bug)].global = policy.bug_global_limit;
    try std.testing.expect((try fixture.Host.submit(worker, .bug, fixture.legacy_bug, "192.0.2.2", null)) == .global_limit);
    try std.testing.expectEqual(service.Event.@"bug_report.global_limit", host.logs[host.events - 1].event);
    try std.testing.expectEqual(@as(?service.Failure, .global_limit), host.logs[host.events - 1].code);
    const demo = try fixture.Host.submit(worker, .demo, fixture.demo, "192.0.2.2", null);
    try std.testing.expect(demo == .accepted);
    try std.testing.expectEqual(@as(u32, 1), host.state.quotas[@backingInt(policy.Kind.demo)].global);
}

test "demo receipts bind canonical forms, cap replays and expire without another charge for a retry" {
    var host: fixture.Host = .{ .io = std.testing.io };
    const worker = try host.worker();
    const accepted = (try fixture.Host.submit(worker, .demo, fixture.demo, "192.0.2.1", null)).accepted;
    try std.testing.expectEqual(@as(usize, 1), host.state.record_count);
    const body = host.state.records[0].body();
    try std.testing.expect(std.mem.find(u8, body, "submissionId") == null);
    try std.testing.expect(std.mem.find(u8, body, "ignored") == null);
    try std.testing.expect(std.mem.find(u8, body, "\"firstName\":\"Demo\"") != null);
    try std.testing.expect((try fixture.Host.submit(worker, .demo, fixture.changed_demo, "192.0.2.2", null)) == .conflict);
    for (0..policy.replay_limit) |_| {
        const replayed = (try fixture.Host.submit(worker, .demo, fixture.same_demo, "192.0.2.2", null)).replayed;
        try std.testing.expectEqual(accepted, replayed);
    }
    try std.testing.expect((try fixture.Host.submit(worker, .demo, fixture.same_demo, null, fixture.operator_token)) == .client_limit);
    try std.testing.expectEqual(@as(u32, 1), host.state.quotas[@backingInt(policy.Kind.demo)].global);
    try std.testing.expectEqual(@as(usize, 1), host.entropy_calls);
    host.stamp = accepted.expires_at.?;
    try std.testing.expect((try worker.read(.demo, fixture.operator_token, &accepted.id)) == .not_found);
    const renewed = (try fixture.Host.submit(worker, .demo, fixture.changed_demo, "192.0.2.2", null)).accepted;
    try std.testing.expect(!std.mem.eql(u8, &accepted.id, &renewed.id));
    try std.testing.expectEqual(@as(usize, 1), host.state.receipt_count);
    try std.testing.expectEqual(@as(usize, 2), host.state.record_count);
}

test "receipt transaction rolls back an incomplete write and recovers a lost commit reply" {
    var host: fixture.Host = .{ .io = std.testing.io, .fault = .receipt };
    const worker = try host.worker();
    const refused = try fixture.Host.submit(worker, .demo, fixture.demo, null, null);
    try std.testing.expect(refused == .unavailable);
    try std.testing.expectEqual(@as(usize, 0), host.state.record_count);
    try std.testing.expectEqual(@as(usize, 0), host.state.receipt_count);
    try std.testing.expectEqual(@as(u32, 0), host.state.quotas[@backingInt(policy.Kind.demo)].global);
    host.fault = .lost_reply;
    try std.testing.expect((try fixture.Host.submit(worker, .demo, fixture.demo, null, null)) == .unavailable);
    try std.testing.expectEqual(@as(usize, 1), host.state.record_count);
    const stored = host.state.records[0].meta;
    host.stamp += policy.hour_ms;
    host.fault = .none;
    const replayed = (try fixture.Host.submit(worker, .demo, fixture.same_demo, null, null)).replayed;
    try std.testing.expectEqual(stored, replayed);
    try std.testing.expectEqual(@as(usize, 1), host.state.record_count);
    try std.testing.expectEqual(@as(u32, 1), host.state.quotas[@backingInt(policy.Kind.demo)].global);
}

test "concurrent retries for one submission publish one record and one charge" {
    const io = std.testing.io;
    var host: fixture.Host = .{ .io = io };
    const worker = try host.worker();
    var left = try io.concurrent(fixture.Host.submit, .{ worker, .demo, fixture.demo, "192.0.2.1", null });
    errdefer _ = left.cancel(io) catch |err| switch (err) {
        error.Canceled, error.OutOfMemory => service.Intake.unavailable,
    };
    var right = try io.concurrent(fixture.Host.submit, .{ worker, .demo, fixture.same_demo, "192.0.2.2", null });
    errdefer _ = right.cancel(io) catch |err| switch (err) {
        error.Canceled, error.OutOfMemory => service.Intake.unavailable,
    };
    const one = try left.await(io);
    const two = try right.await(io);
    try std.testing.expect((one == .accepted and two == .replayed) or (one == .replayed and two == .accepted));
    const accepted = if (one == .accepted) one.accepted else two.accepted;
    const replayed = if (one == .replayed) one.replayed else two.replayed;
    try std.testing.expectEqual(accepted, replayed);
    try std.testing.expectEqual(@as(usize, 1), host.state.record_count);
    try std.testing.expectEqual(@as(usize, 1), host.state.receipt_count);
    try std.testing.expectEqual(@as(u32, 1), host.state.quotas[@backingInt(policy.Kind.demo)].global);
}

test "stable receipts never overwrite a colliding ID and storage responses disclose only failure codes" {
    var host: fixture.Host = .{ .io = std.testing.io, .constant_entropy = true };
    const worker = try host.worker();
    const accepted = (try fixture.Host.submit(worker, .bug, fixture.legacy_bug, null, null)).accepted;
    try std.testing.expect((try fixture.Host.submit(worker, .bug, fixture.legacy_bug, null, null)) == .unavailable);
    try std.testing.expectEqual(@as(usize, 1), host.state.record_count);
    try std.testing.expectEqual(@as(u32, 1), host.state.quotas[@backingInt(policy.Kind.bug)].global);
    try std.testing.expectEqual(@as(?service.Failure, .storage_unavailable), host.logs[host.events - 1].code);
    host.fault = .limiter;
    try std.testing.expect((try fixture.Host.submit(worker, .bug, fixture.legacy_bug, null, null)) == .unavailable);
    try std.testing.expectEqual(@as(?service.Failure, .rate_limiter_unavailable), host.logs[host.events - 1].code);
    host.fault = .read;
    try std.testing.expect((try worker.read(.bug, fixture.operator_token, &accepted.id)) == .unavailable);
    try std.testing.expectEqual(service.Route.@"GET /api/bugs/:id", host.logs[host.events - 1].route);
    try std.testing.expect(host.logs[host.events - 1].id == null);
}

test "operator pages are bounded and serialize only IDs and an optional cursor" {
    const allocator = std.testing.allocator;
    var host: fixture.Host = .{ .io = std.testing.io };
    const worker = try host.worker();
    for (0..policy.list_limit + 1) |index| {
        host.stamp += 1;
        const outcome = try fixture.Host.submit(worker, .bug, fixture.legacy_bug, null, fixture.operator_token);
        try std.testing.expect(outcome == .accepted);
        try std.testing.expectEqual(index + 1, host.state.record_count);
    }
    const first = (try worker.list(.bug, fixture.operator_token, null)).found;
    try std.testing.expectEqual(policy.list_limit, first.items().len);
    const wire = try std.json.Stringify.valueAlloc(allocator, &first, .{});
    defer allocator.free(wire);
    const decoded = try std.json.parseFromSlice(std.json.Value, allocator, wire, .{});
    defer decoded.deinit();
    try std.testing.expectEqual(@as(usize, 2), decoded.value.object.count());
    try std.testing.expectEqual(policy.list_limit, decoded.value.object.get("ids").?.array.items.len);
    const cursor = first.next.?;
    try std.testing.expectEqualStrings(&cursor, decoded.value.object.get("cursor").?.string);
    const second = (try worker.list(.bug, fixture.operator_token, &cursor)).found;
    try std.testing.expectEqual(@as(usize, 1), second.items().len);
    try std.testing.expect(second.next == null);
    try std.testing.expect((try worker.list(.bug, fixture.operator_token, "invalid cursor")) == .invalid_cursor);
    host.reverse_list = true;
    try std.testing.expect((try worker.list(.bug, fixture.operator_token, null)) == .unavailable);
}

test "route policy, receipt paths, and trusted peer normalization match the headless contract" {
    const allocator = std.testing.allocator;
    const id = try policy.makeId(32, @splat(63));
    try std.testing.expectEqualStrings("0000000010zzzzzzzzzzzzzzzz", &id);
    try std.testing.expectEqual(id, policy.parseId(&id).?);
    const second = try policy.makeId(33, @splat(0));
    try std.testing.expectEqual(std.math.Order.lt, std.mem.order(u8, &id, &second));
    const url = try policy.bugUrl(allocator, "https://fixture.example/", id);
    defer allocator.free(url);
    try std.testing.expectEqualStrings("https://fixture.example/api/bugs/0000000010zzzzzzzzzzzzzzzz", url);
    try std.testing.expectError(error.InvalidOrigin, policy.bugUrl(allocator, "https://fixture.example/subpath", id));
    try std.testing.expect(policy.route(.OPTIONS, "/any").? == .preflight);
    try std.testing.expect(policy.route(.GET, "/healthz").? == .health);
    try std.testing.expectEqual(policy.Kind.demo, policy.route(.POST, "/api/demo-requests").?.submit);
    try std.testing.expectEqual(policy.Kind.bug, policy.route(.GET, "/api/bugs/check_1-2").?.read.kind);
    try std.testing.expect(policy.route(.GET, "/api/bugs/abc%2Fother") == null);
    try std.testing.expectEqual((try policy.clientKey(.standard, "2001:db8:100:200::1")), try policy.clientKey(.standard, "2001:0db8:0100:0200::fe"));
    try std.testing.expectEqual((try policy.clientKey(.standard, "192.0.2.1")), try policy.clientKey(.standard, "::ffff:192.0.2.1"));
    try std.testing.expectEqualStrings("private, no-store", policy.operator_headers[1][1]);
}
