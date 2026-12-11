const std = @import("std");
const scope_api = @import("../scope.zig");
const propagation = @import("http_trace.zig");
const trace = @import("trace.zig");
const worker = @import("otlp_scope.zig");

const testing = std.testing;
const Header = std.http.Header;
const compact = "fedcba9876543210";
const full = "1234567890abcdef1234567890abcdef";
const id = "0123456789abcdef";

pub fn wireOracle() !void {
    // Oracle from Effect 4.1.1 HttpTraceContext, HttpClient and HttpMiddleware.
    const Case = struct {
        fields: []const Header,
        format: ?propagation.Format,
        width: trace.Context.TraceIdWidth = .full,
        sampled: bool = true,
    };
    const cases = [_]Case{
        .{ .fields = &.{ .{ .name = "traceparent", .value = "00-" ++ full ++ "-" ++ id ++ "-03" }, .{ .name = "b3", .value = compact ++ "-" ++ id ++ "-0" } }, .format = .w3c },
        .{ .fields = &.{.{ .name = "TraceParent", .value = "00-" ++ full ++ "-" ++ id ++ "-fe" }}, .format = .w3c, .sampled = false },
        .{ .fields = &.{ .{ .name = "traceparent", .value = "01-" ++ full ++ "-" ++ id ++ "-01" }, .{ .name = "b3", .value = compact ++ "-" ++ id ++ "-d-2222222222222222-extra" } }, .format = .b3, .width = .compact },
        .{ .fields = &.{ .{ .name = "traceparent", .value = "00-00000000000000000000000000000000-" ++ id ++ "-01" }, .{ .name = "b3", .value = compact ++ "-" ++ id } }, .format = .b3, .width = .compact },
        .{ .fields = &.{.{ .name = "b3", .value = compact ++ "-" ++ id ++ "-" }}, .format = .b3, .width = .compact },
        .{ .fields = &.{.{ .name = "b3", .value = compact ++ "-" ++ id ++ "-true" }}, .format = .b3, .width = .compact, .sampled = false },
        .{ .fields = &.{ .{ .name = "b3", .value = "d" }, .{ .name = "x-b3-traceid", .value = full }, .{ .name = "x-b3-spanid", .value = id }, .{ .name = "x-b3-sampled", .value = "0" }, .{ .name = "x-b3-flags", .value = "1" } }, .format = .xb3 },
        .{ .fields = &.{ .{ .name = "x-b3-traceid", .value = compact }, .{ .name = "X-B3-SpanId", .value = id }, .{ .name = "x-b3-sampled", .value = "true" } }, .format = .xb3, .width = .compact },
        .{ .fields = &.{ .{ .name = "x-b3-traceid", .value = compact }, .{ .name = "x-b3-spanid", .value = id }, .{ .name = "x-b3-sampled", .value = "false" } }, .format = .xb3, .width = .compact, .sampled = false },
        .{ .fields = &.{ .{ .name = "traceparent", .value = "00-1234567890ABCDEF1234567890ABCDEF-" ++ id ++ "-01" }, .{ .name = "B3", .value = "FEDCBA9876543210-" ++ id ++ "-1" } }, .format = null },
        .{ .fields = &.{.{ .name = "traceparent", .value = "00-" ++ full ++ "-" ++ id ++ "-01-extra" }}, .format = null },
    };
    for (cases) |case| {
        const actual = propagation.fromHeaders(case.fields);
        try testing.expectEqual(case.format, if (actual) |remote| remote.format else null);
        if (actual) |remote| {
            const expected = if (case.width == .compact)
                try trace.Context.compact(compact, id, case.sampled)
            else
                try trace.Context.external(full, id, case.sampled);
            try testing.expectEqual(expected, remote.context);
        }
    }

    const child = try trace.Context.compact(compact, "1111111111111111", false);
    const parent = try trace.Context.compact(compact, id, true);
    const wire = try propagation.encode(child, parent.ids.span_id);
    const headers = wire.headers();
    try testing.expectEqualStrings("b3", headers[0].name);
    try testing.expectEqualStrings(compact ++ "-1111111111111111-0-" ++ id, headers[0].value);
    try testing.expectEqualStrings("traceparent", headers[1].name);
    try testing.expectEqualStrings("00-0000000000000000" ++ compact ++ "-1111111111111111-00", headers[1].value);
    const parsed = propagation.fromHeaders(&headers).?;
    try testing.expectEqual(.w3c, parsed.format);
    try testing.expectEqual(child.ids, parsed.context.ids);
    try testing.expect(!parsed.context.sampled);
    const root = try trace.Context.external(full, "1111111111111111", true);
    const root_encoded = try propagation.encode(root, parent.ids.span_id);
    try testing.expectEqualStrings(full ++ "-1111111111111111-1-" ++ id, root_encoded.headers()[0].value);
    const no_parent = try propagation.encode(root, null);
    try testing.expectEqualStrings(full ++ "-1111111111111111-1", no_parent.headers()[0].value);
}

pub fn ambiguousAndUnsafe() !void {
    const w3c = "00-" ++ full ++ "-" ++ id ++ "-01";
    const compact_b3 = compact ++ "-" ++ id ++ "-1";
    const repeated = [_]Header{
        .{ .name = "Traceparent", .value = w3c },
        .{ .name = "traceparent", .value = w3c },
        .{ .name = "B3", .value = compact_b3 },
    };
    try testing.expectEqual(.b3, propagation.fromHeaders(&repeated).?.format);
    try testing.expect(propagation.fromHeaders(repeated[0..2]) == null);
    try testing.expect(propagation.b3(compact_b3 ++ "," ++ compact_b3) == null);
    try testing.expect(propagation.b3(compact_b3 ++ "-derived\r\nx-fixture: forbidden") == null);
    try testing.expect(propagation.b3("0000000000000000-" ++ id ++ "-1") == null);
    try testing.expect(propagation.b3(compact ++ "-0000000000000000-1") == null);
    try testing.expect(propagation.w3c("00-" ++ full ++ "-0000000000000000-01") == null);
    try testing.expect(propagation.w3c("00-" ++ full ++ "-" ++ id ++ "-FF") == null);
    try testing.expect(propagation.xb3(compact, id, "1, 0", null) == null);
    try testing.expect(propagation.fromHeaders(&.{
        .{ .name = "x-b3-traceid", .value = compact },
        .{ .name = "x-b3-spanid", .value = id },
        .{ .name = "x-b3-flags", .value = "1" },
        .{ .name = "X-B3-Flags", .value = "0" },
    }) == null);
}

pub fn exchangeOracle() !void {
    const Fixture = struct {
        counter: u8 = 0,
        seen: usize = 0,
        status: i64 = -1,
        response: i64 = -1,
        failed_type: [3]u8 = @splat(0),
        kind: i64 = 0,

        fn instant(_: ?*anyopaque, _: std.Io) error{InvalidSpanTimestamp}!u64 {
            return 7;
        }

        fn fill(context: ?*anyopaque, _: std.Io, bytes: []u8) void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.counter += 1;
            @memset(bytes, self.counter);
        }

        fn offer(context: *anyopaque, _: std.Io, draft: std.json.Value) (std.mem.Allocator.Error || std.Io.Cancelable)!worker.Offer {
            const self: *@This() = @ptrCast(@alignCast(context));
            self.seen += 1;
            self.status = draft.object.get("status").?.object.get("code").?.integer;
            self.kind = draft.object.get("kind").?.integer;
            self.response = -1;
            self.failed_type = @splat(0);
            for (draft.object.get("attributes").?.array.items) |attribute| {
                const name = attribute.object.get("key").?.string;
                const value = attribute.object.get("value").?.object;
                if (std.mem.eql(u8, name, "http.response.status_code")) self.response = value.get("intValue").?.integer;
                if (std.mem.eql(u8, name, "error.type")) self.failed_type = value.get("stringValue").?.string[0..3].*;
            }
            return .queued;
        }
    };
    const allocator = testing.allocator;
    const io = testing.io;
    var fixture: Fixture = .{};
    const tracer: trace.Tracer = .{
        .allocator = allocator,
        .io = io,
        .clock = .{ .context = null, .now = Fixture.instant },
        .ids = .{ .context = &fixture, .fill = Fixture.fill },
        .sink = .{ .context = &fixture, .offer = Fixture.offer },
    };
    const remote = try trace.Context.compact(compact, id, true);
    const separate = try trace.Context.external(full, "1111111111111111", true);
    const incoming = [_]Header{.{ .name = "b3", .value = compact ++ "-" ++ id ++ "-1" }};
    var server = try propagation.beginServer(tracer, separate, .GET, &incoming, .{});
    defer server.deinit();
    try testing.expectEqual(remote, server.span.?.parent.?);
    try testing.expectEqual(remote.ids.trace_id, server.current().?.ids.trace_id);
    try testing.expectEqual(.compact, server.current().?.trace_id_width);
    try testing.expectEqualStrings("GET", server.span.?.name);

    const original = [_]Header{
        .{ .name = "TRACEPARENT", .value = "caller" },
        .{ .name = "b3", .value = "caller" },
        .{ .name = "x-fixture", .value = "same" },
        .{ .name = "B3", .value = "caller duplicate" },
    };
    var client = try propagation.beginClient(tracer, server.current(), .GET, .{});
    defer client.deinit();
    var sent = try client.outbound(&original);
    defer sent.deinit();
    try testing.expectEqual(@as(usize, 3), sent.items.len);
    try testing.expectEqualStrings("same", sent.items[0].value);
    try testing.expectEqualStrings(compact ++ "-0202020202020202-1-0101010101010101", sent.items[1].value);
    try testing.expectEqualStrings("00-0000000000000000" ++ compact ++ "-0202020202020202-01", sent.items[2].value);
    try testing.expectEqual(.queued, try client.response(.not_found));
    try testing.expectEqual(@as(i64, 2), fixture.status);
    try testing.expectEqual(@as(i64, 3), fixture.kind);
    try testing.expectEqual(@as(i64, 404), fixture.response);
    try testing.expectEqualStrings("404", &fixture.failed_type);
    try testing.expectEqual(.already_ended, try client.response(.ok));
    try testing.expectEqual(@as(usize, 1), fixture.seen);

    try testing.expectEqual(.queued, try server.response(.not_found));
    try testing.expectEqual(@as(i64, 1), fixture.status);
    try testing.expectEqual(@as(i64, 2), fixture.kind);
    try testing.expectEqual(@as(i64, 404), fixture.response);
    var local = try propagation.beginClient(tracer, remote, .GET, .{ .policy = .local });
    defer local.deinit();
    var unchanged = try local.outbound(&original);
    defer unchanged.deinit();
    try testing.expect(unchanged.items.ptr == original[0..].ptr);
    try testing.expectEqual(.queued, try local.response(.not_found));
    try testing.expectEqual(@as(i64, 2), fixture.status);
    try testing.expectEqual(@as(i64, 404), fixture.response);

    var failed_server = try propagation.beginServer(tracer, separate, .GET, &incoming, .{});
    defer failed_server.deinit();
    try testing.expectEqual(.queued, try failed_server.response(.service_unavailable));
    try testing.expectEqual(@as(i64, 2), fixture.kind);
    try testing.expectEqual(@as(i64, 2), fixture.status);
    try testing.expectEqual(@as(i64, 503), fixture.response);

    var interrupt = try propagation.beginServer(tracer, separate, .GET, &incoming, .{ .policy = .local, .name = "fixture route" });
    defer interrupt.deinit();
    try testing.expectEqual(separate, interrupt.span.?.parent.?);
    try testing.expectEqualStrings("fixture route", interrupt.span.?.name);
    var scope = scope_api.Scope.init(allocator, io, .sequential);
    try interrupt.bindScope(&scope);
    var report = scope.close(.{ .interrupted = 77 });
    defer report.deinit();
    var cursor: usize = 0;
    try testing.expect(report.nextFailure(&cursor) == null);
    try testing.expectEqual(@as(i64, 0), fixture.status);
    try testing.expectEqual(.already_ended, try interrupt.response(.ok));

    var disabled = try propagation.beginClient(tracer, remote, .GET, .{ .policy = .disabled });
    defer disabled.deinit();
    try testing.expect(disabled.span == null);
    try testing.expectEqual(remote, disabled.current().?);
    var inert = try disabled.outbound(&original);
    defer inert.deinit();
    try testing.expect(inert.items.ptr == original[0..].ptr);
    try testing.expectEqual(.suppressed, try disabled.response(.bad_gateway));
    try testing.expectEqual(@as(usize, 5), fixture.seen);
}

pub fn overlayOwnership() !void {
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn run(allocator: std.mem.Allocator) !void {
            const parent = try trace.Context.compact(compact, id, true);
            const encoded = try propagation.encode(parent, null);
            var output = try propagation.overlay(allocator, &.{.{ .name = "x-fixture", .value = "keep" }}, encoded);
            defer output.deinit();
            try testing.expectEqualStrings("keep", output.items[0].value);
            try testing.expectEqualStrings(compact ++ "-" ++ id ++ "-1", output.items[1].value);
        }
    }.run, .{});
    const oversized: [propagation.maximum_outbound_headers]Header = @splat(.{ .name = "x-fixture", .value = "keep" });
    const parent = try trace.Context.compact(compact, id, true);
    try testing.expectError(error.TooManyTraceHeaders, propagation.overlay(testing.allocator, &oversized, try propagation.encode(parent, null)));
}
