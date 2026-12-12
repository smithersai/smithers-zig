const std = @import("std");
const faults = @import("flow_fault.zig");
const model = @import("model/failure.zig");

test "fault owners have pinned rows and the innermost registered cause takes precedence" {
    var registry = try faults.Registry.initFlow(std.testing.allocator, std.testing.io);
    defer registry.deinit();
    try model.registerFaults(&registry);
    try model.registerFaults(&registry);
    try registry.register(.{ .tag = "fixture/Wrapper", .table = .{ .whole = .dependency } });

    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const cases = [_]struct { input: []const u8, class: faults.Class, tag: []const u8 }{
        .{ .input = "null", .class = .bug, .tag = "unregistered" },
        .{ .input = "\"usage limit reached\"", .class = .bug, .tag = "unregistered" },
        .{ .input = "{\"_tag\":\"not-registered\",\"name\":\"fixture/Wrapper\"}", .class = .bug, .tag = "unregistered" },
        .{ .input = "{\"_tag\":7,\"name\":\"fixture/Wrapper\",\"code\":\"\"}", .class = .dependency, .tag = "fixture/Wrapper/" },
        .{ .input = "{\"_tag\":\"fixture/Wrapper\",\"cause\":{\"name\":\"Error\",\"cause\":{\"_tag\":\"flows/model/ModelError\",\"code\":\"quota_exceeded\"}}}", .class = .wait, .tag = "flows/model/ModelError/quota_exceeded" },
        .{ .input = "{\"_tag\":\"fixture/Wrapper\",\"cause\":{\"_tag\":\"flows/model/ModelError\",\"code\":\"toString\"}}", .class = .bug, .tag = "flows/model/ModelError/toString" },
        .{ .input = "{\"_tag\":\"@smthrs/flow/InfraInterrupt\",\"code\":\"infra_interrupt\"}", .class = .infra, .tag = "@smthrs/flow/InfraInterrupt/infra_interrupt" },
        .{ .input = "{\"_tag\":\"@smthrs/flow/HumanTaskFailed\",\"code\":\"timeout\"}", .class = .factory, .tag = "@smthrs/flow/HumanTaskFailed/timeout" },
        .{ .input = "{\"_tag\":\"@smthrs/flow/CancelRequestFailed\",\"code\":\"unsafe_interrupt_unsupported\"}", .class = .bug, .tag = "@smthrs/flow/CancelRequestFailed/unsafe_interrupt_unsupported" },
        .{ .input = "{\"_tag\":\"@smthrs/flow/FlowRuntime/RetryFromRefused\",\"code\":\"not_settled\"}", .class = .user, .tag = "@smthrs/flow/FlowRuntime/RetryFromRefused/not_settled" },
        .{ .input = "{\"_tag\":\"@smthrs/sandbox/RemoteChildProcessSpawner/ProviderError\",\"code\":\"timeout\"}", .class = .infra, .tag = "@smthrs/sandbox/RemoteChildProcessSpawner/ProviderError/timeout" },
        .{ .input = "{\"_tag\":\"@smthrs/flow/DeadlineExceeded\",\"code\":\"deadline_exceeded\"}", .class = .policy, .tag = "@smthrs/flow/DeadlineExceeded/deadline_exceeded" },
        .{ .input = "{\"_tag\":\"@smthrs/flow/ExternalJobAgain\"}", .class = .dependency, .tag = "@smthrs/flow/ExternalJobAgain" },
    };
    for (cases) |fixture| {
        const input = try std.json.parseFromSliceLeaky(std.json.Value, allocator, fixture.input, .{});
        const actual = try registry.of(allocator, input);
        try std.testing.expectEqual(fixture.class, actual.class);
        try std.testing.expectEqualStrings(fixture.tag, actual.tag);
    }
    const tags = try registry.registered(allocator);
    try std.testing.expectEqual(@as(usize, 37), tags.len);
    try std.testing.expectEqualStrings("@smthrs/flow/FlowRuntime/RetryFromRefused", tags[0]);
    try std.testing.expectEqualStrings(model.ModelError.tag, tags[tags.len - 2]);
    try std.testing.expectEqualStrings("fixture/Wrapper", tags[tags.len - 1]);
}

test "registered rows detach tag, code and selected field and compare in JavaScript property order" {
    var registry = faults.Registry.init(std.testing.allocator, std.testing.io);
    var open = true;
    defer if (open) registry.deinit();
    var name = "fixture/Reasoned".*;
    var field = "reason".*;
    var code = "a".*;
    try registry.register(.{ .tag = &name, .field = &field, .table = .{ .codes = &.{
        .{ .name = "2", .class = .wait },
        .{ .name = &code, .class = .user },
        .{ .name = "1", .class = .factory },
        .{ .name = "b", .class = .policy },
    } } });
    @memset(&name, 'x');
    @memset(&field, 'x');
    @memset(&code, 'x');
    const exact: faults.Registration = .{ .tag = "fixture/Reasoned", .field = "reason", .table = .{ .codes = &.{
        .{ .name = "1", .class = .factory },
        .{ .name = "2", .class = .wait },
        .{ .name = "a", .class = .user },
        .{ .name = "b", .class = .policy },
    } } };
    try registry.register(exact);
    try std.testing.expectError(error.FaultRegistrationConflict, registry.register(.{ .tag = exact.tag, .table = exact.table }));
    try std.testing.expectError(error.FaultRegistrationConflict, registry.register(.{ .tag = exact.tag, .field = exact.field, .table = .{ .codes = &.{
        .{ .name = "1", .class = .factory },
        .{ .name = "2", .class = .wait },
        .{ .name = "b", .class = .policy },
        .{ .name = "a", .class = .user },
    } } }));
    try std.testing.expectError(error.InvalidFaultRows, registry.register(.{ .tag = "fixture/Invalid", .table = .{ .codes = &.{
        .{ .name = "same", .class = .infra },
        .{ .name = "same", .class = .infra },
    } } }));

    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const input = try std.json.parseFromSliceLeaky(std.json.Value, allocator, "{\"_tag\":\"fixture/Reasoned\",\"reason\":\"b\",\"code\":\"a\"}", .{});
    const actual = try registry.of(allocator, input);
    const tags = try registry.registered(allocator);
    registry.deinit();
    open = false;
    try std.testing.expectEqual(@as(usize, 1), tags.len);
    try std.testing.expectEqualStrings(exact.tag, tags[0]);
    try std.testing.expectEqual(.policy, actual.class);
    try std.testing.expectEqualStrings("fixture/Reasoned/b", actual.tag);
}

test "fault walk stops at sixteen records and before following a repeated native cause" {
    var registry = faults.Registry.init(std.testing.allocator, std.testing.io);
    defer registry.deinit();
    try registry.register(.{ .tag = "fixture/Outer", .table = .{ .whole = .infra } });
    try registry.register(.{ .tag = "fixture/Inner", .table = .{ .whole = .policy } });
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const outer_fields = try std.json.parseFromSliceLeaky(std.json.Value, allocator, "{\"_tag\":\"fixture/Outer\"}", .{});
    const inner_fields = try std.json.parseFromSliceLeaky(std.json.Value, allocator, "{\"_tag\":\"fixture/Inner\"}", .{});
    var outer: faults.Cause = .{ .fields = outer_fields };
    const inner: faults.Cause = .{ .fields = inner_fields, .cause = &outer };
    outer.cause = &inner;
    try std.testing.expectEqual(.policy, (try registry.ofCause(allocator, &outer)).class);

    const empty = std.json.Value{ .object = .empty };
    var links: [17]faults.Cause = undefined;
    links[16] = .{ .fields = inner_fields };
    for (0..16) |index| links[index] = .{ .fields = empty, .cause = &links[index + 1] };
    try std.testing.expectEqualStrings("unregistered", (try registry.ofCause(allocator, &links[0])).tag);
    try std.testing.expectEqualStrings("fixture/Inner", (try registry.ofCause(allocator, &links[1])).tag);
}

test "fault response ladder matches every pinned boundary" {
    const cases = [_]struct { class: faults.Class, state: faults.State, response: faults.Response, tag: []const u8 = "fixture" }{
        .{ .class = .wait, .state = .{ .attempt = 3, .seatsLeft = 1, .parksLeft = 0, .replans = 0, .veryHard = false }, .response = .backup },
        .{ .class = .wait, .state = .{ .attempt = 3, .seatsLeft = 0, .parksLeft = 1, .replans = 0, .veryHard = false }, .response = .park },
        .{ .class = .wait, .state = .{ .attempt = 3, .seatsLeft = 0, .parksLeft = 0, .replans = 0, .veryHard = false }, .response = .stop },
        .{ .class = .dependency, .state = .{ .attempt = 3, .seatsLeft = 1, .parksLeft = 0, .replans = 0, .veryHard = false }, .response = .backup },
        .{ .class = .dependency, .state = .{ .attempt = 2, .seatsLeft = 0, .parksLeft = 0, .replans = 0, .veryHard = false }, .response = .retry },
        .{ .class = .dependency, .state = .{ .attempt = 3, .seatsLeft = 0, .parksLeft = 10, .replans = 0, .veryHard = false }, .response = .stop },
        .{ .class = .infra, .state = .{ .attempt = 2, .seatsLeft = 0, .parksLeft = 1, .replans = 0, .veryHard = false }, .response = .retry },
        .{ .class = .infra, .state = .{ .attempt = 3, .seatsLeft = 1, .parksLeft = 0, .replans = 0, .veryHard = false }, .response = .park },
        .{ .class = .factory, .state = .{ .attempt = 1, .seatsLeft = 1, .parksLeft = 1, .replans = 1, .veryHard = true }, .response = .replan },
        .{ .class = .factory, .state = .{ .attempt = 1, .seatsLeft = 0, .parksLeft = 1, .replans = 2, .veryHard = false }, .response = .very_hard },
        .{ .class = .factory, .state = .{ .attempt = 1, .seatsLeft = 0, .parksLeft = 1, .replans = 2, .veryHard = true }, .response = .help },
        .{ .class = .user, .state = .{ .attempt = 1, .seatsLeft = 1, .parksLeft = 1, .replans = 0, .veryHard = false }, .tag = "coding/Error/declined", .response = .close },
        .{ .class = .user, .state = .{ .attempt = 1, .seatsLeft = 1, .parksLeft = 1, .replans = 0, .veryHard = false }, .tag = "coding/Error/source_missing", .response = .help },
        .{ .class = .policy, .state = .{ .attempt = 1, .seatsLeft = 1, .parksLeft = 1, .replans = 0, .veryHard = false }, .response = .stop },
        .{ .class = .bug, .state = .{ .attempt = 1, .seatsLeft = 1, .parksLeft = 1, .replans = 0, .veryHard = false }, .response = .stop },
    };
    for (cases) |fixture| try std.testing.expectEqual(fixture.response, faults.respond(.{ .class = fixture.class, .tag = fixture.tag }, fixture.state));
}

test "fault registration and snapshots release all partial allocations" {
    const Fixture = struct {
        fn run(allocator: std.mem.Allocator) !void {
            var registry = try faults.Registry.initFlow(allocator, std.testing.io);
            defer registry.deinit();
            try model.registerFaults(&registry);
            try model.registerFaults(&registry);
            var scratch: std.heap.ArenaAllocator = .init(allocator);
            defer scratch.deinit();
            const owned = scratch.allocator();
            const input = try std.json.parseFromSliceLeaky(std.json.Value, owned, "{\"_tag\":\"flows/model/ModelError\",\"code\":\"no_route\"}", .{});
            try std.testing.expectEqual(.dependency, (try registry.of(owned, input)).class);
            try std.testing.expectEqual(@as(usize, 36), (try registry.registered(owned)).len);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Fixture.run, .{});
}
