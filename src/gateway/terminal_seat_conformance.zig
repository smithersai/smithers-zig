const std = @import("std");
const policy = @import("terminal_seat_policy.zig");
const registry = @import("terminal_registry.zig");
const upgrade = @import("terminal_upgrade.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;
const owner_token: [64]u8 = @splat('a');
const viewer_token: [64]u8 = @splat('b');
const other_token: [64]u8 = @splat('d');
const invalid_token: [64]u8 = @splat('A');
const configuration: policy.Configuration = .{
    .binding = .{
        .terminal_id = "93fb25d8-da5a-47f1-b212-2fd245a27d5a".*,
        .namespace = .{ .branch = "262ee3a0-2d21-4c25-9ca5-aa356a738d0f".* },
        .owner = @splat(9),
        .machine_generation = 11,
        .incarnation = @splat(4),
        .child = .{ .pid = 9999, .birth = @splat(6) },
    },
    .owner = .{ .token = &owner_token, .principal = @splat(9), .session = @splat(8) },
    .viewer = .{ .token = &viewer_token, .principal = @splat(19), .session = @splat(18) },
    .expires_at_ms = 5000,
};

fn now(context: ?*anyopaque, _: std.Io) u64 {
    const clock: *const u64 = @ptrCast(@alignCast(context.?));
    return clock.*;
}

test "terminal seat binds bearer credentials and branch role to the complete seat identity" {
    var time: u64 = 2000;
    const clock: registry.Clock = .{ .context = &time, .now = now };
    var config = configuration;
    config.binding.namespace.run = try .init("test-run");
    var seat = try policy.Policy.init(io, clock, .standard, config);
    defer seat.deinit();
    const service = seat.service();
    var credentials: upgrade.Credentials = .{ .terminal_id = config.binding.terminal_id, .authorization = "Bearer " ++ owner_token, .cookie = null };
    const owner = (try service.authenticate(service.context, allocator, io, credentials, 3000)).?;
    const admitted = (try service.check(service.context, io, owner, config.binding, 3000)).allowed;
    try std.testing.expectEqual(.owner, admitted.access);
    try std.testing.expectEqualDeep(config.binding, admitted.binding);
    try std.testing.expectEqualDeep(config.binding.namespace.run, owner.run);
    try std.testing.expectEqual(@as(u64, 5000), admitted.session_expires_ms);

    credentials.authorization = "Bearer " ++ viewer_token;
    const viewer = (try service.authenticate(service.context, allocator, io, credentials, 3000)).?;
    try std.testing.expectEqual(.read, (try service.check(service.context, io, viewer, config.binding, 3000)).allowed.access);
    credentials.cookie = "session=unrelated";
    try std.testing.expectEqual(null, try service.authenticate(service.context, allocator, io, credentials, 3000));
    credentials.cookie = null;
    credentials.terminal_id = "70d894aa-f608-4f5a-9d0f-fbc646e8c996".*;
    try std.testing.expectEqual(null, try service.authenticate(service.context, allocator, io, credentials, 3000));
    credentials.terminal_id = config.binding.terminal_id;
    credentials.authorization = "Bearer " ++ other_token;
    try std.testing.expectEqual(null, try service.authenticate(service.context, allocator, io, credentials, 3000));

    var changed = config.binding;
    changed.namespace.branch = "70d894aa-f608-4f5a-9d0f-fbc646e8c996".*;
    try std.testing.expectEqual(.revoked, try service.check(service.context, io, owner, changed, 3000));
    changed = config.binding;
    changed.namespace.run = null;
    try std.testing.expectEqual(.revoked, try service.check(service.context, io, owner, changed, 3000));
    changed = config.binding;
    changed.machine_generation += 1;
    try std.testing.expectEqual(.revoked, try service.check(service.context, io, owner, changed, 3000));
    changed = config.binding;
    changed.child.birth = @splat(72);
    try std.testing.expectEqual(.revoked, try service.check(service.context, io, owner, changed, 3000));
    changed = config.binding;
    changed.incarnation = @splat(71);
    try std.testing.expectEqual(.revoked, try service.check(service.context, io, owner, changed, 3000));
    time = config.expires_at_ms;
    credentials.authorization = "Bearer " ++ owner_token;
    try std.testing.expectEqual(null, try service.authenticate(service.context, allocator, io, credentials, 7000));
    try std.testing.expectEqual(.expired, try service.check(service.context, io, owner, config.binding, 7000));
}

test "terminal seat refuses duplicate and malformed credential grants" {
    var time: u64 = 2000;
    const clock: registry.Clock = .{ .context = &time, .now = now };
    var config = configuration;
    config.viewer.?.token = &owner_token;
    try std.testing.expectError(error.InvalidSeatCredential, policy.Policy.init(io, clock, .standard, config));
    config = configuration;
    config.viewer.?.session = config.owner.session;
    try std.testing.expectError(error.InvalidSeatCredential, policy.Policy.init(io, clock, .standard, config));
    config = configuration;
    config.owner.token = &invalid_token;
    try std.testing.expectError(error.InvalidSeatCredential, policy.Policy.init(io, clock, .standard, config));
    config = configuration;
    config.owner.principal = @splat(200);
    try std.testing.expectError(error.InvalidSeatCredential, policy.Policy.init(io, clock, .standard, config));
}
