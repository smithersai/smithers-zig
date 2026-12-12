//! Pure recipient routing and monotonic acknowledgements for per-person notices.
const std = @import("std");

const Allocator = std.mem.Allocator;
pub const Level = enum { all, attention, muted };
pub const default_level: Level = .attention;
pub const RunState = enum { working, waiting, needs_you, failed, done };
pub const Watcher = struct { principal: []const u8, level: Level = default_level };
pub const Delivery = struct { recipient: []const u8, mine: bool, state: RunState, quiet: bool };

pub const ReadAccess = struct {
    context: ?*anyopaque,
    allows: *const fn (?*anyopaque, []const u8) bool,
};

pub const RunFact = struct {
    launcher: ?[]const u8 = null,
    state: RunState,
    watchers: []const Watcher,
    may_read: ?ReadAccess = null,
};

/// The caller owns the slice. Principal names borrow the input fact.
pub fn route(allocator: Allocator, fact: RunFact) Allocator.Error![]Delivery {
    var deliveries: std.ArrayList(Delivery) = .empty;
    defer deliveries.deinit(allocator);
    const launcher = fact.launcher;
    if (launcher) |principal| {
        if (mayRead(fact.may_read, principal))
            try deliveries.append(allocator, .{ .recipient = principal, .mine = true, .state = fact.state, .quiet = false });
    }
    const state = if (fact.state == .needs_you) .waiting else fact.state;
    var iterator: Audience = .{ .watchers = fact.watchers, .exclude = launcher, .access = fact.may_read };
    defer iterator.seen.deinit(allocator);
    while (try iterator.next(allocator)) |watcher|
        try deliveries.append(allocator, .{ .recipient = watcher.principal, .mine = false, .state = state, .quiet = watcher.level == .attention });
    return deliveries.toOwnedSlice(allocator);
}

/// The caller owns the slice. Principal names borrow watchers.
pub fn audience(allocator: Allocator, watchers: []const Watcher, access: ?ReadAccess) Allocator.Error![][]const u8 {
    var principals: std.ArrayList([]const u8) = .empty;
    defer principals.deinit(allocator);
    var iterator: Audience = .{ .watchers = watchers, .access = access };
    defer iterator.seen.deinit(allocator);
    while (try iterator.next(allocator)) |watcher| try principals.append(allocator, watcher.principal);
    return principals.toOwnedSlice(allocator);
}

const Audience = struct {
    watchers: []const Watcher,
    exclude: ?[]const u8 = null,
    access: ?ReadAccess,
    seen: std.StringHashMapUnmanaged(void) = .{},
    cursor: usize = 0,

    fn next(iter: *Audience, allocator: Allocator) Allocator.Error!?Watcher {
        while (iter.cursor < iter.watchers.len) {
            const watcher = iter.watchers[iter.cursor];
            iter.cursor += 1;
            if (iter.exclude) |principal| {
                if (std.mem.eql(u8, principal, watcher.principal)) continue;
            }
            if ((try iter.seen.getOrPut(allocator, watcher.principal)).found_existing) continue;
            if (watcher.level == .muted or !mayRead(iter.access, watcher.principal)) continue;
            return watcher;
        }
        return null;
    }
};

fn mayRead(access: ?ReadAccess, principal: []const u8) bool {
    const port = access orelse return true;
    return port.allows(port.context, principal);
}

pub fn raises(before: ?RunState, after: RunState) bool {
    return before == null or (before != after and (after == .needs_you or after == .failed or after == .done));
}

pub const Act = enum { read, dismiss, hide };
pub const Version = u53;
pub const Versions = struct {
    version: Version,
    read_version: Version = 0,
    dismissed_version: Version = 0,
    hidden_version: Version = 0,

    pub fn isOpen(notice: Versions) bool {
        return notice.dismissed_version < notice.version;
    }

    pub fn isUnread(notice: Versions) bool {
        return notice.read_version < notice.version;
    }

    pub fn isHidden(notice: Versions) bool {
        return notice.hidden_version >= notice.version;
    }
};

/// Accepts a Versions value or a host row with the same fields.
pub fn ack(notice: anytype, act: Act, seen: f64) @TypeOf(notice) {
    const max: f64 = @floatFromInt(std.math.maxInt(Version));
    if (!std.math.isFinite(seen) or seen <= 0 or seen > max or seen != @trunc(seen)) return notice;
    const next = @min(notice.version, @as(Version, @intFromFloat(seen)));
    var updated = notice;
    switch (act) {
        .read => updated.read_version = @max(notice.read_version, next),
        .dismiss => updated.dismissed_version = @max(notice.dismissed_version, next),
        .hide => updated.hidden_version = @max(notice.hidden_version, next),
    }
    return updated;
}

test "inbox audience keeps the most specific readable watch and gives the launcher their own wait" {
    const Fixture = struct {
        fn allowed(_: ?*anyopaque, principal: []const u8) bool {
            return !std.mem.eql(u8, principal, "alex");
        }
    };
    const access: ReadAccess = .{ .context = null, .allows = Fixture.allowed };
    const watchers: []const Watcher = &.{
        .{ .principal = "ana", .level = .muted }, .{ .principal = "ben", .level = .muted },
        .{ .principal = "cy" },                   .{ .principal = "ben", .level = .all },
        .{ .principal = "alex", .level = .all },  .{ .principal = "cy", .level = .all },
        .{ .principal = "dee", .level = .all },
    };
    const allocator = std.testing.allocator;
    const deliveries = try route(allocator, .{ .launcher = "ana", .state = .needs_you, .watchers = watchers, .may_read = access });
    defer allocator.free(deliveries);
    const expected = [_]Delivery{
        .{ .recipient = "ana", .mine = true, .state = .needs_you, .quiet = false },
        .{ .recipient = "cy", .mine = false, .state = .waiting, .quiet = true },
        .{ .recipient = "dee", .mine = false, .state = .waiting, .quiet = false },
    };
    try std.testing.expectEqual(expected.len, deliveries.len);
    for (expected, deliveries) |want, got| {
        try std.testing.expectEqualStrings(want.recipient, got.recipient);
        try std.testing.expectEqual(want.mine, got.mine);
        try std.testing.expectEqual(want.state, got.state);
        try std.testing.expectEqual(want.quiet, got.quiet);
    }
    const listeners = try audience(allocator, watchers, access);
    defer allocator.free(listeners);
    try std.testing.expectEqual(@as(usize, 2), listeners.len);
    try std.testing.expectEqualStrings("cy", listeners[0]);
    try std.testing.expectEqualStrings("dee", listeners[1]);
}

test "inbox acknowledgements commute, advance one field and leave a newer notice open" {
    const row: Versions = .{ .version = 3, .read_version = 1 };
    for ([_]f64{ 0.5, -2, 9_007_199_254_740_992, std.math.inf(f64), std.math.nan(f64) }) |invalid|
        try std.testing.expectEqual(row, ack(row, .dismiss, invalid));
    const first = ack(ack(row, .dismiss, 2), .hide, 9);
    const second = ack(ack(row, .hide, 9), .dismiss, 2);
    try std.testing.expectEqual(first, second);
    try std.testing.expectEqual(first, ack(first, .dismiss, 2));
    try std.testing.expect(first.isOpen());
    try std.testing.expect(first.isUnread());
    try std.testing.expect(first.isHidden());
    try std.testing.expect(!ack(first, .dismiss, 3).isOpen());
    try std.testing.expect(raises(null, .working));
    try std.testing.expect(raises(.waiting, .needs_you));
    try std.testing.expect(!raises(.needs_you, .working));
    try std.testing.expect(!raises(.failed, .failed));
}
