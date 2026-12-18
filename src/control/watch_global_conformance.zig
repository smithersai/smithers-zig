const std = @import("std");
const journal = @import("../journal.zig");
const watch = @import("watch.zig");
const read = @import("read.zig");
const protocol = @import("protocol.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;
const access: protocol.Access = .{ .principal = .{ .actor = .{ .id = "user-a", .kind = "user" }, .stamped_at = 0 } };
const Fixture = struct {
    live_run: bool = false,
    scan_delay_ms: u16 = 0,
    rows: [3]read.Entry = .{
        .{ .key = .{ .source = 1, .sequence = 0, .createdAt = 10, .runId = "one" }, .launched_by = .{ .id = "user-a", .kind = "user" } },
        .{ .key = .{ .source = 1, .sequence = 0, .createdAt = 11, .runId = "other" }, .launched_by = .{ .id = "user-a", .kind = "service" } },
        .{ .key = .{ .source = 1, .sequence = 0, .createdAt = 12, .runId = "two" }, .launched_by = .{ .id = "user-a", .kind = "user" } },
    },

    fn catalog(fixture: *const Fixture) read.Catalog {
        return .{ .context = fixture, .find = find, .scan = scan };
    }

    fn find(context: *const anyopaque, _: std.mem.Allocator, _: std.Io, id: []const u8, _: ?protocol.Launcher) read.CatalogError!?read.Entry {
        const fixture: *const Fixture = @ptrCast(@alignCast(context));
        for (fixture.rows) |row| if (std.mem.eql(u8, id, row.key.runId)) return row;
        return null;
    }

    fn scan(context: *const anyopaque, _: std.mem.Allocator, caller_io: std.Io, query: read.Query) read.CatalogError!read.Page {
        const fixture: *const Fixture = @ptrCast(@alignCast(context));
        if (fixture.scan_delay_ms != 0) {
            try std.Io.sleep(caller_io, .fromMilliseconds(fixture.scan_delay_ms), .awake);
        }
        const end: usize = if (fixture.live_run) 3 else 2;
        if (query.order == .newest) return .{ .entries = fixture.rows[end - 1 .. end], .has_more = end > 1 };
        for (fixture.rows[0..end], 0..) |*row, at| {
            if (query.after) |key| if (key.compare(row.key, .oldest) != .lt) continue;
            return .{ .entries = @as(*const [1]read.Entry, @ptrCast(row)), .has_more = at + 1 < end };
        }
        return .{ .entries = &.{}, .has_more = false };
    }

    fn plans(_: *const anyopaque, _: std.mem.Allocator, _: std.Io, query: watch.PlanQuery) read.CatalogError!watch.PlanPage {
        return .{
            .ids = if (query.after == null) &.{"fixture-plan"} else &.{},
            .has_more = false,
            .through = query.through orelse "fixture-plan",
        };
    }
};

test "global control watch pages durable plans and runs with authority checked before journal reads" {
    var memory = journal.MemoryStore.init(allocator);
    defer memory.deinit();
    var fixture: Fixture = .{ .live_run = true };
    const source: journal.Journal = .{ .io = io, .store = memory.store(), .redactor = .structural, .digest = .standard };
    for ([_][]const u8{ "plan:fixture-plan", "one", "other", "two" }) |partition| {
        _ = try source.emitDurableUnfenced(allocator, .{ .run_id = partition, .source_id = "fixture", .event_type = "event", .payload = .null });
    }
    const service: watch.Service = .{ .source = source, .catalog = fixture.catalog(), .plans = .{ .context = &fixture, .page = Fixture.plans }, .page_size = 1 };
    var operator = access;
    operator.sees_all_runs = true;
    var full = (try service.open(allocator, operator, .{ .follow = false })).stream;
    defer full.deinit();
    for ([_][]const u8{ "plan:fixture-plan", "one", "other", "two" }) |partition|
        try std.testing.expectEqualStrings(partition, (try expectEvent(&full, .none, partition)).runId);
    try std.testing.expectEqual(.done, try full.next(.none));

    var scoped = (try service.open(allocator, access, .{ .follow = false })).stream;
    defer scoped.deinit();
    try std.testing.expectEqualStrings("one", (try expectEvent(&scoped, .none, "one")).runId);
    try std.testing.expectEqualStrings("two", (try expectEvent(&scoped, .none, "two")).runId);
    try std.testing.expectEqual(.done, try scoped.next(.none));
}

fn expectEvent(stream: *watch.Stream, timeout: std.Io.Timeout, expected: []const u8) !watch.Event {
    const step = try stream.next(timeout);
    if (step == .event) return step.event;
    std.log.err("global Watch expected {s} and received {t}", .{ expected, step });
    return error.ExpectedWatchEvent;
}

test "global control watch follows appended rows and new partitions without replaying a delivered row" {
    var memory = journal.MemoryStore.init(allocator);
    defer memory.deinit();
    var fixture: Fixture = .{};
    const source: journal.Journal = .{ .io = io, .store = memory.store(), .redactor = .structural, .digest = .standard };
    const service: watch.Service = .{ .source = source, .catalog = fixture.catalog(), .page_size = 1, .global_interval_ms = 2 };
    var stream = (try service.open(allocator, access, .{})).stream;
    defer stream.deinit();
    const delivery: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } };
    const idle: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(20), .clock = .awake } };
    _ = try source.emitDurableUnfenced(allocator, .{ .run_id = "one", .source_id = "fixture", .event_type = "first", .payload = .null });
    try std.testing.expectEqualStrings("first", (try expectEvent(&stream, delivery, "first event")).kind);
    try std.testing.expectEqual(.timeout, try stream.next(idle));
    _ = try source.emitDurableUnfenced(allocator, .{ .run_id = "one", .source_id = "fixture", .event_type = "second", .payload = .null });
    _ = try source.emitDurableUnfenced(allocator, .{ .run_id = "two", .source_id = "fixture", .event_type = "new-run", .payload = .null });
    fixture.live_run = true;
    fixture.scan_delay_ms = 30;
    const next = try expectEvent(&stream, delivery, "appended event");
    try std.testing.expectEqualStrings("second", next.kind);
    try std.testing.expectEqualStrings("two", (try expectEvent(&stream, delivery, "new partition")).runId);
    fixture.scan_delay_ms = 0;
    try std.testing.expectEqual(.timeout, try stream.next(idle));
}
