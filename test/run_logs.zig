const std = @import("std");
const smithers = @import("smithers");
const run_logs = @import("run_logs");
const control = smithers.control;
const journal = smithers.journal;

const run_id = "fixture";

/// Commits one last event at the moment a follower reads the run's status.
const Settling = struct {
    source: journal.Journal,
    checks: usize = 0,

    fn load(context: *const anyopaque, allocator: std.mem.Allocator, _: std.Io, _: []const u8) smithers.engine_store.StoreError!?smithers.engine_store.Snapshot {
        const settling: *Settling = @ptrCast(@alignCast(@constCast(context)));
        settling.checks += 1;
        _ = settling.source.emitDurableUnfenced(allocator, .{ .run_id = run_id, .source_id = "fixture", .event_type = "fixture.last", .payload = .null }) catch return error.StoreUnavailable;
        return null; // The follower treats a missing run record as settled.
    }

    fn commit(_: *const anyopaque, _: std.mem.Allocator, _: std.Io, _: []const u8, _: ?u64, _: []const u8) smithers.engine_store.StoreError!u64 {
        return error.StoreUnavailable;
    }

    fn now(_: ?*anyopaque, _: std.Io) i64 {
        return 0;
    }
};

fn find(_: *const anyopaque, _: std.mem.Allocator, _: std.Io, _: []const u8, _: ?control.protocol.Launcher) control.read.CatalogError!?control.read.Entry {
    return null;
}

fn scan(_: *const anyopaque, _: std.mem.Allocator, _: std.Io, _: control.read.Query) control.read.CatalogError!control.read.Page {
    return error.PersistenceFailed;
}

test "a follower delivers an event committed just before the run settled" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var memory = journal.MemoryStore.init(allocator);
    defer memory.deinit();
    const source: journal.Journal = .{ .io = io, .store = memory.store(), .redactor = .structural, .digest = .standard };
    _ = try source.emitDurableUnfenced(allocator, .{ .run_id = run_id, .source_id = "fixture", .event_type = "fixture.first", .payload = .null });

    var settling: Settling = .{ .source = source };
    const live: smithers.run_store.RunStore = .{
        .allocator = allocator,
        .io = io,
        .backend = .{ .context = &settling, .vtable = &.{ .load = Settling.load, .commit = Settling.commit } },
        .digest = .standard,
        .clock = .{ .context = null, .now_ms = Settling.now },
    };
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    var reader: run_logs.Reader = .{
        .allocator = allocator,
        .output = &output.writer,
        .service = .{ .source = source, .catalog = .{ .context = &memory, .find = find, .scan = scan } },
        .run_id = run_id,
        .cursor = null,
        .remaining = null,
        .flush = true,
    };
    try std.testing.expectEqual(run_logs.End.settled, try reader.follow(live));
    try std.testing.expectEqual(@as(usize, 1), settling.checks);

    var lines = std.mem.splitScalar(u8, std.mem.trimEnd(u8, output.written(), "\n"), '\n');
    for ([_][]const u8{ "fixture.first", "fixture.last" }) |kind| {
        const line = lines.next() orelse return error.MissingEvent;
        const event = try std.json.parseFromSlice(struct { kind: []const u8 }, allocator, line, .{ .ignore_unknown_fields = true });
        defer event.deinit();
        try std.testing.expectEqualStrings(kind, event.value.kind);
    }
    try std.testing.expectEqual(null, lines.next());
}

test "a limited read says whether events remain, and reports a look that failed" {
    const allocator = std.testing.allocator;
    var memory = journal.MemoryStore.init(allocator);
    defer memory.deinit();
    const source: journal.Journal = .{ .io = std.testing.io, .store = memory.store(), .redactor = .structural, .digest = .standard };
    for ([_][]const u8{ "fixture.first", "fixture.last" }) |kind|
        _ = try source.emitDurableUnfenced(allocator, .{ .run_id = run_id, .source_id = "fixture", .event_type = kind, .payload = .null });
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    var reader: run_logs.Reader = .{
        .allocator = allocator,
        .output = &output.writer,
        .service = .{ .source = source, .catalog = .{ .context = &memory, .find = find, .scan = scan } },
        .run_id = run_id,
        .cursor = null,
        .remaining = 1,
        .flush = false,
    };
    try std.testing.expectEqual(run_logs.End.limited, try reader.read(null));
    try std.testing.expectEqual(run_logs.End.limited, try reader.rest());

    reader.remaining = 1;
    try std.testing.expectEqual(run_logs.End.limited, try reader.read(null));
    try std.testing.expectEqual(run_logs.End.settled, try reader.rest());

    // A cursor that Watch refuses stands in for any failure to look.
    const written = output.written().len;
    reader.cursor = .{ .sequence = journal.max_sequence + 1 };
    try std.testing.expectEqual(run_logs.End.failed, try reader.rest());
    try std.testing.expect(std.mem.indexOf(u8, output.written()[written..], "\"_tag\"") != null);
}
