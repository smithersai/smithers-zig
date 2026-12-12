const std = @import("std");
const debt = @import("plan_selection_debt.zig");
const journal = @import("../journal/model.zig");
const plan = @import("../plan.zig");
const scheduler = @import("plan_scheduler.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;
const deferred = "flows.engine.selection-deferred";
const settled = "flows.engine.node-settled";
const edge = "{\"scope\":\"docs/**\",\"affects\":\"lint\",\"confidence\":0.05,\"validFromMs\":1,\"evidence\":[\"source\"]}";
const opening = "{\"planId\":\"plan\",\"likelihood\":0.05,\"edge\":" ++ edge ++ ",";

fn event(run_id: []const u8, seq: u64, kind: []const u8, payload: []const u8) journal.Entry {
    return .{
        .run_id = run_id,
        .seq = seq,
        .event_id = "fixture",
        .source_id = "synthetic-source",
        .source_seq = seq,
        .emitted_at_ms = 12,
        .event_type = kind,
        .payload_json = payload,
        .meta_json = "{}",
    };
}

const first = [_]journal.Entry{
    event("owing", 0, settled, "{\"planKey\":\"old-key\",\"outcome\":\"built\"}"),
    event("owing", 1, deferred, opening ++ "\"nodeId\":\"first\",\"planKey\":\"old-key\"}"),
    event("owing", 4, deferred, opening ++ "\"nodeId\":\"second\",\"planKey\":\"key-two\"}"),
    event("owing", 6, deferred, opening ++ "\"nodeId\":\"third\",\"planKey\":\"key-three\"}"),
    event("owing", 8, deferred, opening ++ "\"nodeId\":\"updated first\",\"planKey\":\"old-key\"}"),
    event("owing", 9, settled, "{\"planKey\":\"key-two\",\"outcome\":\"clean\",\"nodeId\":\"different display name\"}"),
};
const second = [_]journal.Entry{
    event("owing", 11, deferred, opening ++ "\"nodeId\":\"reopened\",\"planKey\":\"key-two\",\"likelihood\":-7.5,\"legacy\":true}"),
    event("owing", 12, settled, "{\"planKey\":\"key-two\",\"outcome\":\"skipped\"}"),
    event("owing", 13, settled, "{\"planKey\":\"key-three\",\"outcome\":\"deferred\"}"),
    event("owing", 14, settled, "{\"planKey\":\"old-key\",\"outcome\":3}"),
    event("owing", 15, deferred, opening ++ "\"nodeId\":\"bad likelihood\",\"planKey\":\"ignored\",\"likelihood\":\"0.1\"}"),
    event("owing", 16, deferred, "{}"),
    event("owing", 17, settled, "{}"),
    event("owing", 18, deferred, opening ++ "\"nodeId\":\"wide numeric history\",\"planKey\":\"key-three\",\"likelihood\":1000000000000000000000}"),
};
const repayer = [_]journal.Entry{
    event("repay", 4, deferred, opening ++ "\"nodeId\":\"foreign debt\",\"planKey\":\"foreign-only\"}"),
    event("repay", 5, settled, "{\"planKey\":\"old-key\",\"outcome\":\"failed\"}"),
    event("repay", 6, settled, "{\"planKey\":\"key-three\",\"outcome\":\"skipped\"}"),
    event("repay", 7, settled, "{\"planKey\":\"key-two\",\"outcome\":\"built\"}"),
};

const Pages = struct {
    calls: usize = 0,

    fn read(context: ?*const anyopaque, memory: std.mem.Allocator, _: std.Io, options: journal.EntriesOptions) debt.Error!journal.EntriesPage {
        const pages: *Pages = @ptrCast(@alignCast(@constCast(context orelse return error.ReadFailed)));
        pages.calls += 1;
        if (options.limit != debt.page_size or options.order != .asc or options.event_types != null) return error.ReadFailed;
        if (std.mem.eql(u8, options.run_id, "owing")) {
            if (options.after == null) return .{ .arena = .init(memory), .entries = &first, .has_more = true };
            if (options.after != 9) return error.ReadFailed;
            return .{ .arena = .init(memory), .entries = &second, .has_more = false };
        }
        if (std.mem.eql(u8, options.run_id, "repay") and options.after == null)
            return .{ .arena = .init(memory), .entries = &repayer, .has_more = false };
        if (std.mem.eql(u8, options.run_id, "compacted")) return error.Compacted;
        return error.InvalidEvent;
    }

    fn reader(pages: *Pages) debt.Reader {
        return .{ .context = pages, .entries = read };
    }
};

test "selection debt matches stored keys, historical numbers, and ordered Map reopening" {
    var pages: Pages = .{};
    var base = try debt.debt(allocator, io, pages.reader(), "owing", .{});
    defer base.deinit();
    try std.testing.expectEqual(@as(usize, 2), pages.calls);
    try std.testing.expectEqual(@as(usize, 3), base.entries.len);
    try std.testing.expectEqualStrings("updated first", base.entries[0].node_id);
    try std.testing.expectEqual(@as(u64, 8), base.entries[0].seq);
    try std.testing.expectEqualStrings("key-three", base.entries[1].plan_key);
    try std.testing.expectEqual(@as(f64, 1e21), base.entries[1].likelihood);
    try std.testing.expectEqualStrings("reopened", base.entries[2].node_id);
    try std.testing.expectEqual(@as(f64, -7.5), base.entries[2].likelihood);
    try std.testing.expectEqualStrings("source", base.entries[2].edge.evidence[0]);
    var paid = try debt.debt(allocator, io, pages.reader(), "owing", .{ .repaid_by = &.{"repay"} });
    defer paid.deinit();
    try std.testing.expectEqual(@as(usize, 5), pages.calls);
    try std.testing.expectEqual(@as(usize, 1), paid.entries.len);
    try std.testing.expectEqualStrings("key-three", paid.entries[0].plan_key);
    try std.testing.expectError(error.Compacted, debt.debt(allocator, io, pages.reader(), "owing", .{ .repaid_by = &.{"compacted"} }));
}

test "selection debt rejects a foreign page and a nonadvancing cursor" {
    const Bad = struct {
        fn stalled(_: ?*const anyopaque, memory: std.mem.Allocator, _: std.Io, _: journal.EntriesOptions) debt.Error!journal.EntriesPage {
            return .{ .arena = .init(memory), .entries = &.{}, .has_more = true };
        }

        fn foreign(_: ?*const anyopaque, memory: std.mem.Allocator, _: std.Io, _: journal.EntriesOptions) debt.Error!journal.EntriesPage {
            return .{ .arena = .init(memory), .entries = &repayer, .has_more = false };
        }

        fn repeated(_: ?*const anyopaque, memory: std.mem.Allocator, _: std.Io, _: journal.EntriesOptions) debt.Error!journal.EntriesPage {
            return .{ .arena = .init(memory), .entries = &first, .has_more = true };
        }
    };
    try std.testing.expectError(error.ReadFailed, debt.debt(allocator, io, .{ .context = null, .entries = Bad.stalled }, "owing", .{}));
    try std.testing.expectError(error.DecodeFailed, debt.debt(allocator, io, .{ .context = null, .entries = Bad.foreign }, "owing", .{}));
    try std.testing.expectError(error.DecodeFailed, debt.debt(allocator, io, .{ .context = null, .entries = Bad.repeated }, "owing", .{}));
}

test "selection debt recertification conditionally starts one full run and propagates scheduler failure" {
    const Runner = struct {
        calls: usize = 0,

        fn run(context: ?*const anyopaque, _: std.mem.Allocator, _: std.Io, compiled: plan.Plan, options: scheduler.Options) scheduler.Error!scheduler.Report {
            const runner: *@This() = @ptrCast(@alignCast(@constCast(context orelse return error.DispatchFailed)));
            if (!options.selection.full or !std.mem.eql(u8, compiled.plan_id, "fixture-plan") or !std.mem.eql(u8, options.run_id, "attempt"))
                return error.InvalidPlan;
            if (options.steps != 2 or options.selection.changed.len != 1 or options.selection.policy.defer_below != 0.4)
                return error.InvalidPlan;
            runner.calls += 1;
            return error.DispatchFailed;
        }

        fn service(runner: *@This()) debt.Runner {
            return .{ .context = runner, .run = run };
        }
    };
    var compiled = try plan.compile(allocator, .standard, .{ .plan_id = "fixture-plan", .flow = "Flow", .nodes = &.{} });
    defer compiled.deinit();
    var input: debt.Recertification = .{
        .compiled = compiled,
        .deferring_run_id = "owing",
        .options = .{
            .run_id = "owing",
            .source_id = "test",
            .owner = .{ .host_id = "fixture", .pid = 1, .nonce = "owner" },
            .steps = 2,
            .selection = .{ .changed = &.{"docs/a.md"}, .policy = .{ .defer_below = 0.4 } },
        },
    };
    var pages: Pages = .{};
    var runner: Runner = .{};
    try std.testing.expectError(error.InvalidRecertification, debt.recertify(allocator, io, pages.reader(), runner.service(), input));
    try std.testing.expectEqual(@as(usize, 0), runner.calls);
    input.options.run_id = "attempt";
    try std.testing.expectError(error.DispatchFailed, debt.recertify(allocator, io, pages.reader(), runner.service(), input));
    try std.testing.expectEqual(@as(usize, 1), runner.calls);
    try std.testing.expectEqual(@as(usize, 0), pages.calls);
    try std.testing.expect(!input.options.selection.full);
}
