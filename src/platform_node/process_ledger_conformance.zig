const std = @import("std");
const journal = @import("../journal.zig");
const ledger = @import("process_ledger.zig");
const recovery = @import("process_recovery.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;
const Allocator = std.mem.Allocator;
const Io = std.Io;

fn fixtureLog(memory: *journal.MemoryStore) journal.Journal {
    return .{ .io = io, .store = memory.store(), .redactor = .structural, .digest = .standard };
}

fn record(options: ledger.Options, pid: u31, birth: ?ledger.Birth) ledger.Record {
    return .{
        .pid = pid,
        .owner_pid = options.owner_pid,
        .host_id = options.host_id,
        .command_digest = "/usr/bin/fixture",
        .started_at_ms = 1_800_000_000_001,
        .incarnation = options.incarnation,
        .birth = birth,
    };
}

test "direct child ledger folds only exact ownerless records across PID reuse and foreign producers" {
    var memory: journal.MemoryStore = .init(allocator);
    defer memory.deinit();
    const log = fixtureLog(&memory);
    const prior: ledger.Ledger = .{ .journal = log, .options = .{ .host_id = "fixture", .owner_pid = 1, .incarnation = "old" } };
    const current: ledger.Ledger = .{ .journal = log, .options = .{ .host_id = "fixture", .owner_pid = 1, .incarnation = "new" } };
    const retired = record(prior.options, 500, @splat(1));
    const active = record(prior.options, 500, @splat(2));
    try prior.append(allocator, io, retired, .spawned);
    try prior.append(allocator, io, active, .spawned);
    try prior.append(allocator, io, retired, .exited);
    try prior.append(allocator, io, retired, .spawned);
    try current.append(allocator, io, record(current.options, 600, @splat(3)), .spawned);
    try std.testing.expectError(error.InvalidProcessRecord, current.append(allocator, io, active, .exited));

    var page = try log.entries(allocator, .{ .run_id = "flows.host:fixture", .limit = 16 });
    defer page.deinit();
    const bytes = page.entries[1].payload_json;
    try std.testing.expectEqualStrings(
        "{\"commandDigest\":\"/usr/bin/fixture\",\"directChildBirth\":\"02020202020202020202020202020202\",\"hostId\":\"fixture\",\"incarnation\":\"old\",\"ownerPid\":1,\"pgid\":null,\"pid\":500,\"startedAtMs\":1800000000001}",
        bytes,
    );
    const payload = try std.json.parseFromSlice(std.json.Value, allocator, bytes, .{});
    defer payload.deinit();
    _ = try log.emitDurableUnfenced(allocator, .{
        .run_id = "flows.host:fixture",
        .source_id = "foreign-producer",
        .event_type = "flows.host.process-exited.v1",
        .payload = payload.value,
    });
    _ = try log.emitDurableUnfenced(allocator, .{
        .run_id = "flows.host:fixture",
        .source_id = "@smthrs/kernel/ProcessLedger",
        .event_type = "flows.host.process-spawned.v1",
        .payload = .null,
    });
    var inherited = try current.orphans(allocator, io);
    defer inherited.deinit();
    try std.testing.expectEqual(1, inherited.malformed);
    try std.testing.expectEqual(1, inherited.items.len);
    try std.testing.expectEqualDeep(active, inherited.items[0]);
}

test "direct child recovery uses owned handles and retains unverified, live-owner and failed cleanup records" {
    const Probe = struct {
        owners: usize = 0,
        observed: usize = 0,
        attempts: usize = 0,
        closed: usize = 0,
        selected: u31 = 0,
        already_reaped: bool = false,

        fn owner(context: ?*anyopaque, _: Io, row: ledger.Record) Io.Cancelable!recovery.Liveness {
            const probe: *@This() = @ptrCast(@alignCast(context.?));
            probe.owners += 1;
            return if (row.pid == 403) .alive else .dead;
        }

        fn observe(context: ?*anyopaque, _: Allocator, _: Io, row: ledger.Record) Io.Cancelable!recovery.Observation {
            const probe: *@This() = @ptrCast(@alignCast(context.?));
            probe.observed += 1;
            probe.selected = row.pid;
            return switch (row.pid) {
                400 => if (probe.already_reaped) .gone else .{ .owned = .{ .context = probe, .reap = reap, .close = close } },
                404 => .{ .owned = .{ .context = probe, .reap = reap, .close = close } },
                401 => .mismatch,
                402 => .unavailable,
                405 => .gone,
                else => .unavailable,
            };
        }

        fn reap(context: *anyopaque, _: Io) error{CleanupFailed}!recovery.Cleanup {
            const probe: *@This() = @ptrCast(@alignCast(context));
            probe.attempts += 1;
            if (probe.selected != 400) return error.CleanupFailed;
            probe.already_reaped = true;
            return .reaped;
        }

        fn close(context: *anyopaque, _: Io) void {
            const probe: *@This() = @ptrCast(@alignCast(context));
            probe.closed += 1;
        }

        fn refuseReaped(context: *anyopaque, run_io: Io, event: journal.PreparedAppend, fence: journal.Fence, hash: journal.Fingerprint) journal.JournalError!journal.DurableReceipt {
            if (std.mem.eql(u8, event.event_type, ledger.reaped_event_type)) return error.SinkFailed;
            const memory: *journal.MemoryStore = @ptrCast(@alignCast(context));
            const store = memory.store();
            return store.vtable.append(context, run_io, event, fence, hash);
        }
    };
    var memory: journal.MemoryStore = .init(allocator);
    defer memory.deinit();
    const log = fixtureLog(&memory);
    const prior: ledger.Ledger = .{ .journal = log, .options = .{ .host_id = "fixture", .owner_pid = 1, .incarnation = "old" } };
    const sibling: ledger.Ledger = .{ .journal = log, .options = .{ .host_id = "fixture", .owner_pid = 2, .incarnation = "sibling" } };
    const current: ledger.Ledger = .{ .journal = log, .options = .{ .host_id = "fixture", .owner_pid = 1, .incarnation = "new" } };
    for (400..406) |pid| {
        const source = if (pid == 403) sibling else prior;
        try source.append(allocator, io, record(source.options, @intCast(pid), @splat(3)), .spawned);
    }
    var legacy = record(prior.options, 406, null);
    legacy.pgid = 406;
    try prior.append(allocator, io, legacy, .spawned);

    var probe: Probe = .{};
    const port: recovery.Port = .{ .context = &probe, .owner = Probe.owner, .observe = Probe.observe };
    var faulty = current;
    var fault = log.store.vtable.*;
    fault.append = Probe.refuseReaped;
    faulty.journal.store.vtable = &fault;
    var report = try recovery.recover(faulty, allocator, io, port);
    defer report.deinit();
    try std.testing.expectEqual(1, probe.owners);
    try std.testing.expectEqual(5, probe.observed);
    try std.testing.expectEqual(2, probe.attempts);
    try std.testing.expectEqual(2, probe.closed);
    try std.testing.expect(report.decisions[0].outcome == .reaped);
    try std.testing.expectEqual(.@"identity-mismatch", report.decisions[1].outcome.refused);
    try std.testing.expectEqual(.@"identity-unverified", report.decisions[2].outcome.refused);
    try std.testing.expectEqual(.@"owner-alive", report.decisions[3].outcome.refused);
    try std.testing.expectEqual(.@"kill-failed", report.decisions[4].outcome.refused);
    try std.testing.expectEqual(.@"process-gone", report.decisions[5].outcome.refused);
    try std.testing.expectEqual(.@"identity-unverified", report.decisions[6].outcome.refused);
    try std.testing.expectEqual(error.SinkFailed, report.decisions[0].receipt_error.?);
    for (report.decisions[1..]) |decision| try std.testing.expectEqual(null, decision.receipt_error);
    var retry = try recovery.recover(current, allocator, io, port);
    defer retry.deinit();
    try std.testing.expectEqual(400, retry.decisions[0].record.pid);
    try std.testing.expectEqual(.@"process-gone", retry.decisions[0].outcome.refused);
    try std.testing.expectEqual(null, retry.decisions[0].receipt_error);
    try std.testing.expectEqual(3, probe.attempts);
    var pending = try current.orphans(allocator, io);
    defer pending.deinit();
    try std.testing.expectEqual(4, pending.items.len);
    try std.testing.expectEqual(402, pending.items[0].pid);
    try std.testing.expectEqual(406, pending.items[3].pid);
}

test "direct child replay refuses a stalled cursor or unreadable interval before effects" {
    const Fault = struct {
        fn stalled(_: *anyopaque, _: Io, gpa: Allocator, _: journal.EntriesOptions, _: ?*journal.ErrorDetail) journal.JournalError!journal.EntriesPage {
            return .{ .arena = .init(gpa), .entries = &.{}, .has_more = true };
        }
        fn unreadable(_: *anyopaque, _: Io, _: Allocator, _: journal.EntriesOptions, _: ?*journal.ErrorDetail) journal.JournalError!journal.EntriesPage {
            return error.ReadFailed;
        }
    };
    var memory: journal.MemoryStore = .init(allocator);
    defer memory.deinit();
    const log = fixtureLog(&memory);
    const prior: ledger.Ledger = .{ .journal = log, .options = .{ .host_id = "fixture", .owner_pid = 1, .incarnation = "old" } };
    try prior.append(allocator, io, record(prior.options, 5, @splat(2)), .spawned);
    var current: ledger.Ledger = .{ .journal = log, .options = .{ .host_id = "fixture", .owner_pid = 1, .incarnation = "new" } };
    var fault = current.journal.store.vtable.*;
    fault.entries = Fault.stalled;
    current.journal.store.vtable = &fault;
    try std.testing.expectError(error.CursorStalled, current.orphans(allocator, io));
    fault.entries = Fault.unreadable;
    try std.testing.expectError(error.JournalUnreadable, current.orphans(allocator, io));
}
