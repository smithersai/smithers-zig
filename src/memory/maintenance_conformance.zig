//! Physical SQL maintenance parity over tied timestamps and scoped history.
const std = @import("std");
const db = @import("../database.zig");
const memory = @import("../memory.zig");

pub fn verify(writer: *db.DurableWriter) !void {
    const Fixture = struct {
        fn now(_: ?*const anyopaque, _: std.Io) std.Io.Cancelable!i64 {
            return 900;
        }

        fn authority(_: ?*const anyopaque, _: std.Io, _: memory.Namespace, _: @import("../capability.zig").Capability) memory.namespace.Authority.HostError!bool {
            return true;
        }

        fn admin(_: ?*anyopaque, _: std.Io, _: memory.facts.Administration.Operation) (std.mem.Allocator.Error || std.Io.Cancelable || error{AuthorityUnavailable})!bool {
            return true;
        }
    };
    const allocator = writer.allocator;
    const store = memory.MemoryStore.init(.{
        .writer = writer,
        .clock = .{ .context = null, .now_ms = Fixture.now },
        .authority = .{ .context = null, .check = Fixture.authority },
        .administration = .{ .context = null, .check = Fixture.admin },
        .random = .system,
    });
    const ns: memory.NamespaceInput = .{ .bank = "maintenance-fixture" };
    const service = store.maintenanceService(.standard);
    try std.testing.expectError(error.InvalidArgument, service.limitHistory(allocator, .{ .max_tokens = std.math.nan(f64) }));
    var bulk = try store.threads.createThread(allocator, .{ .namespace = ns, .id = "page-history" });
    defer bulk.deinit();
    const ddl = "WITH RECURSIVE ids(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM ids WHERE n<600) " ++
        "INSERT INTO memory_messages(namespace_kind,namespace_id,thread_id,id,role,text,at_ms) " ++
        "SELECT 'flow','maintenance-fixture','page-history',";
    const statement = if (writer.client.dialect == .sqlite)
        ddl ++ "printf('history-%03d',n),'user','x',1 FROM ids"
    else
        ddl ++ "'history-' || lpad(CAST(n AS TEXT),3,'0'),'user','x',1 FROM ids";
    _ = try writer.client.execute(allocator, writer.io, statement, &.{}, null);
    try store.threads.appendMessage(allocator, .{ .namespace = ns, .message = .{
        .thread_id = "utf16-history",
        .id = "old",
        .role = "user",
        .text = "¡ä🧋",
        .at = 1,
    } });
    try store.threads.appendMessage(allocator, .{ .namespace = ns, .message = .{
        .thread_id = "utf16-history",
        .id = "recent",
        .role = "assistant",
        .text = "hi",
        .at = 2,
    } });

    const paged = try service.limitHistory(allocator, .{ .max_tokens = 88, .chars_per_token = 1 });
    try std.testing.expect(paged.deleted_messages >= 512);
    const history: memory.threads.GetThreadInput = .{ .namespace = ns, .thread_id = "page-history" };
    try std.testing.expectEqual(@as(u64, 88), try store.threads.countMessages(allocator, history));
    var first = try store.threads.listMessages(allocator, .{ .thread = history, .limit = 1 });
    defer first.deinit();
    try std.testing.expectEqualStrings("history-513", first.value[0].id);
    _ = try service.limitHistory(allocator, .{ .max_tokens = 6, .chars_per_token = 1 });
    const utf16: memory.threads.GetThreadInput = .{ .namespace = ns, .thread_id = "utf16-history" };
    try std.testing.expectEqual(@as(u64, 2), try store.threads.countMessages(allocator, utf16));
    _ = try service.limitHistory(allocator, .{ .max_tokens = 5, .chars_per_token = 1 });
    var utf16_page = try store.threads.listMessages(allocator, .{ .thread = utf16 });
    defer utf16_page.deinit();
    try std.testing.expectEqual(@as(usize, 1), utf16_page.value.len);
    try std.testing.expectEqualStrings("recent", utf16_page.value[0].id);

    try verifyCompaction(store, ns, allocator);
    try verifyCollector(store, ns, allocator);
}

fn verifyCollector(store: memory.MemoryStore, ns: memory.NamespaceInput, allocator: std.mem.Allocator) !void {
    const Fixture = struct {
        io: std.Io,
        passes: std.atomic.Value(usize) = .init(0),
        failures: std.atomic.Value(usize) = .init(0),
        removed: std.Io.Event = .unset,

        fn admin(context: ?*anyopaque, _: std.Io, operation: memory.facts.Administration.Operation) (std.mem.Allocator.Error || std.Io.Cancelable || error{AuthorityUnavailable})!bool {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            if (operation != .expire) return true;
            return fixture.passes.fetchAdd(1, .monotonic) != 0;
        }

        fn report(context: ?*anyopaque, event: memory.maintenance.TtlEvent) void {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            switch (event) {
                .failed => |err| if (err == error.InvalidNamespace) {
                    _ = fixture.failures.fetchAdd(1, .monotonic);
                },
                .deleted => fixture.removed.set(fixture.io),
            }
        }
    };
    const io = store.search_service.facts.writer.io;
    var fixture: Fixture = .{ .io = io };
    var service = store.maintenanceService(.standard);
    service.facts.administration = .{ .context = &fixture, .check = Fixture.admin };
    try service.facts.putFact(allocator, .{
        .namespace = ns,
        .key = "expired-for-collector",
        .value = .{ .string = "old" },
        .ttl_ms = 0,
        .provenance = .{ .object = .empty },
    });
    var collector = try memory.maintenance.TtlCollector.start(service, 25, .{ .context = &fixture, .report = Fixture.report });
    defer collector.deinit();
    try std.testing.expectEqual(@as(usize, 1), fixture.failures.load(.monotonic));
    try fixture.removed.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });
    collector.deinit();
    try std.testing.expectEqual(@as(u64, 0), (try service.ttlGc()).deleted_facts);
}

fn verifyCompaction(store: memory.MemoryStore, ns: memory.NamespaceInput, allocator: std.mem.Allocator) !void {
    const Fixture = struct {
        reject: bool = true,
        calls: usize = 0,

        fn summarize(context: ?*anyopaque, scratch: std.mem.Allocator, io: std.Io, input: memory.maintenance.SummarizerInput) ![]const u8 {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            try io.checkCancel();
            if (fixture.reject) return error.SyntheticSummaryFailure;
            try std.testing.expectEqualStrings("compact-history", input.thread_id);
            try std.testing.expectEqual(@as(usize, 2), input.messages.len);
            const rendered = if (fixture.calls == 0) "user: a\nuser: b" else "system: window 1\nuser: c";
            try std.testing.expectEqualStrings(rendered, input.rendered);
            fixture.calls += 1;
            return std.fmt.allocPrint(scratch, "window {d}", .{fixture.calls});
        }

        fn id(_: ?*anyopaque, scratch: std.mem.Allocator, _: []const u8, input: []const memory.threads.Message) ![]const u8 {
            return std.fmt.allocPrint(scratch, "summary-after-{s}", .{input[input.len - 1].id});
        }
    };
    const thread: memory.threads.GetThreadInput = .{ .namespace = ns, .thread_id = "compact-history" };
    for ([_][]const u8{ "a", "b", "c", "d" }) |id| {
        try store.threads.appendMessage(allocator, .{ .namespace = ns, .message = .{
            .thread_id = thread.thread_id,
            .id = id,
            .role = "user",
            .text = id,
            .at = 10,
        } });
    }
    const service = store.maintenanceService(.standard);
    var fixture: Fixture = .{};
    const options: memory.maintenance.CompactionOptions = .{
        .summarizer = .{ .context = &fixture, .summarize = Fixture.summarize },
        .thread = thread,
        .keep_recent = 1,
        .max_messages_per_summary = 2,
        .make_summary_id = .{ .context = null, .make = Fixture.id },
    };
    try std.testing.expectError(error.SyntheticSummaryFailure, service.compact(allocator, options));
    try std.testing.expectEqual(@as(u64, 4), try store.threads.countMessages(allocator, thread));
    fixture.reject = false;
    const compacted = try service.compact(allocator, options);
    try std.testing.expectEqual(memory.maintenance.CompactionResult{ .compacted_threads = 1, .deleted_messages = 4 }, compacted);
    var retained = try store.threads.listMessages(allocator, .{ .thread = thread });
    defer retained.deinit();
    try std.testing.expectEqual(@as(usize, 2), retained.value.len);
    try std.testing.expectEqualStrings("d", retained.value[0].id);
    try std.testing.expectEqualStrings("summary-after-c", retained.value[1].id);
    try std.testing.expectEqualStrings("window 2", retained.value[1].text);
}
