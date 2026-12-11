const std = @import("std");
const debugger = @import("../debugger.zig");
const journal = @import("../journal.zig");
const storage = @import("../engine_store.zig");
const runs = @import("../run_store.zig");
const presentation = @import("presentation.zig");

const model = debugger.model;
const Allocator = std.mem.Allocator;
const text = std.testing.expectEqualStrings;
const expect = std.testing.expect;
const equal = std.testing.expectEqual;

const Fixture = struct {
    loop: bool = false,
    list_calls: usize = 0,
    loads: usize = 0,
    writes: usize = 0,
    limit: usize = 0,

    const roots = [_]model.Root{
        .{ .runId = "unrecorded", .scriptId = "release", .revision = 2, .startedAtMs = 400 },
        .{ .runId = "release-root", .scriptId = "release", .revision = 1, .startedAtMs = 100, .skill = "publish-notes" },
    };
    const rows = [_]runs.RunRow{
        .{
            .runId = "release-root",
            .createdAtMs = 100,
            .startedAtMs = 101,
            .finishedAtMs = 130,
            .snapshot = .{ .status = .completed },
            .stateJson = "{\"flowName\":\"release\",\"payload\":{\"target\":\"bundle\"},\"result\":\"published\"}",
        },
        .{
            .runId = "release-build",
            .createdAtMs = 112,
            .startedAtMs = 113,
            .finishedAtMs = 120,
            .snapshot = .{ .status = .completed },
            .stateJson = "{\"flowName\":\"release/build\",\"payload\":{\"target\":\"bundle\",\"token\":\"inert-field\"},\"result\":{\"name\":\"bundle\"}}",
        },
        .{
            .runId = "foreign",
            .createdAtMs = 90,
            .stateJson = "{\"flowName\":\"foreign\",\"payload\":{}}",
        },
    };

    fn now(_: ?*anyopaque, _: std.Io) i64 {
        return 1000;
    }

    fn load(context: *const anyopaque, allocator: Allocator, _: std.Io, address: []const u8) storage.StoreError!?storage.Snapshot {
        const self: *Fixture = @ptrCast(@alignCast(@constCast(context)));
        self.loads += 1;
        for (rows) |row| {
            const key = runs.storageKey(.standard, row.runId) catch return error.StoreUnavailable;
            if (!same(address, &key)) continue;
            const body = try std.json.Stringify.valueAlloc(allocator, row, .{});
            return .{ .revision = 1, .bytes = body, .storage = body };
        }
        return null;
    }

    fn commit(context: *const anyopaque, _: Allocator, _: std.Io, _: []const u8, _: ?u64, _: []const u8) storage.StoreError!u64 {
        const self: *Fixture = @ptrCast(@alignCast(@constCast(context)));
        self.writes += 1;
        return error.StoreUnavailable;
    }

    fn list(context: ?*const anyopaque, _: Allocator, _: std.Io, script: ?[]const u8, limit: usize) model.BackendError![]const model.Root {
        const self: *Fixture = @ptrCast(@alignCast(@constCast(context.?)));
        self.list_calls += 1;
        self.limit = limit;
        if (script) |name| if (!same(name, "release")) return &.{};
        return roots[0..@min(roots.len, limit)];
    }

    fn root(_: ?*const anyopaque, _: Allocator, _: std.Io, run: []const u8) model.BackendError!?model.Root {
        for (roots) |record| if (same(run, record.runId)) return record;
        return null;
    }

    fn parent(context: ?*const anyopaque, _: Allocator, _: std.Io, run: []const u8) model.BackendError!?model.Link {
        const self: *const Fixture = @ptrCast(@alignCast(context.?));
        if (same(run, "release-build")) return .{ .parentRunId = "release-root" };
        if (self.loop and same(run, "release-root")) return .{ .parentRunId = "release-build" };
        return null;
    }

    fn source(_: ?*const anyopaque, _: Allocator, _: std.Io, script: []const u8, revision: u32) model.BackendError!?model.Source {
        if (!same(script, "release") or revision != 1) return null;
        return .{
            .text = "saved revision",
            .declarations = &.{
                .{ .flow = "release", .line = 41, .endLine = 50 },
                .{ .flow = "release/build", .line = 24, .endLine = 32 },
            },
            .calls = &.{
                .{ .flow = "release", .tag = "release/build", .line = 48 },
                .{ .flow = "release/build", .tag = "release/compile", .line = 30 },
                .{ .flow = "release/build", .tag = "release/test", .line = 31 },
            },
            .handlers = &.{.{ .tag = "release/compile", .line = 54 }},
        };
    }

    fn service(self: *Fixture, memory: *journal.MemoryStore) debugger.Debugger {
        return .{
            .store = .{
                .allocator = std.testing.allocator,
                .io = std.testing.io,
                .backend = .{ .context = self, .vtable = &.{ .load = load, .commit = commit } },
                .digest = .standard,
                .clock = .{ .context = null, .now_ms = now },
            },
            .journal = .{ .io = std.testing.io, .store = memory.store(), .redactor = .structural, .digest = .standard },
            .catalog = .{ .context = self, .roots = list, .root = root, .parent = parent, .source = source },
        };
    }
};

fn emit(log: journal.Journal, run: []const u8, event: []const u8, body: []const u8) !void {
    const allocator = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, body, .{});
    defer parsed.deinit();
    _ = try log.emitDurableUnfenced(allocator, .{
        .run_id = run,
        .source_id = "fixture",
        .event_type = event,
        .payload = parsed.value,
        .dedupe = .identity,
    });
}

test "debugger list filters and clamps metadata before joining stored run statuses" {
    const allocator = std.testing.allocator;
    var memory = journal.MemoryStore.init(allocator);
    defer memory.deinit();
    var fixture: Fixture = .{};
    const service = fixture.service(&memory);
    var output: std.heap.ArenaAllocator = .init(allocator);
    defer output.deinit();
    const first = (try service.list(&output, std.testing.io, .{ .limit = 1.9 })).ok;
    try equal(@as(usize, 1), fixture.limit);
    try equal(@as(usize, 0), first.runs.len);
    const visible = (try service.list(&output, std.testing.io, .{ .script = "release", .limit = 2000 })).ok;
    try equal(@as(usize, 500), fixture.limit);
    try equal(@as(usize, 1), visible.runs.len);
    try text("release-root", visible.runs[0].runId);
    try text("publish-notes", visible.runs[0].skill.?);
    try equal(.completed, visible.runs[0].status);
    try equal(@as(?i64, 130), visible.runs[0].finishedAtMs);
    try equal(@as(usize, 0), (try service.list(&output, std.testing.io, .{ .limit = -3 })).ok.runs.len);
    try equal(@as(usize, 2), fixture.list_calls);
    _ = (try service.list(&output, std.testing.io, .{ .script = "unrelated", .limit = std.math.nan(f64) })).ok;
    try equal(@as(usize, 50), fixture.limit);
    try equal(@as(usize, 0), fixture.writes);
}

test "debugger show reconstructs the selected child stack, step attempts and bounded journal pages" {
    const allocator = std.testing.allocator;
    var memory = journal.MemoryStore.init(allocator);
    defer memory.deinit();
    var fixture: Fixture = .{};
    const service = fixture.service(&memory);
    const log = service.journal;
    const id = "release-build";
    try emit(log, "release-root", presentation.node_scheduled, "{\"nodeId\":\"node-build\",\"kind\":\"FlowCall\",\"action\":\"release/build\"}");
    try emit(log, "release-root", presentation.node_settled, "{\"nodeId\":\"node-build\",\"outcome\":\"built\",\"childExecutionId\":\"release-build\"}");
    try emit(log, id, presentation.node_scheduled, "{\"nodeId\":\"compile\",\"kind\":\"ActionCall\",\"action\":\"release/compile\",\"attempt\":1}");
    try emit(log, id, presentation.attempt_started, "{\"stepKeyDigest\":\"sha256:attempt\",\"attempt\":1,\"startedAtMs\":113}");
    try emit(log, id, presentation.attempt_finished, "{\"stepKeyDigest\":\"sha256:attempt\",\"attempt\":1,\"state\":\"failed\",\"finishedAtMs\":114,\"error\":{\"_tag\":\"Flaky\",\"message\":\"discarded fixture prose\"}}");
    try emit(log, id, journal.engine_event.attempt_event_type, "{\"version\":2,\"executionId\":\"release-build\",\"stepKeyDigest\":\"sha256:attempt\",\"attempt\":2,\"lifecycle\":{\"state\":\"succeeded\",\"startedAtMs\":115,\"finishedAtMs\":116,\"result\":{\"_tag\":\"Success\",\"value\":\"bundle\"}}}");
    try emit(log, id, presentation.node_settled, "{\"nodeId\":\"compile\",\"outcome\":\"built\",\"stepKeyDigests\":[\"sha256:attempt\"]}");
    try emit(log, id, presentation.node_scheduled, "{\"nodeId\":\"unused\",\"kind\":\"ActionCall\",\"action\":\"release/test\"}");
    try emit(log, id, "telemetry.log", "{\"level\":\"INFO\",\"message\":\"tests passed for bundle\"}");
    try emit(log, id, "telemetry.log", "{\"level\":\"INFO\",\"message\":\"Bearer inert-display-value\"}");
    try emit(log, id, "custom", "{\"text\":\"not projected\"}");
    var output: std.heap.ArenaAllocator = .init(allocator);
    defer output.deinit();
    const first = (try service.show(&output, std.testing.io, .{ .run = id, .limit = 2 })).ok;
    try text("release-root", first.rootRunId);
    try text("release/build", first.flow);
    try text("saved revision", first.source.text);
    try equal(@as(?u32, 24), first.source.line);
    try equal(@as(?u32, 32), first.source.endLine);
    try equal(@as(usize, 2), first.stack.len);
    try equal(@as(?u32, 41), first.stack[0].line);
    try equal(@as(?u32, 48), first.stack[1].callLine);
    try text("{\"target\":\"bundle\",\"token\":\"[REDACTED]\"}", first.input);
    try text("{\"name\":\"bundle\"}", first.result.?);
    try expect(first.failure == null);
    try equal(@as(usize, 2), first.steps.len);
    try equal(.completed, first.steps[0].status);
    try equal(.skipped, first.steps[1].status);
    try equal(@as(?u32, 30), first.steps[0].line);
    try equal(@as(?u32, 54), first.steps[0].handlerLine);
    try equal(@as(usize, 2), first.steps[0].attempts.len);
    try text("Flaky", first.steps[0].attempts[0].@"error".?);
    try equal(@as(?u64, 114), first.steps[0].attempts[0].finishedAtMs);
    try text("succeeded", first.steps[0].attempts[1].state);
    try text("node-scheduled", first.events[0].type);
    try text("release/compile attempt 1", first.events[0].text);
    try equal(@as(?journal.Seq, 1), first.journal.nextSeq);
    try expect(first.journal.hasMore);
    const second = (try service.show(&output, std.testing.io, .{ .run = id, .afterSeq = first.journal.nextSeq })).ok;
    try text("INFO tests passed for bundle", second.events[4].text);
    try text("INFO [REDACTED]", second.events[5].text);
    try text("", second.events[6].text);
    try expect(!second.journal.hasMore and !second.traceIncomplete);
    const parent = (try service.show(&output, std.testing.io, .{ .run = "release-root" })).ok;
    try equal(.child, parent.steps[0].kind);
    try text(id, parent.steps[0].childRunId.?);
    try equal(@as(usize, 0), fixture.writes);
}

test "debugger reports compacted cursors, scopes runs to saved metadata, and rejects cycles" {
    const allocator = std.testing.allocator;
    var memory = journal.MemoryStore.init(allocator);
    defer memory.deinit();
    var fixture: Fixture = .{};
    const service = fixture.service(&memory);
    const log = service.journal;
    const id = "release-build";
    try emit(log, id, "custom", "{}");
    try emit(log, id, "custom", "{}");
    try emit(log, id, "custom", "{}");
    const owner: journal.OwnerId = .{ .host_id = "fixture", .pid = 1, .nonce = "fixture" };
    try memory.setOwner(std.testing.io, id, owner);
    var saved = try log.checkpoint(allocator, .{ .run_id = id, .seq = 2, .state_json = "{}" }, owner, null);
    defer saved.deinit();
    _ = try log.compact(.{ .run_id = id }, owner, null);
    var output: std.heap.ArenaAllocator = .init(allocator);
    defer output.deinit();
    const compacted = (try service.show(&output, std.testing.io, .{ .run = id, .afterSeq = 0 })).fail;
    try equal(.events_compacted, compacted.code);
    try equal(@as(?journal.Seq, 2), compacted.checkpointSeq);
    const current = (try service.show(&output, std.testing.io, .{ .run = id })).ok;
    try equal(@as(usize, 1), current.events.len);
    try equal(@as(journal.Seq, 2), current.events[0].seq);
    try equal(@as(?journal.Seq, 2), current.journal.historyStartSeq);
    try expect(current.traceIncomplete);
    try equal(.run_not_found, (try service.show(&output, std.testing.io, .{ .run = "foreign" })).fail.code);
    try equal(.invalid_input, (try service.show(&output, std.testing.io, .{ .run = id, .limit = 0 })).fail.code);
    fixture.loop = true;
    try equal(.lineage_limit, (try service.show(&output, std.testing.io, .{ .run = id })).fail.code);
    try equal(@as(usize, 0), fixture.writes);
}

test "debugger clips redacted previews at UTF-8 boundaries and closes sensitive failure tags" {
    var output: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer output.deinit();
    var scratch: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer scratch.deinit();
    var large: [model.maximum_value_bytes + 2]u8 = undefined;
    var offset: usize = 0;
    while (offset < large.len) : (offset += 2) @memcpy(large[offset..][0..2], "é");
    const saved = try presentation.preview(output.allocator(), scratch.allocator(), .structural, .{ .string = &large });
    try expect(std.unicode.utf8ValidateSlice(saved));
    try equal(@as(usize, model.maximum_value_bytes - 1), saved.len);
    const raw = "{\"_tag\":\"ghp_inert_fixture\",\"message\":\"Bearer inert-fixture\",\"action\":\"sk-ant-inert-step\",\"attempts\":2}";
    const parsed = (try presentation.parse(std.testing.allocator, raw)).?;
    defer parsed.deinit();
    const safe = (try presentation.failure(output.allocator(), scratch.allocator(), .structural, parsed.value, null)).?;
    try text("failed", safe.code);
    try text("[REDACTED]", safe.message);
    try expect(safe.step == null);
    try equal(@as(?u64, 2), safe.attempts);
}

fn same(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
