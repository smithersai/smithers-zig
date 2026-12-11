//! Synthetic headless transports with the native durable state adapter.
const std = @import("std");
const crypto = @import("../crypto.zig");
const engine = @import("../engine_store.zig");
const journal = @import("../journal.zig");
const ask = @import("ask.zig");
const model = @import("model.zig");
const session = @import("session.zig");
const steering = @import("steering.zig");
const worker = @import("worker.zig");
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;

test "headless ask prints complete events, records deltas and disposes after the outcome" {
    const line_prefix = "🔎 line one\n第二行\n";
    const waves: [401][4]u8 = @splat("🌊".*);
    const Fixture = struct {
        opened: usize = 0,
        closed: usize = 0,
        resets: usize = 0,
        clock: i64 = 100,
        record: *std.Io.Writer,
        failure: bool = false,
        refused: bool = false,

        fn now(context: ?*anyopaque, _: std.Io) i64 {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.clock += 1;
            return self.clock;
        }

        fn prepare(context: ?*anyopaque, _: Allocator, _: std.Io) model.Error!ask.Factory.Prepared {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            if (self.refused) return .{ .refused = "synthetic configuration refusal" };
            self.opened += 1;
            return .{ .ready = .{ .host = .{ .context = self, .run = run, .dispose = dispose } } };
        }

        fn dispose(context: ?*anyopaque, _: std.Io) void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.closed += 1;
        }

        fn reset(context: ?*anyopaque, _: std.Io) model.Error!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.resets += 1;
        }

        fn append(context: ?*anyopaque, _: std.Io, bytes: []const u8) model.Error!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.record.writeAll(bytes) catch return error.OutputFailed;
        }

        fn run(context: ?*anyopaque, arena: Allocator, io: std.Io, request: model.Turn, sink: model.EventSink) model.Error!model.Json {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            if (request.role != .coordinator or request.history.len != 0) return error.InvalidTurn;
            if (self.failure) {
                if (!eql(u8, request.seat, "fixture/explicit")) return error.InvalidTurn;
                return model.json(arena, .{ ._tag = "failed", .reason = "synthetic refusal" });
            }
            if (!eql(u8, request.seat, ask.fallback_seat)) return error.InvalidTurn;
            const text = try std.mem.concat(arena, u8, &.{ line_prefix, std.mem.asBytes(&waves) });
            const event = try model.json(arena, .{ ._tag = "resolved", .text = text });
            try sink.emit(io, event);
            try sink.emit(io, try model.json(arena, .{ ._tag = "model-delta", .text = "suppressed text" }));
            try sink.emit(io, try model.json(arena, .{ ._tag = "cell-settled", .frame = 1 }));
            return model.json(arena, .{ ._tag = "done", .answer = "ok" });
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    var diagnostics: std.Io.Writer.Allocating = .init(allocator);
    defer diagnostics.deinit();
    var records: std.Io.Writer.Allocating = .init(allocator);
    defer records.deinit();
    var fixture: Fixture = .{ .record = &records.writer };
    const factory: ask.Factory = .{ .context = &fixture, .prepare = Fixture.prepare };
    var options: ask.Options = .{
        .prompt = null,
        .clock = .{ .context = &fixture, .now = Fixture.now },
        .stdout = &output.writer,
        .stderr = &diagnostics.writer,
        .record = .{ .context = &fixture, .reset = Fixture.reset, .append = Fixture.append },
    };
    try std.testing.expectEqual(@as(u8, 2), try ask.run(allocator, io, factory, options));
    try std.testing.expectEqualStrings(ask.usage, diagnostics.written());
    try std.testing.expectEqual(@as(usize, 0), fixture.opened);
    try std.testing.expectEqual(@as(usize, 0), fixture.resets);

    options.prompt = "inspect the synthetic fixture";
    try std.testing.expectEqual(@as(u8, 0), try ask.run(allocator, io, factory, options));
    try std.testing.expectEqual(@as(usize, 1), fixture.closed);
    try std.testing.expectEqual(@as(usize, 1), fixture.resets);
    var lines = std.mem.tokenizeScalar(u8, output.written(), '\n');
    var first = try std.json.parseFromSlice(model.Json, allocator, lines.next().?, .{});
    defer first.deinit();
    try std.testing.expectEqualStrings("resolved", model.tag(first.value, "_tag").?);
    const raw = model.get(first.value, "text").?.string;
    try std.testing.expect(std.mem.startsWith(u8, raw, line_prefix));
    try std.testing.expectEqualStrings(std.mem.asBytes(&waves), raw[line_prefix.len..]);
    try std.testing.expectEqualStrings("{\"_tag\":\"cell-settled\",\"frame\":1}", lines.next().?);
    try std.testing.expectEqualStrings("{\"_tag\":\"done\",\"answer\":\"ok\"}", lines.next().?);
    try std.testing.expect(lines.next() == null);
    try std.testing.expect(std.mem.find(u8, records.written(), "\"at\":102,\"event\":{\"_tag\":\"model-delta\"") != null);

    fixture.failure = true;
    options.seat = "fixture/explicit";
    options.record = null;
    output.clearRetainingCapacity();
    try std.testing.expectEqual(@as(u8, 1), try ask.run(allocator, io, factory, options));
    try std.testing.expectEqualStrings("{\"_tag\":\"failed\",\"reason\":\"synthetic refusal\"}\n", output.written());
    try std.testing.expectEqual(@as(usize, 2), fixture.closed);
    try std.testing.expectEqual(@as(usize, 1), fixture.resets);

    fixture.refused = true;
    diagnostics.clearRetainingCapacity();
    output.clearRetainingCapacity();
    try std.testing.expectEqual(@as(u8, 2), try ask.run(allocator, io, factory, options));
    try std.testing.expectEqualStrings("synthetic configuration refusal\n", diagnostics.written());
    try std.testing.expectEqual(@as(usize, 0), output.written().len);
    try std.testing.expectEqual(@as(usize, 2), fixture.opened);
}

test "session repair keeps complete JSONL and drops only a torn final fragment" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var dir = std.testing.tmpDir(.{});
    defer dir.cleanup();
    const files: engine.FileStore = .{ .directory = dir.dir, .digest = crypto.Digest.standard };
    const store = files.service();
    const service: session.Session = .{ .store = store, .redactor = journal.Redactor.structural };
    const old =
        \\{"type":"session","version":1,"id":"fixture","cwd":"/synthetic","createdAt":1}
        \\{"type":"user","at":2,"text":"inspect 🔎"}
        \\{"type":"event","event":"
    ;
    try std.testing.expectEqual(@as(u64, 1), try store.commit(allocator, io, "tui/session/fixture", null, old ++ "\xf0\x9f"));
    var initial = (try service.load(allocator, io, "fixture", null)).?;
    defer initial.deinit();
    try std.testing.expectEqual(@as(usize, 2), initial.records.len);
    var recovered = try session.recoverChat(allocator, initial.records, 0);
    defer recovered.deinit();
    const receipt = recovered.receipt.?;
    try std.testing.expectEqual(@as(?i64, 2), model.millis(receipt, "at"));
    try std.testing.expectEqualStrings("interrupted", model.tag(model.get(receipt, "outcome").?, "_tag").?);
    try std.testing.expectEqual(@as(u64, 2), try service.append(allocator, io, "fixture", .{ .revision = 1 }, null, &.{receipt}));
    try std.testing.expectError(error.SessionConflict, service.append(allocator, io, "fixture", .{ .revision = 1 }, null, &.{receipt}));
    var next = (try service.load(allocator, io, "fixture", null)).?;
    defer next.deinit();
    try std.testing.expectEqual(@as(usize, 3), next.records.len);
    var complete = try session.recoverChat(allocator, next.records, 99);
    defer complete.deinit();
    try std.testing.expect(complete.receipt == null);

    const no_lf =
        \\{"type":"session","version":1,"id":"sealed","cwd":"/synthetic","createdAt":1}
        \\{"type":"name","name":"example"}
    ;
    _ = try store.commit(allocator, io, "tui/session/sealed", null, no_lf);
    _ = try service.append(allocator, io, "sealed", .{ .revision = 1 }, null, &.{receipt});
    var binary = (try store.load(allocator, io, "tui/session/sealed")).?;
    defer binary.deinit(allocator);
    try std.testing.expect(std.mem.startsWith(u8, binary.bytes, no_lf ++ "\n{\"type\":\"outcome\""));
    var detail: session.Diagnostic = .{};
    try std.testing.expectError(error.SessionCorrupt, session.parse(allocator, no_lf ++ "\n{broken}\n{\"type\":\"name\"}\n", .{}, &detail));
    try std.testing.expectEqual(@as(usize, 3), detail.line);
}

test "boundary steering separates follow-ups, preserves replay, and asks for parks once" {
    const Fixture = struct {
        at: i64 = 1,
        asked: usize = 0,

        fn now(context: ?*anyopaque, _: std.Io) i64 {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            return self.at;
        }

        fn answer(context: ?*anyopaque, _: Allocator, _: std.Io, question: []const u8) model.Error![]const u8 {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.asked += 1;
            if (!eql(u8, question, "Choose a fixture")) return error.NoAnswer;
            return "use A";
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = .{};
    const clock: model.Clock = .{ .context = &fixture, .now = Fixture.now };
    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    const arena = memory.allocator();
    var queue = steering.Queue.init(allocator, clock, .{ .context = &fixture, .ask = Fixture.answer }, .{});
    defer queue.deinit();
    try queue.steer(io, "before");
    try queue.followup(io, "when idle");
    const first = try queue.source().drain(arena, io, .{ .id = "frame:1" });
    try std.testing.expect(!first.duplicate);
    try std.testing.expectEqualStrings("before", first.texts[0]);
    try queue.hijack(io);
    try std.testing.expect(!try queue.drive(io, "   "));
    try std.testing.expect(try queue.drive(io, "drive"));
    const driven = try queue.source().drain(arena, io, .{ .id = "frame:2", .park = "Choose a fixture" });
    try std.testing.expectEqualStrings("drive", driven.texts[0]);
    try std.testing.expectEqual(@as(usize, 0), fixture.asked);
    try queue.release(io);
    const parked = try queue.source().drain(arena, io, .{ .id = "frame:3", .would_idle = true, .park = "Choose a fixture" });
    try std.testing.expectEqualStrings("when idle", parked.texts[0]);
    try std.testing.expectEqualStrings("use A", parked.texts[1]);
    const repeated = try queue.source().drain(arena, io, .{ .id = "frame:3", .park = "Choose a fixture" });
    try std.testing.expect(repeated.duplicate);
    try std.testing.expectEqual(@as(usize, 1), fixture.asked);
    try std.testing.expectEqualStrings("use A", repeated.texts[1]);
    try std.testing.expectEqual(@as(usize, 0), (try queue.take(arena, io)).len);
    var unattended = steering.Queue.init(allocator, clock, null, .{});
    defer unattended.deinit();
    try std.testing.expectError(error.NoAnswer, unattended.source().drain(arena, io, .{ .id = "frame:1", .park = "missing person" }));
}

test "worker receipts record actual boundary delivery and fence terminal replay" {
    const Fixture = struct {
        runs: usize = 0,
        at: i64 = 1_000,

        fn now(context: ?*anyopaque, _: std.Io) i64 {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.at += 1;
            return self.at;
        }

        fn run(context: ?*anyopaque, arena: Allocator, io: std.Io, turn: model.Turn, sink: model.EventSink) model.Error!model.Json {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.runs += 1;
            if (turn.role != .worker or !eql(u8, turn.source orelse "", "tab-1")) return error.InvalidTurn;
            try sink.emit(io, try model.json(arena, .{ ._tag = "model-requested", .request = .{ .hidden = "prior full request" }, .frame = 1 }));
            try sink.emit(io, try model.json(arena, .{ ._tag = "model-delta", .text = "draft" }));
            const delivery = try turn.steering.?.drain(arena, io, .{ .id = "cell:1" });
            if (delivery.duplicate or delivery.texts.len != 1 or !eql(u8, delivery.texts[0], "first instruction")) return error.InvalidBoundary;
            try sink.emit(io, try model.json(arena, .{
                ._tag = "steering-drained",
                .eventType = "flows.harness.steering-drained.v1",
                .messages = .{.{ .role = "user", .content = .{.{ .type = "text", .text = delivery.texts[0] }} }},
            }));
            return model.json(arena, .{ ._tag = "done", .answer = "complete" });
        }

        fn dispose(_: ?*anyopaque, _: std.Io) void {}
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var dir = std.testing.tmpDir(.{});
    defer dir.cleanup();
    const store: engine.FileStore = .{ .directory = dir.dir, .digest = crypto.Digest.standard };
    const data: session.Session = .{ .store = store.service(), .redactor = journal.Redactor.structural };
    var fixture: Fixture = .{};
    const clock: model.Clock = .{ .context = &fixture, .now = Fixture.now };
    const host: model.Host = .{ .context = &fixture, .run = Fixture.run, .dispose = Fixture.dispose };
    const service: worker.Worker = .{ .host = host, .session = data, .clock = clock };
    var queue = steering.Queue.init(allocator, clock, null, .{});
    defer queue.deinit();
    try queue.steer(io, "first instruction");
    try queue.followup(io, "later instruction");
    const options: worker.Options = .{
        .task = .{ .id = "tab-1", .title = "Fixture", .prompt = "Run synthetic task", .seat = "fixture:small", .continuation_id = "try-1" },
        .pointer = .{ .id = "worker-conversation", .cwd = "/synthetic", .created_at = 1 },
        .steering = &queue,
    };
    const receipt = try service.run(allocator, io, options);
    try std.testing.expectEqual(.done, receipt.status);
    try std.testing.expectEqual(@as(usize, 1), fixture.runs);
    try std.testing.expectError(error.SessionConflict, service.run(allocator, io, options));
    try std.testing.expectEqual(@as(usize, 1), fixture.runs);
    var records = (try data.load(allocator, io, options.pointer.id, null)).?;
    defer records.deinit();
    try std.testing.expectEqual(@as(?u64, receipt.revision), records.revision);
    try std.testing.expectEqual(.done, (try worker.recover(records.records, "tab-1", 3000)).settled);
    var delivery = false;
    var observed = false;
    var pending = false;
    for (records.records) |record| {
        const kind = model.tag(record, "type") orelse return error.InvalidEvent;
        if (eql(u8, kind, "event")) {
            const event = model.get(record, "event").?;
            const tag = model.tag(event, "_tag").?;
            if (eql(u8, tag, "steering-drained")) delivery = true;
            if (eql(u8, tag, "model-requested")) {
                observed = true;
                try std.testing.expect(model.get(event, "request") == null);
            }
            try std.testing.expect(!eql(u8, tag, "model-delta"));
        }
        if (eql(u8, kind, "note")) {
            pending = true;
            try std.testing.expectEqualStrings("Not delivered: later instruction", model.get(record, "text").?.string);
        }
    }
    try std.testing.expect(observed and delivery and pending);
}

test "parked workers keep their wake and route, and a redacted retry stays inert" {
    const Fixture = struct {
        at: i64 = 1000,
        calls: usize = 0,
        park: bool = true,

        fn now(context: ?*anyopaque, _: std.Io) i64 {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            return self.at;
        }

        fn run(context: ?*anyopaque, arena: Allocator, io: std.Io, request: model.Turn, sink: model.EventSink) model.Error!model.Json {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            if (!eql(u8, request.seat, "fixture:pinned")) return error.InvalidTurn;
            self.calls += 1;
            if (!self.park) return model.json(arena, .{ ._tag = "done", .answer = "resumed" });
            try sink.emit(io, try model.json(arena, .{ ._tag = "model-parked", .wakeAt = 1500, .seat = "fixture:pinned" }));
            return model.json(arena, .{ ._tag = "cancelled" });
        }

        fn dispose(_: ?*anyopaque, _: std.Io) void {}
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var dir = std.testing.tmpDir(.{});
    defer dir.cleanup();
    const files: engine.FileStore = .{ .directory = dir.dir, .digest = crypto.Digest.standard };
    const store = files.service();
    const data: session.Session = .{ .store = store, .redactor = journal.Redactor.structural };
    var fixture: Fixture = .{};
    const service: worker.Worker = .{
        .host = .{ .context = &fixture, .run = Fixture.run, .dispose = Fixture.dispose },
        .session = data,
        .clock = .{ .context = &fixture, .now = Fixture.now },
    };
    var options: worker.Options = .{
        .task = .{ .id = "tab", .title = "Synthetic", .prompt = "Inspect fixture", .seat = "fixture:pinned", .continuation_id = "initial" },
        .pointer = .{ .id = "parked", .cwd = "/synthetic", .created_at = 1 },
    };
    const first = try service.run(allocator, io, options);
    try std.testing.expectEqual(.parked, first.status);
    try std.testing.expectEqual(@as(?i64, 1500), first.wake_at);
    options.resume_revision = first.revision;
    options.task.continuation_id = "at-wake";
    const early = try service.run(allocator, io, options);
    try std.testing.expectEqual(first.revision, early.revision);
    try std.testing.expectEqual(@as(usize, 1), fixture.calls);
    fixture.park = false;
    fixture.at = 1500;
    const resumed = try service.run(allocator, io, options);
    try std.testing.expectEqual(.done, resumed.status);
    try std.testing.expectEqual(@as(usize, 2), fixture.calls);

    options.pointer.id = "redacted";
    options.resume_revision = null;
    options.task.prompt = "Bearer synthetic-test-value";
    fixture.park = true;
    fixture.at = 1000;
    const scrubbed = try service.run(allocator, io, options);
    var raw = (try store.load(allocator, io, "tui/session/redacted")).?;
    defer raw.deinit(allocator);
    try std.testing.expect(std.mem.find(u8, raw.bytes, "synthetic-test-value") == null);
    try std.testing.expect(std.mem.find(u8, raw.bytes, "\"redacted\":true") != null);
    options.resume_revision = scrubbed.revision;
    fixture.at = 1600;
    try std.testing.expectError(error.InvalidWorker, service.run(allocator, io, options));
    try std.testing.expectEqual(@as(usize, 3), fixture.calls);
}

test "a blank drive releases the waiting frame without answering its park" {
    const Fixture = struct {
        asked: usize = 0,
        result: ?model.Error!model.Delivery = null,

        fn now(_: ?*anyopaque, _: std.Io) i64 {
            return 72;
        }

        fn answer(context: ?*anyopaque, _: Allocator, _: std.Io, question: []const u8) model.Error![]const u8 {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            fixture.asked += 1;
            if (!eql(u8, question, "actual question")) return error.NoAnswer;
            return "person's answer";
        }

        fn read(fixture: *@This(), source: model.BoundarySource, arena: Allocator, io: std.Io) std.Io.Cancelable!void {
            fixture.result = source.drain(arena, io, .{ .id = "boundary:park", .park = "actual question" });
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = .{};
    var queue = steering.Queue.init(allocator, .{ .now = Fixture.now }, .{ .context = &fixture, .ask = Fixture.answer }, .{});
    defer queue.deinit();
    var receipts: std.heap.ArenaAllocator = .init(allocator);
    defer receipts.deinit();
    try queue.hijack(io);
    try queue.steer(io, "earlier steer");
    var group: std.Io.Group = .init;
    defer group.cancel(io);
    try group.concurrent(io, Fixture.read, .{ &fixture, queue.source(), receipts.allocator(), io });
    for (0..1000) |_| {
        if (try queue.holding(io)) break;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    try std.testing.expect(try queue.holding(io));
    try std.testing.expect(try queue.drive(io, ""));
    try group.await(io);
    const result = try fixture.result.?;
    try std.testing.expectEqual(@as(usize, 1), fixture.asked);
    try std.testing.expectEqual(@as(usize, 2), result.texts.len);
    try std.testing.expectEqualStrings("earlier steer", result.texts[0]);
    try std.testing.expectEqualStrings("person's answer", result.texts[1]);
}
