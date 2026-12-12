//! Durable Chain replay, bounds and native sandbox fixtures.
const std = @import("std");
const chain = @import("chain.zig");
const lineage = @import("chain_lineage.zig");
const runner = @import("runner.zig");
const author = @import("author.zig");
const storage = @import("../engine_store.zig");
const linux = @import("linux.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
const testing = std.testing;

test "chain lineage recovers lost admissions and checkpoints without recounting a call" {
    const allocator = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const files: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var faults: Faults = .{ .backing = files.service(), .at = .head_admit_ack };
    var fixture: Fixture = .{};
    var catalog = try fixture.mount(allocator);
    defer catalog.deinit();
    var script = fixture.newDriver(&catalog, faults.service());
    const runtime: lineage.Runtime = .{ .driver = &script };
    try testing.expectError(error.InvalidJournal, runtime.start(allocator, io, .{ .id = "1.2", .goal = "reserved child scope" }));
    try testing.expectError(error.InvalidJournal, runtime.start(allocator, io, .{ .id = "root/0.1", .goal = "reserved child scope" }));
    const config: lineage.Options = .{ .id = "restart", .goal = "run fixture", .seed = "continue" };
    try testing.expectError(error.CommitUncertain, runtime.start(allocator, io, config));
    var wrong = config;
    wrong.goal = "other goal";
    try testing.expectError(error.ReplayDivergence, runtime.start(allocator, io, wrong));
    wrong = config;
    wrong.envelope = .{ .string = "changed metadata" };
    try testing.expectError(error.ReplayDivergence, runtime.start(allocator, io, wrong));
    try testing.expectEqual(@as(u32, 0), (try runtime.start(allocator, io, config)).counts.ended_links);

    faults.at = .head_transition_before;
    try testing.expectError(error.CommitUncertain, runtime.advance(allocator, io, config.id));
    try testing.expectEqual(@as(usize, 1), fixture.tool_calls);
    try testing.expectEqual(@as(u64, 0), (try runtime.drive(allocator, io, config.id, 0)).counts.settled_calls);
    var prefix: chain.LinkProgress = .{};
    var replay = try script.runLinkMeasured(allocator, io, config.id, 0, try runner.Script.make(.standard, config.seed.?), .{
        .per_link = 0,
        .remaining_total = 0,
    }, &prefix);
    defer replay.deinit();
    try testing.expectEqual(@as(u32, 1), prefix.calls);
    try testing.expectEqual(@as(u32, 1), prefix.replayed);
    try testing.expect(prefix.fuel == null);
    faults.at = .head_transition_ack;
    try testing.expectError(error.CommitUncertain, runtime.advance(allocator, io, config.id));
    try testing.expectEqual(@as(usize, 1), fixture.tool_calls);
    var next = try runtime.poll(allocator, io, config.id);
    defer next.deinit();
    try testing.expectEqual(@as(u32, 1), next.parsed.value.link);
    try testing.expectEqual(@as(u32, 1), next.parsed.value.counters().ended_links);
    try testing.expectEqual(@as(u64, 1), next.parsed.value.counters().settled_calls);
    try testing.expectEqualStrings(&(try runner.Script.make(.standard, "finish")).digest, next.parsed.value.authored.?.digest);
    try testing.expectEqual(@as(usize, 3), fixture.runs);

    const completed = try runtime.advance(allocator, io, config.id);
    try testing.expectEqual(.done, completed.status);
    try testing.expectEqual(@as(u32, 2), completed.counts.ended_links);
    try testing.expectEqual(@as(u64, 1), completed.counts.settled_calls);
    try testing.expectEqual(.done, (try runtime.advance(allocator, io, config.id)).status);
    try testing.expectEqual(@as(usize, 4), fixture.runs);
    var read = try runtime.poll(allocator, io, config.id);
    defer read.deinit();
    var results: std.heap.ArenaAllocator = .init(allocator);
    defer results.deinit();
    const flow_result = try lineage.toTrampoline(results.allocator(), read.parsed.value, null);
    try testing.expectEqual(@as(i64, 19), flow_result.done.integer);
}

test "chain lineage keeps approvals in the same link and script parks terminal" {
    const allocator = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const files: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var fixture: Fixture = .{};
    var catalog = try fixture.mount(allocator);
    defer catalog.deinit();
    var script = fixture.newDriver(&catalog, files.service());
    const runtime: lineage.Runtime = .{ .driver = &script };
    _ = try runtime.start(allocator, io, .{ .id = "approval", .goal = "fixture", .seed = "approval" });
    const pending = try runtime.drive(allocator, io, "approval", 4);
    try testing.expectEqual(.approval_wait, pending.status);
    try testing.expectEqual(@as(u32, 0), pending.counts.ended_links);
    try testing.expectEqual(@as(u32, 1), pending.counts.open_calls);
    try testing.expectEqual(@as(usize, 1), fixture.tool_calls);
    var held = try runtime.poll(allocator, io, "approval");
    defer held.deinit();
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const waiting = try lineage.toTrampoline(arena.allocator(), held.parsed.value, "trusted-approval-1");
    try testing.expectEqualStrings("trusted-approval-1", waiting.park.token.?);
    fixture.approved = true;
    const finished = try runtime.drive(allocator, io, "approval", 3);
    try testing.expectEqual(@as(u64, 2), finished.counts.settled_calls);
    try testing.expectEqual(@as(u32, 1), finished.counts.ended_links);
    try testing.expectEqual(@as(usize, 2), fixture.tool_calls);

    _ = try runtime.start(allocator, io, .{ .id = "guest-park", .goal = "fixture", .seed = "park" });
    const parked = try runtime.advance(allocator, io, "guest-park");
    try testing.expectEqual(.parked, parked.status);
    try testing.expectEqual(@as(u32, 1), parked.counts.ended_links);
    var terminal = try runtime.poll(allocator, io, "guest-park");
    defer terminal.deinit();
    const converted = try lineage.toTrampoline(arena.allocator(), terminal.parsed.value, null);
    try testing.expectEqualStrings("Park", converted.done.object.get("_tag").?.string);
    try testing.expectEqualStrings("approval", converted.done.object.get("reason").?.object.get("code").?.string);
    try testing.expectEqual(.parked, (try runtime.advance(allocator, io, "guest-park")).status);
    try testing.expectEqual(@as(usize, 3), fixture.runs);
}

test "chain lineage restores settled author slots and separates pending calls from shape refusal" {
    const allocator = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const files: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var faults: Faults = .{ .backing = files.service(), .at = .author_settle_ack };
    var fixture: Fixture = .{ .approved = true };
    var catalog = try fixture.mount(allocator);
    defer catalog.deinit();
    var script = fixture.newDriver(&catalog, faults.service());
    var seat: Seat = .{};
    var entry = try author.link.Entry.init(allocator, "synthetic prompt", .standard, seat.service());
    defer entry.deinit();
    const runtime: lineage.Runtime = .{ .driver = &script, .author_entry = &entry };
    _ = try runtime.start(allocator, io, .{ .id = "bootstrap", .goal = "fixture", .fuel = .{ .links = 2, .per_link = 3 } });
    try testing.expectError(error.CommitUncertain, runtime.advance(allocator, io, "bootstrap"));
    try testing.expectEqual(@as(usize, 1), seat.model_calls);
    const replay_only: lineage.Runtime = .{ .driver = &script };
    const shape = try replay_only.advance(allocator, io, "bootstrap");
    try testing.expectEqual(@as(u32, 0), shape.counts.ended_links);
    try testing.expectEqual(@as(u32, 1), shape.counts.open_calls);
    try testing.expectEqual(@as(usize, 1), seat.model_calls);
    const continuing = try runtime.advance(allocator, io, "bootstrap");
    try testing.expectEqual(@as(u32, 1), continuing.counts.ended_links);
    try testing.expectEqual(@as(u64, 2), continuing.counts.settled_calls);
    try testing.expectEqual(@as(usize, 2), seat.model_calls);
    const done = try runtime.drive(allocator, io, "bootstrap", 3);
    try testing.expectEqual(.done, done.status);
    try testing.expectEqual(@as(u64, 2), done.counts.settled_calls);
    try testing.expectEqual(@as(u32, 2), done.counts.ended_links);

    faults.at = .author_reserve_ack;
    _ = try runtime.start(allocator, io, .{ .id = "pending", .goal = "fixture" });
    try testing.expectError(error.CommitUncertain, runtime.advance(allocator, io, "pending"));
    try testing.expectError(error.CallUncertain, runtime.advance(allocator, io, "pending"));
    try testing.expectEqual(@as(usize, 2), seat.model_calls);
}

test "chain lineage bounds per-link and total fuel without mistaking runner limits for quota" {
    const allocator = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const files: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var fixture: Fixture = .{};
    var catalog = try fixture.mount(allocator);
    defer catalog.deinit();
    var script = fixture.newDriver(&catalog, files.service());
    const runtime: lineage.Runtime = .{ .driver = &script };
    _ = try runtime.start(allocator, io, .{ .id = "per-link", .goal = "fixture", .seed = "many", .fuel = .{ .links = 2, .per_link = 2 } });
    const bounded = try runtime.advance(allocator, io, "per-link");
    try testing.expectEqual(.parked, bounded.status);
    try testing.expectEqual(@as(u64, 2), bounded.counts.settled_calls);
    var first = try runtime.poll(allocator, io, "per-link");
    defer first.deinit();
    try testing.expectEqualStrings("link 0 exceeded its budget of 2 calls", first.parsed.value.reason.?.message);

    _ = try runtime.start(allocator, io, .{ .id = "global", .goal = "fixture", .seed = "many", .fuel = .{ .links = 3, .per_link = 3, .total = 1 } });
    const total = try runtime.advance(allocator, io, "global");
    try testing.expectEqual(.parked, total.status);
    try testing.expectEqual(@as(u64, 1), total.counts.settled_calls);
    var second = try runtime.poll(allocator, io, "global");
    defer second.deinit();
    try testing.expectEqualStrings("the chain tree exhausted its budget of 1 calls", second.parsed.value.reason.?.message);

    _ = try runtime.start(allocator, io, .{ .goal = "fixture", .fuel = .{ .links = 0 } });
    const zero = try runtime.advance(allocator, io, "");
    try testing.expectEqual(.parked, zero.status);
    try testing.expectEqual(@as(u32, 1), zero.counts.ended_links);
    try testing.expectEqual(@as(u64, 0), zero.counts.settled_calls);
    _ = try runtime.start(allocator, io, .{ .id = "budget", .goal = "fixture", .seed = "continue", .fuel = .{ .links = 1 } });
    const final = try runtime.drive(allocator, io, "budget", 4);
    try testing.expectEqual(@as(u32, 2), final.counts.ended_links);
    try testing.expectEqual(.parked, final.status);
    _ = try runtime.start(allocator, io, .{ .id = "runner-budget", .goal = "fixture", .seed = "resource_limit" });
    try testing.expectError(error.ResourceLimit, runtime.advance(allocator, io, "runner-budget"));
    try testing.expectEqual(.active, (try runtime.drive(allocator, io, "runner-budget", 0)).status);
}

test "chain lineage serializes author admission in one scope while another root completes" {
    const allocator = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const files: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var fixture: Fixture = .{ .approved = true };
    var catalog = try fixture.mount(allocator);
    defer catalog.deinit();
    var script = fixture.newDriver(&catalog, files.service());
    var blocked: Blocked = .{};
    var entry = try author.link.Entry.init(allocator, "fixture", .standard, blocked.service());
    defer entry.deinit();
    const runtime: lineage.Runtime = .{ .driver = &script, .author_entry = &entry };
    _ = try runtime.start(allocator, io, .{ .id = "first", .goal = "fixture" });
    _ = try runtime.start(allocator, io, .{ .id = "independent", .goal = "fixture", .seed = "finish" });
    var running = try io.concurrent(lineage.Runtime.advance, .{ runtime, allocator, io, "first" });
    defer {
        blocked.release.set(io);
        if (running.cancel(io)) |_| {} else |err| {
            if (err != error.Canceled) std.log.err("lineage test observer cancellation failed: {t}", .{err});
        }
    }
    try blocked.entered.wait(io);
    try testing.expectError(error.CallUncertain, runtime.advance(allocator, io, "first"));
    try testing.expectEqual(.done, (try runtime.advance(allocator, io, "independent")).status);
    blocked.release.set(io);
    const admitted = try running.await(io);
    try testing.expectEqual(@as(u64, 1), admitted.counts.settled_calls);
    try testing.expectEqual(@as(usize, 1), blocked.calls);
    try testing.expectEqual(.done, (try runtime.advance(allocator, io, "first")).status);
}

const Faults = struct {
    backing: storage.Store,
    at: enum { none, head_admit_ack, head_transition_before, head_transition_ack, author_settle_ack, author_reserve_ack } = .none,
    const table: storage.Store.VTable = .{ .load = load, .commit = commit };

    fn service(faults: *Faults) storage.Store {
        return .{ .context = faults, .vtable = &table };
    }

    fn load(context: *const anyopaque, allocator: Allocator, io: Io, id: []const u8) storage.StoreError!?storage.Snapshot {
        const faults: *const Faults = @ptrCast(@alignCast(context));
        return faults.backing.load(allocator, io, id);
    }

    fn commit(context: *const anyopaque, allocator: Allocator, io: Io, id: []const u8, expected: ?u64, bytes: []const u8) storage.StoreError!u64 {
        const faults: *Faults = @ptrCast(@alignCast(@constCast(context)));
        const head = std.mem.startsWith(u8, id, "chain/v1/");
        const author_record = std.mem.startsWith(u8, id, "chain-author/v1/");
        const fault = switch (faults.at) {
            .none => false,
            .head_admit_ack => head and expected == null,
            .head_transition_before, .head_transition_ack => head and expected != null,
            .author_settle_ack => author_record and expected != null,
            .author_reserve_ack => author_record and expected == null,
        };
        if (!fault) return faults.backing.commit(allocator, io, id, expected, bytes);
        const before = faults.at == .head_transition_before;
        faults.at = .none;
        if (!before) _ = try faults.backing.commit(allocator, io, id, expected, bytes);
        return error.CommitUncertain;
    }
};

const Fixture = struct {
    approved: bool = false,
    tool_calls: usize = 0,
    runs: usize = 0,

    fn mount(fixture: *Fixture, allocator: Allocator) !chain.catalog.Catalog {
        return chain.catalog.Catalog.make(allocator, .standard, &.{
            .{ .name = "echo", .description = "fixture echo", .capabilities = &.{}, .context = fixture, .invoke = tool },
            .{ .name = "approval", .description = "fixture approval", .capabilities = &.{}, .context = fixture, .invoke = tool },
        });
    }

    fn newDriver(fixture: *Fixture, catalog: *const chain.catalog.Catalog, store: storage.Store) chain.Chain {
        return .{
            .interpreter = .{ .context = fixture, .run_fn = interpret },
            .store = store,
            .digest = .standard,
            .catalog = catalog,
            .authorize = .{ .context = fixture, .check = authorize },
        };
    }

    fn authorize(context: ?*anyopaque, _: Io, request: chain.Authorization) chain.AuthorizeError!void {
        const fixture: *const Fixture = @ptrCast(@alignCast(context orelse return error.Denied));
        if (std.mem.eql(u8, request.name, "echo")) return;
        if (std.mem.eql(u8, request.name, "author") or std.mem.eql(u8, request.name, "approval")) {
            if (!fixture.approved) return error.ApprovalRequired;
            return;
        }
        return error.Denied;
    }

    fn tool(context: ?*anyopaque, _: Allocator, _: Io, value: Json, _: chain.catalog.CallSlot) runner.ScriptFailure!chain.catalog.Result {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.ToolDenied));
        fixture.tool_calls += 1;
        return .{ .value = value };
    }

    fn interpret(context: *const anyopaque, allocator: Allocator, io: Io, script: runner.Script, handler: runner.Handler) runner.ScriptFailure!runner.OwnedOutcome {
        const fixture: *Fixture = @ptrCast(@alignCast(@constCast(context)));
        fixture.runs += 1;
        if (std.mem.eql(u8, script.text, "resource_limit")) return error.ResourceLimit;
        const body = if (std.mem.eql(u8, script.text, "continue"))
            "{\"call\":{\"name\":\"echo\",\"payload\":17}}\n{\"outcome\":{\"_tag\":\"To\",\"script\":{\"text\":\"finish\"}}}\n"
        else if (std.mem.eql(u8, script.text, "approval"))
            "{\"call\":{\"name\":\"echo\",\"payload\":17}}\n{\"call\":{\"name\":\"approval\",\"payload\":23}}\n{\"outcome\":{\"_tag\":\"Done\",\"value\":5}}\n"
        else if (std.mem.eql(u8, script.text, "park"))
            "{\"outcome\":{\"_tag\":\"Park\",\"reason\":{\"code\":\"approval\",\"message\":\"script parked\"}}}\n"
        else if (std.mem.eql(u8, script.text, "many"))
            "{\"call\":{\"name\":\"echo\",\"payload\":17}}\n{\"call\":{\"name\":\"echo\",\"payload\":17}}\n{\"call\":{\"name\":\"echo\",\"payload\":17}}\n{\"outcome\":{\"_tag\":\"Done\",\"value\":5}}\n"
        else
            "{\"outcome\":{\"_tag\":\"Done\",\"value\":19}}\n";
        var input: Io.Reader = .fixed(body);
        var output: [256]u8 = undefined;
        var writer: Io.Writer = .fixed(&output);
        var value = try runner.exchange(allocator, io, .standard, &input, &writer, handler, 16);
        if (value.value == .to) value.value.to.digest = @splat('q');
        return value;
    }
};

const Seat = struct {
    model_calls: usize = 0,
    fn service(seat: *Seat) author.Service {
        return .{ .context = seat, .author = call };
    }
    fn call(context: ?*anyopaque, _: Allocator, _: Io, input: author.Input) author.Error!author.Answer {
        const seat: *Seat = @ptrCast(@alignCast(context orelse return error.ResourceLimit));
        const slot = input.slot orelse return error.ResourceLimit;
        if (slot.key.scriptDigest.len != 0 or slot.key.link != 0 or slot.key.ordinal != seat.model_calls) return error.ResourceLimit;
        seat.model_calls += 1;
        if (seat.model_calls == 1) return .{ .output = "without a fence" };
        if (input.context.len != 2 or !std.mem.startsWith(u8, input.context[1], "[shape]")) return error.ResourceLimit;
        return .{ .output = "```zig\nfinish\n```" };
    }
};

const Blocked = struct {
    entered: Io.Event = .unset,
    release: Io.Event = .unset,
    calls: usize = 0,
    fn service(blocked: *Blocked) author.Service {
        return .{ .context = blocked, .author = call };
    }
    fn call(context: ?*anyopaque, _: Allocator, io: Io, _: author.Input) author.Error!author.Answer {
        const blocked: *Blocked = @ptrCast(@alignCast(context orelse return error.ResourceLimit));
        blocked.calls += 1;
        blocked.entered.set(io);
        try blocked.release.wait(io);
        return .{ .output = "```zig\nfinish\n```" };
    }
};

const guest_prefix =
    \\const std = @import("std");
    \\const sdk = @import("smithers");
    \\pub fn main(init: std.process.Init) !void {
    \\    var input: std.Io.Reader = .fixed("");
    \\    var output = std.Io.File.stdout().writerStreaming(init.io, &.{});
    \\    const client: sdk.Client = .{ .input = &input, .output = &output.interface };
;

const continuation = guest_prefix ++ "\n" ++
    \\    const next =
    \\        \\const std = @import("std");
    \\        \\const sdk = @import("smithers");
    \\        \\pub fn main(init: std.process.Init) !void {
    \\        \\    var input: std.Io.Reader = .fixed("");
    \\        \\    var out = std.Io.File.stdout().writerStreaming(init.io, &.{});
    \\        \\    const client: sdk.Client = .{ .input = &input, .output = &out.interface };
    \\        \\    try client.done(.{ .value = 17 });
    \\        \\}
    \\    ;
    \\    try client.to(next);
    \\}
;

pub fn runSandbox(allocator: Allocator, io: Io, sandbox: *const linux.Sandbox) !void {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const files: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var fixture: Fixture = .{ .approved = true };
    var catalog = try fixture.mount(allocator);
    defer catalog.deinit();
    var driver = fixture.newDriver(&catalog, files.service());
    driver.interpreter = sandbox.runnerService();
    var mock = try author.Mock.init(allocator, &.{"```zig\n" ++ continuation ++ "\n```"});
    defer mock.deinit();
    var entry = try author.link.Entry.init(allocator, "synthetic prompt", .standard, mock.service());
    defer entry.deinit();
    const runtime: lineage.Runtime = .{ .driver = &driver, .author_entry = &entry };
    const options: lineage.Options = .{ .id = "native-lineage", .goal = "return fixture data", .fuel = .{ .links = 4 } };
    _ = try runtime.start(allocator, io, options);
    const result = try runtime.drive(allocator, io, options.id, 4);
    try testing.expectEqual(.done, result.status);
    try testing.expectEqual(@as(u64, 1), result.counts.settled_calls);
    try testing.expectEqual(@as(u32, 3), result.counts.ended_links);
    var saved = try runtime.poll(allocator, io, options.id);
    defer saved.deinit();
    try testing.expectEqual(@as(i64, 17), saved.parsed.value.result.object.get("value").?.integer);
    const replay = try runtime.drive(allocator, io, options.id, 1);
    try testing.expectEqual(result, replay);
}
