const std = @import("std");
const journal = @import("model.zig");
const native = @import("execution_fact.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const allocator = std.testing.allocator;
const expect = std.testing.expect;
const equal = std.testing.expectEqual;
const strings = std.testing.expectEqualStrings;

test "execution fact replays sparse wait resume intent and terminal decisions from committed payloads" {
    var fixture: std.heap.ArenaAllocator = .init(allocator);
    defer fixture.deinit();
    const scratch = fixture.allocator();
    var pending: native.Observation = row("root");
    var running = pending;
    running.status = .running;
    running.started_at_ms = 2;
    var parked = running;
    parked.status = .suspended;
    parked.waiting = .{ .reason = "approval", .wake_at_ms = null, .token_digest = "digest" };
    var requested = parked;
    requested.cancel_requested_at_ms = 9;
    var terminal = requested;
    terminal.status = .cancelled;
    terminal.waiting = null;
    terminal.finished_at_ms = 10;
    const positions = [_]i64{ 0, 2, 4, 5, 7, 9 };
    const stages = [_]native.Observation{ pending, running, parked, running, requested, terminal };
    var retained: [stages.len]native.ParsedInput = undefined;
    var count: usize = 0;
    defer for (retained[0..count]) |*item| item.deinit();
    var inputs: [stages.len + 1]native.Input = undefined;
    for (stages, positions, 0..) |stage, seq, index| {
        const fact = try entry(scratch, stage, seq, 0, .created);
        const payload = try std.json.Stringify.valueAlloc(allocator, fact.payload, .{});
        defer allocator.free(payload);
        retained[index] = try native.parseEntry(allocator, journalRow(@intCast(seq), payload), 0);
        count += 1;
        inputs[index] = retained[index].value;
    }
    inputs[stages.len] = inputs[stages.len - 1];
    const observed: native.View = .{ .root = terminal, .current = terminal };
    var result = try native.fold(allocator, &inputs, "root", observed);
    defer result.deinit();
    for (retained[0..count]) |*item| item.deinit();
    count = 0;

    const settled = result.value;
    try expect(native.equal(terminal, settled.view.?.root));
    try expect(native.equal(terminal, settled.view.?.current));
    try expect(settled.view.?.human_waits == null);
    try equal(.events, settled.provenance.source);
    try strings("root", settled.provenance.root_execution_id);
    try strings("root", settled.provenance.current_execution_id.?);
    try equal(@as(?i64, 0), settled.provenance.generation);
    try equal(@as(?native.Baseline, .created), settled.provenance.baseline);
    try equal(@as(?i64, 0), settled.provenance.from_sequence);
    try equal(@as(?i64, 9), settled.provenance.through_sequence);
    try equal(@as(?i64, 9), settled.view.?.current.cancel_requested_at_ms);

    pending.created_at_ms = 19;
    try expect(!native.equal(pending, settled.view.?.root));
    try std.testing.expectError(error.InvalidEnvelope, native.parseEntry(allocator, journalRow(0, "{legacy-torn"), 0));
}

test "execution fact distinguishes generation boundaries omissions and diagnostics" {
    var fixture: std.heap.ArenaAllocator = .init(allocator);
    defer fixture.deinit();
    const scratch = fixture.allocator();
    const initial = try entry(scratch, row("root"), 0, 0, .created);
    const observed: native.View = .{ .root = row("root"), .current = row("root") };
    var gap: native.Input = .{ .execution_id = "root", .generation = null, .sequence = -1, .event_type = native.bridge_gap, .gap = true };
    try origin(&.{ initial, gap }, observed, .unverified_observation);
    var missing_generation = initial;
    missing_generation.generation = null;
    try origin(&.{missing_generation}, observed, .legacy_observation);
    var unknown_generation = initial;
    unknown_generation.generation = 1;
    unknown_generation.sequence = 3;
    unknown_generation.payload = .null;
    try origin(&.{ initial, unknown_generation }, observed, .unverified_observation);
    gap.generation = 2;
    var recovered = try native.fold(allocator, &.{ initial, gap, try entry(scratch, row("root"), 84, 2, .created), initial }, "root", null);
    defer recovered.deinit();
    try equal(.events, recovered.value.provenance.source);
    try equal(@as(?native.Baseline, .legacy), recovered.value.provenance.baseline);
    try equal(@as(?i64, 2), recovered.value.provenance.generation);
    try equal(@as(?i64, 84), recovered.value.provenance.from_sequence);
    try equal(@as(?i64, 84), recovered.value.provenance.through_sequence);

    var diagnostic = initial;
    diagnostic.sequence = 5;
    diagnostic.payload = try parse(scratch, "{\"decision\":\"lease-reconfirmed\",\"unconfirmedMs\":25000}");
    try origin(&.{ initial, diagnostic }, observed, .events);
    diagnostic.payload = try parse(scratch, "{\"decision\":[[\"wake-scheduled\"]]}");
    try origin(&.{ initial, diagnostic }, observed, .events);
    diagnostic.payload = try parse(scratch, "{\"decision\":\"interrupt-released\"}");
    try origin(&.{ initial, diagnostic }, observed, .unverified_observation);
    diagnostic.event_type = native.interrupted;
    diagnostic.payload = .null;
    try origin(&.{ initial, diagnostic }, observed, .unverified_observation);
    diagnostic.event_type = native.run_decision;
    diagnostic.payload = try parse(scratch, "{\"executionFact\":{\"version\":1,\"unavailable\":\"invalid-observation\"}}");
    try origin(&.{ initial, diagnostic }, observed, .unverified_observation);
    diagnostic.payload = try parse(scratch, "{\"executionFact\":{\"version\":2}}");
    try origin(&.{ initial, diagnostic }, observed, .unverified_observation);
    var fact = try entry(scratch, row("root"), 9, 0, .created);
    fact.event_type = "foreign";
    try origin(&.{ initial, fact }, observed, .unverified_observation);
    fact = try entry(scratch, row("root"), 9, 0, .created);
    fact.event_type = native.interrupted;
    try origin(&.{ initial, fact }, observed, .events);
    fact.execution_id = "foreign";
    // A foreign stream cannot author a fact for the requested execution.
    try origin(&.{fact}, observed, .legacy_observation);
    try origin(&.{}, observed, .legacy_observation);
}

test "execution fact preserves logical root and verifies attached questions by identity" {
    var fixture: std.heap.ArenaAllocator = .init(allocator);
    defer fixture.deinit();
    const scratch = fixture.allocator();
    var root = modern(row("root"));
    root.status = .completed;
    var round = modern(row("round"));
    round.round_ordinal = 1;
    round.parent_run_id = "root";
    round.status = .running;
    var first = child("A-child", "round");
    first.waiting.?.request = try parse(scratch, "{\"kind\":\"ask\",\"title\":\"Which service?\",\"data\":[1,null,true]}");
    var second = child("a-child", "A-child");
    var detached = child("detached", "round");
    detached.parent_policy = .detach;
    const beyond_detached = child("detached-child", "detached");
    var unrelated = child("unrelated", "other-root");
    unrelated.round_ordinal = 88;
    const events: []const native.Input = &.{
        try entry(scratch, root, 2, 0, .legacy),
        try entry(scratch, second, 4, 0, .created),
        try entry(scratch, detached, 2, 0, .created),
        try entry(scratch, round, 7, 0, .created),
        try entry(scratch, first, 1, 0, .created),
        try entry(scratch, beyond_detached, 1, 0, .created),
        try entry(scratch, unrelated, 1, 0, .created),
    };
    var other_order = first;
    other_order.waiting.?.request = try parse(scratch, "{\"data\":[1.0,null,true],\"title\":\"Which service?\",\"kind\":\"ask\"}");
    const observed: native.View = .{ .root = root, .current = round, .human_waits = &.{ second, other_order } };
    var replay = try native.fold(allocator, events, "root", observed);
    defer replay.deinit();
    try equal(.events, replay.value.provenance.source);
    try equal(@as(?native.Source, .events), replay.value.provenance.human_waits);
    try equal(@as(?native.Baseline, .legacy), replay.value.provenance.baseline);
    try strings("root", replay.value.view.?.root.execution_id);
    try strings("round", replay.value.view.?.current.execution_id);
    try strings("A-child", replay.value.view.?.human_waits.?[0].execution_id);
    try strings("a-child", replay.value.view.?.human_waits.?[1].execution_id);
    const sources = replay.value.provenance.human_wait_sources.?;
    try equal(@as(usize, 3), sources.len);
    try strings("round", sources[0].execution_id);
    try strings("A-child", sources[1].execution_id);
    try strings("a-child", sources[2].execution_id);
    try equal(@as(i64, 7), sources[0].through_sequence);

    var wrong = observed;
    wrong.human_waits = &.{ first, first };
    try origin(events, wrong, .unverified_observation);
    first.waiting.?.request = try parse(scratch, "{\"title\":\"Different question\"}");
    wrong.human_waits = &.{ first, second };
    try origin(events, wrong, .unverified_observation);
    const gap: native.Input = .{ .execution_id = "detached", .sequence = -1, .generation = 0, .gap = true, .event_type = native.bridge_gap };
    const missing = try std.mem.concat(scratch, native.Input, &.{ events, &.{gap} });
    try origin(missing, observed, .unverified_observation);

    second.status = .completed;
    second.waiting = null;
    const later = try entry(scratch, second, 5, 0, .created);
    const advanced = try std.mem.concat(scratch, native.Input, &.{ events, &.{later} });
    var done = try native.fold(allocator, advanced, "root", null);
    defer done.deinit();
    try equal(@as(usize, 1), done.value.view.?.human_waits.?.len);
    try strings("A-child", done.value.view.?.human_waits.?[0].execution_id);
}

test "execution fact legacy tree coverage starts only after complete extension and recovers after gap" {
    var fixture: std.heap.ArenaAllocator = .init(allocator);
    defer fixture.deinit();
    const scratch = fixture.allocator();
    const old = row("root");
    const initial = try entry(scratch, old, 0, 0, .created);
    var result = try native.fold(allocator, &.{initial}, "root", .{ .root = old, .current = old, .human_waits = &.{} });
    defer result.deinit();
    try equal(.unverified_observation, result.value.provenance.source);
    try equal(@as(?native.Source, .legacy_observation), result.value.provenance.human_waits);
    const upgraded = modern(old);
    const complete = try entry(scratch, upgraded, 2, 0, .created);
    var covered = try native.fold(allocator, &.{ initial, complete }, "root", .{ .root = upgraded, .current = upgraded, .human_waits = &.{} });
    defer covered.deinit();
    try equal(.events, covered.value.provenance.source);
    const wait_source = covered.value.provenance.human_wait_sources.?[0];
    try equal(.legacy, wait_source.baseline);
    try equal(@as(i64, 2), wait_source.from_sequence);
    try equal(@as(i64, 2), wait_source.through_sequence);
    try equal(@as(?native.Baseline, .created), covered.value.provenance.baseline);

    var gap = complete;
    gap.gap = true;
    const resumed = try entry(scratch, upgraded, 5, 0, .created);
    var recovered = try native.fold(allocator, &.{ initial, complete, gap, resumed }, "root", null);
    defer recovered.deinit();
    try equal(.events, recovered.value.provenance.source);
    try equal(@as(?native.Baseline, .legacy), recovered.value.provenance.baseline);
    try equal(@as(i64, 5), recovered.value.provenance.human_wait_sources.?[0].from_sequence);

    var partial = upgraded;
    partial.waiting = .{ .reason = "approval", .wake_at_ms = null, .token_digest = "digest", .point = .null };
    var withdrawn = try native.fold(allocator, &.{ complete, try entry(scratch, partial, 6, 0, .created) }, "root", null);
    defer withdrawn.deinit();
    try equal(.unverified_observation, withdrawn.value.provenance.source);
    try expect(withdrawn.value.view == null);
}

test "execution fact uses UTF-16 sibling order and includes depth 64 only" {
    var fixture: std.heap.ArenaAllocator = .init(allocator);
    defer fixture.deinit();
    const scratch = fixture.allocator();
    var events: std.ArrayList(native.Input) = .empty;
    try events.append(scratch, try entry(scratch, modern(row("root")), 0, 0, .created));
    for ([_][]const u8{ "child-\u{e000}", "child-z", "child-\u{10000}" }) |id|
        try events.append(scratch, try entry(scratch, child(id, "root"), 1, 0, .created));
    var following: []const u8 = "root";
    for (1..66) |depth| {
        const id = try std.fmt.allocPrint(scratch, "tail-{d}", .{depth});
        var next = child(id, following);
        if (depth < 64) next.waiting = null;
        try events.append(scratch, try entry(scratch, next, 1, 0, .created));
        following = id;
    }
    var result = try native.fold(allocator, events.items, "root", null);
    defer result.deinit();
    try equal(.events, result.value.provenance.source);
    const waits = result.value.view.?.human_waits.?;
    try equal(@as(usize, 4), waits.len);
    try strings("child-z", waits[0].execution_id);
    try strings("child-\u{10000}", waits[1].execution_id);
    try strings("child-\u{e000}", waits[2].execution_id);
    try strings("tail-64", waits[3].execution_id);
    try equal(@as(usize, 68), result.value.provenance.human_wait_sources.?.len);
}

test "execution fact control bridge admits explicit roots and preserves missing or corrupt coverage" {
    var fixture: std.heap.ArenaAllocator = .init(allocator);
    defer fixture.deinit();
    const scratch = fixture.allocator();
    const root = row("root");
    const observed: native.View = .{ .root = root, .current = root };
    const bound: native.BridgeEvent = .{
        .run_id = "control",
        .kind = native.bridge_bound,
        .payload = try parse(scratch, "{\"version\":1,\"controlRunId\":\"control\",\"executionId\":\"root\"}"),
    };
    const input = try entry(scratch, root, 2, 0, .created);
    const copied = try bridge(scratch, input);
    try bridgeOrigin(&.{ bound, copied }, observed, .events);
    try bridgeOrigin(&.{copied}, observed, .legacy_observation);
    try expect(try native.foldControl(allocator, &.{copied}, "control", null) == null);
    var bad = bound;
    bad.run_id = "foreign-control";
    try expect(try native.foldControl(allocator, &.{ bad, copied }, "control", null) == null);
    for ([_][]const u8{
        "null",                                                                       "[]",                                                                "{}",
        "{\"version\":2,\"controlRunId\":\"control\",\"executionId\":\"root\"}",      "{\"version\":1,\"controlRunId\":\"control\",\"executionId\":\"\"}", "{\"version\":1,\"controlRunId\":\"other\",\"executionId\":\"root\"}",
        "{\"version\":1,\"controlRunId\":\"control\",\"executionId\":\"different\"}",
    }) |candidate| {
        bad = bound;
        bad.payload = try parse(scratch, candidate);
        try bridgeOrigin(&.{ bound, copied, bad }, observed, .unverified_observation);
    }
    var foreign = observed;
    foreign.root.execution_id = "other";
    try bridgeOrigin(&.{ bound, copied }, foreign, .unverified_observation);

    for ([_][]const u8{
        "{}",
        "{\"version\":2,\"executionId\":\"root\"}",
        "{\"version\":1,\"executionId\":\"root\",\"generation\":-1,\"sequence\":3}",
        "{\"version\":1,\"executionId\":\"root\",\"generation\":1.5,\"sequence\":3}",
    }) |candidate| {
        bad = copied;
        bad.payload = try parse(scratch, candidate);
        try bridgeOrigin(&.{ bound, copied, bad }, observed, .unverified_observation);
    }
    bad = .{ .run_id = "control", .kind = native.bridge_gap, .payload = try parse(scratch, "{\"executionId\":\"root\"}") };
    var gapped = (try native.foldControl(allocator, &.{ bound, bad }, "control", observed)).?;
    defer gapped.deinit();
    try equal(.unverified_observation, gapped.value.provenance.source);
    try equal(@as(?i64, -1), gapped.value.provenance.generation);
    try equal(@as(?i64, -1), gapped.value.provenance.through_sequence);
}

test "execution fact wire distinguishes omitted nullable extensions and compares JSON values" {
    var fixture: std.heap.ArenaAllocator = .init(allocator);
    defer fixture.deinit();
    const scratch = fixture.allocator();
    var waiting = child("child", "root");
    waiting.waiting.?.request = try parse(scratch, "{\"answer\":[1,1729382256910270464,{\"left\":false,\"right\":null}]}");
    const decoded = try native.parseObservation(try observationJson(scratch, waiting));
    try expect(native.equal(waiting, decoded));
    var reordered = waiting;
    reordered.waiting.?.request = try parse(scratch, "{\"answer\":[1.0,1.7293822569102705e18,{\"right\":null,\"left\":false}]}");
    try expect(native.equal(waiting, reordered));
    reordered.waiting.?.request = try parse(scratch, "{\"answer\":{\"0\":1,\"1\":2,\"2\":3}}");
    try expect(!native.equal(waiting, reordered));
    reordered.waiting.?.request = try parse(scratch, "{\"answer\":[1,2]}");
    try expect(!native.equal(waiting, reordered));
    reordered.waiting.?.request = null;
    waiting.waiting.?.request = .null;
    try expect(!native.equal(waiting, reordered));
    reordered.waiting.?.request = .null;
    reordered.waiting.?.point = .absent;
    waiting.waiting.?.point = .null;
    try expect(!native.equal(waiting, reordered));
    try expect((try native.parseObservation(try observationJson(scratch, waiting))).waiting.?.request.? == .null);

    var invalid = try observationJson(scratch, waiting);
    _ = invalid.object.orderedRemove("startedAtMs");
    try std.testing.expectError(error.InvalidObservation, native.parseObservation(invalid));
    invalid = try observationJson(scratch, waiting);
    try invalid.object.put(scratch, "treeVersion", .{ .integer = 2 });
    try std.testing.expectError(error.InvalidObservation, native.parseObservation(invalid));
    invalid = try observationJson(scratch, waiting);
    try invalid.object.put(scratch, "parentPolicy", .null);
    try std.testing.expectError(error.InvalidObservation, native.parseObservation(invalid));
    invalid = try observationJson(scratch, waiting);
    try invalid.object.put(scratch, "executionId", str("alias\x00postfix"));
    try std.testing.expectError(error.InvalidObservation, native.parseObservation(invalid));
    invalid = try observationJson(scratch, waiting);
    try invalid.object.put(scratch, "roundOrdinal", .{ .integer = 9007199254740992 });
    try std.testing.expectError(error.InvalidObservation, native.parseObservation(invalid));
    invalid = try observationJson(scratch, waiting);
    try invalid.object.put(scratch, "owner", str("ignored unknown wire field"));
    try expect(native.equal(waiting, try native.parseObservation(invalid)));
    try equal(.invalid_observation, try native.parseUnavailableFact(try parse(scratch, "{\"version\":1,\"unavailable\":\"invalid-observation\"}")));
    try std.testing.expectError(error.InvalidFact, native.parseUnavailableFact(try parse(scratch, "{\"version\":2,\"unavailable\":\"invalid-observation\"}")));
    const root = try observationJson(scratch, row("root"));
    var view_json = try object(scratch, &.{ .{ "root", root }, .{ "current", root } });
    try expect((try native.parseView(scratch, view_json)).human_waits == null);
    try view_json.object.put(scratch, "humanWaits", .{ .array = .init(scratch) });
    try equal(@as(usize, 0), (try native.parseView(scratch, view_json)).human_waits.?.len);
    try view_json.object.put(scratch, "humanWaits", .null);
    try std.testing.expectError(error.InvalidView, native.parseView(scratch, view_json));
}

fn entry(scratch: Allocator, value: native.Observation, seq: i64, generation: i64, baseline: native.Baseline) !native.Input {
    return .{
        .execution_id = value.execution_id,
        .generation = generation,
        .sequence = seq,
        .event_type = native.run_decision,
        .payload = try object(scratch, &.{
            .{ "decision", str("created") },
            .{ "executionFact", try object(scratch, &.{
                .{ "version", integer(1) },
                .{ "baseline", str(@tagName(baseline)) },
                .{ "observation", try observationJson(scratch, value) },
            }) },
        }),
    };
}

fn bridge(scratch: Allocator, input: native.Input) !native.BridgeEvent {
    return .{
        .run_id = "control",
        .kind = native.bridge_event,
        .payload = try object(scratch, &.{
            .{ "version", integer(1) },
            .{ "executionId", str(input.execution_id) },
            .{ "generation", integer(input.generation) },
            .{ "sequence", integer(input.sequence) },
            .{ "eventType", str(input.event_type) },
            .{ "payload", input.payload },
        }),
    };
}

fn observationJson(scratch: Allocator, value: native.Observation) !Json {
    var waiting: Json = .null;
    if (value.waiting) |wait| {
        waiting = try object(scratch, &.{
            .{ "reason", str(wait.reason) },
            .{ "wakeAtMs", integer(wait.wake_at_ms) },
            .{ "tokenDigest", text(wait.token_digest) },
        });
        switch (wait.point) {
            .absent => {},
            .null => try waiting.object.put(scratch, "point", .null),
            .named => |point| try waiting.object.put(scratch, "point", str(point)),
        }
        if (wait.request) |request| try waiting.object.put(scratch, "request", request);
    }
    var result = try object(scratch, &.{
        .{ "executionId", str(value.execution_id) },
        .{ "flowName", str(value.flow_name) },
        .{ "status", str(@tagName(value.status)) },
        .{ "createdAtMs", integer(value.created_at_ms) },
        .{ "startedAtMs", integer(value.started_at_ms) },
        .{ "finishedAtMs", integer(value.finished_at_ms) },
        .{ "parentRunId", text(value.parent_run_id) },
        .{ "lineageId", str(value.lineage_id) },
        .{ "roundOrdinal", integer(value.round_ordinal) },
        .{ "cancelRequestedAtMs", integer(value.cancel_requested_at_ms) },
        .{ "waiting", waiting },
    });
    if (value.tree_version) |version| try result.object.put(scratch, "treeVersion", integer(version));
    if (value.parent_policy) |policy| try result.object.put(scratch, "parentPolicy", str(@tagName(policy)));
    return result;
}

fn row(id: []const u8) native.Observation {
    return .{
        .execution_id = id,
        .flow_name = "agent/run",
        .status = .pending,
        .created_at_ms = 1,
        .started_at_ms = null,
        .finished_at_ms = null,
        .parent_run_id = null,
        .lineage_id = "root",
        .round_ordinal = 0,
        .cancel_requested_at_ms = null,
        .waiting = null,
    };
}

fn modern(source: native.Observation) native.Observation {
    var value = source;
    value.tree_version = 1;
    value.parent_policy = .cancel;
    return value;
}

fn child(id: []const u8, parent: []const u8) native.Observation {
    var value = modern(row(id));
    value.status = .suspended;
    value.parent_run_id = parent;
    value.lineage_id = id;
    value.waiting = .{
        .reason = "approval",
        .wake_at_ms = null,
        .token_digest = "digest",
        .point = .{ .named = id },
        .request = .null,
    };
    return value;
}

fn object(scratch: Allocator, pairs: []const struct { []const u8, Json }) !Json {
    var fields: std.json.ObjectMap = .{};
    for (pairs) |pair| try fields.put(scratch, pair[0], pair[1]);
    return .{ .object = fields };
}

fn parse(scratch: Allocator, bytes: []const u8) !Json {
    return std.json.parseFromSliceLeaky(Json, scratch, bytes, .{});
}

fn str(value: []const u8) Json {
    return .{ .string = value };
}

fn text(value: ?[]const u8) Json {
    return if (value) |present| str(present) else .null;
}

fn integer(value: ?i64) Json {
    return if (value) |number| .{ .integer = number } else .null;
}

fn journalRow(seq: u64, payload: []const u8) journal.Entry {
    return .{
        .run_id = "root",
        .event_type = native.run_decision,
        .seq = seq,
        .source_id = "producer",
        .source_seq = seq,
        .event_id = "fixture",
        .emitted_at_ms = 1,
        .payload_json = payload,
        .meta_json = "{}",
    };
}

fn origin(inputs: []const native.Input, observed: native.View, source: native.Source) !void {
    var result = try native.fold(allocator, inputs, "root", observed);
    defer result.deinit();
    try equal(source, result.value.provenance.source);
}

fn bridgeOrigin(events: []const native.BridgeEvent, observed: native.View, source: native.Source) !void {
    var result = (try native.foldControl(allocator, events, "control", observed)).?;
    defer result.deinit();
    try equal(source, result.value.provenance.source);
}
