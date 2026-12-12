const std = @import("std");
const native = @import("action_fact_events.zig");
const projection = @import("../journal/action_fact_projection.zig");
const call = @import("../journal/call_fact.zig");
const step_facts = @import("../journal/step_fact.zig");
const wire = @import("../journal/action_fact_wire.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const allocator = std.testing.allocator;
const expect = std.testing.expect;
const equal = std.testing.expectEqual;
const strings = std.testing.expectEqualStrings;
const expectError = std.testing.expectError;

const run = "control-run";
const execution = "native-execution";
const first_call = "cell-call-v1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const second_call = "cell-call-v1:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const step_id = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

test "action fact events prefer native receipts at the first telemetry position" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    var alive = true;
    defer if (alive) arena.deinit();
    const scratch = arena.allocator();
    const feed = [_]native.Event{
        try telemetry(scratch, 1, projection.call_started, first_call, "provisional first", null),
        try telemetry(scratch, 2, projection.call_started, second_call, "provisional second", null),
        try telemetry(scratch, 3, projection.call_settled, second_call, "incorrect", null),
        try nativeCall(scratch, 4, first_call, 1, .invoked, "first"),
        try nativeCall(scratch, 5, second_call, 2, .invoked, "second"),
        try nativeCall(scratch, 6, second_call, 2, .settled, "timeout"),
        try nativeCall(scratch, 7, first_call, 1, .settled, "done"),
        try nativeCall(scratch, 8, first_call, 1, .invoked, "conflict"),
        try nativeCall(scratch, 9, second_call, 2, .settled, "conflict"),
        try telemetry(scratch, 10, projection.call_settled, first_call, "late provisional", null),
    };
    var merged = try native.uniqueCallEvents(allocator, &feed);
    defer merged.deinit();
    var filter: native.Filter = .init(allocator);
    defer filter.deinit();
    const expected = [_]std.meta.Tag(native.Verdict){ .keep, .keep, .keep, .rewrite, .rewrite, .rewrite, .keep, .drop, .drop, .drop };
    for (feed, expected) |event, tag| {
        var result = try filter.push(event);
        defer result.deinit();
        try equal(tag, std.meta.activeTag(result));
    }
    arena.deinit();
    alive = false;

    try equal(@as(usize, 4), merged.events.len);
    const positions = [_]u53{ 1, 2, 3, 7 };
    const occurrence = [_]f64{ 4, 5, 6, 7 };
    for (merged.events, positions, occurrence) |event, position, at| {
        try equal(@as(?u53, position), event.sequence);
        try equal(@as(?f64, at), event.occurred_at_ms);
        try equal(@as(i64, 1), event.payload.object.get("callFactVersion").?.integer);
    }
    try strings("first", merged.events[0].payload.object.get("input").?.string);
    try strings("second", merged.events[1].payload.object.get("input").?.string);
    try strings("timeout", merged.events[2].payload.object.get("value").?.string);
    try strings("failure", merged.events[2].payload.object.get("outcome").?.string);
    try strings("done", merged.events[3].payload.object.get("value").?.string);
    try equal(@as(i64, 2), merged.events[2].payload.object.get("identity").?.object.get("ordinal").?.integer);
}

test "action fact events preserve checkpoint identity independently of conflicting call keys" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const first = try step(scratch, 1, projection.call_started, first_call, "first", .{});
    const duplicate = try step(scratch, 2, projection.call_started, first_call, "conflicting first", .{ .transport_generation = 4 });
    const conflicting = try step(scratch, 3, projection.call_started, second_call, "committed second", .{ .transport_generation = 5 });
    var normalized = (try projection.normalize(scratch, .{
        .kind = projection.bridge_event,
        .run_id = run,
        .sequence = 1,
        .payload = first.payload,
    })).?;
    defer normalized.deinit();
    const scope = normalized.value.payload.object.get("step").?;
    const late_telemetry = try telemetry(scratch, 4, projection.call_started, second_call, "provisional second", scope);
    const fresh_step = try step(scratch, 5, projection.call_started, first_call, "new generation", .{ .transport_generation = 7, .recorded_generation = 2 });
    const next_attempt = try step(scratch, 6, projection.call_started, first_call, "new attempt", .{ .attempt = 2 });
    const events = [_]native.Event{ first, duplicate, conflicting, late_telemetry, fresh_step, next_attempt };

    var result = try native.uniqueCallEvents(allocator, &events);
    defer result.deinit();
    try equal(@as(usize, 4), result.events.len);
    const expected_positions = [_]u53{ 1, 4, 5, 6 };
    for (result.events, expected_positions) |event, position| try equal(@as(?u53, position), event.sequence);
    try strings("first", field(result.events[0], "value"));
    try strings("committed second", field(result.events[1], "value"));
    try strings("new generation", field(result.events[2], "value"));
    try strings("new attempt", field(result.events[3], "value"));
    try equal(@as(i64, 2), result.events[2].payload.object.get("step").?.object.get("generation").?.integer);

    var filter: native.Filter = .init(allocator);
    defer filter.deinit();
    const tags = [_]std.meta.Tag(native.Verdict){ .keep, .drop, .drop, .keep, .keep, .keep };
    for (events, tags, 0..) |event, tag, index| {
        var delta = try filter.push(event);
        defer delta.deinit();
        try equal(tag, std.meta.activeTag(delta));
        if (index == 3) {
            try strings("committed second", field(delta.keep.value, "value"));
            try equal(@as(?u53, 4), delta.keep.value.sequence);
            try equal(@as(?f64, 3), delta.keep.value.occurred_at_ms);
        }
    }

    // The pinned incremental rule announces rewrite before considering the
    // replay occurrence. A fresh snapshot still discards that occurrence.
    var reversed: native.Filter = .init(allocator);
    defer reversed.deinit();
    try checkPush(&reversed, first, .keep);
    try checkPush(&reversed, late_telemetry, .keep);
    try checkPush(&reversed, conflicting, .rewrite);
    try checkPush(&reversed, conflicting, .drop);
}

test "action fact events keep ordinary events and step source positions without invented identities" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const first = try step(scratch, 1, "control.agent.turn-opened", null, "original", .{});
    const repeat = try step(scratch, 2, "control.agent.turn-opened", null, "replayed", .{ .transport_generation = 4 });
    const next_source = try step(scratch, 3, "control.agent.turn-opened", null, "fresh source", .{ .source_sequence = 1 });
    const next_generation = try step(scratch, 4, "control.agent.turn-opened", null, "fresh generation", .{ .transport_generation = 4, .recorded_generation = 1 });
    const legacy = try telemetry(scratch, 5, projection.call_started, null, "legacy", null);
    const unrelated = try telemetry(scratch, 6, "control.run.completed", first_call, "unrelated", null);
    var invalid = first;
    invalid.payload = try wire.record(scratch, &.{.{ "eventType", wire.text(step_facts.event_type) }});
    const inputs = [_]native.Event{ first, repeat, next_source, next_generation, legacy, legacy, unrelated, unrelated, invalid, invalid };

    const original_key = (try native.callEventKey(allocator, first)).?;
    defer allocator.free(original_key);
    const repeated_key = (try native.callEventKey(allocator, repeat)).?;
    defer allocator.free(repeated_key);
    const fresh_source = (try native.callEventKey(allocator, next_source)).?;
    defer allocator.free(fresh_source);
    const fresh_generation = (try native.callEventKey(allocator, next_generation)).?;
    defer allocator.free(fresh_generation);
    try strings(original_key, repeated_key);
    try expect(!std.mem.eql(u8, original_key, fresh_source));
    try expect(!std.mem.eql(u8, original_key, fresh_generation));
    try expect(try native.callEventKey(allocator, legacy) == null);
    try expect(try native.callEventKey(allocator, unrelated) == null);
    try expect(try native.callEventKey(allocator, invalid) == null);

    var batch = try native.uniqueCallEvents(allocator, &inputs);
    defer batch.deinit();
    try equal(@as(usize, 9), batch.events.len);
    try strings("original", field(batch.events[0], "value"));
    try strings("fresh source", field(batch.events[1], "value"));
    try strings("fresh generation", field(batch.events[2], "value"));
    try strings("legacy", field(batch.events[3], "value"));
    try strings("legacy", field(batch.events[4], "value"));
    try strings("control.run.completed", batch.events[5].kind.?);
    try strings(projection.bridge_event, batch.events[7].kind.?);
}

test "action fact events match exact scoped calls then only legacy starts" {
    const open: []const native.OpenCall = &.{
        .{ .flow_name = "write", .call_id = "identified", .scope = "left" },
        .{ .flow_name = "write", .scope = "left" },
        .{ .flow_name = "write" },
        .{ .flow_name = "write", .call_id = "identified", .scope = "right" },
        .{ .flow_name = "read", .scope = "left" },
    };
    try equal(@as(?usize, 3), native.openCallIndex(open, "identified", "read", "right"));
    try equal(@as(?usize, 0), native.openCallIndex(open, "identified", null, "left"));
    try equal(@as(?usize, 1), native.openCallIndex(open, "older-unidentified", "write", "left"));
    try equal(@as(?usize, null), native.openCallIndex(open, "older-unidentified", "write", "right"));
    try equal(@as(?usize, 2), native.openCallIndex(open, null, "write", null));
    try equal(@as(?usize, 1), native.openCallIndex(open, null, null, "left"));
    try equal(@as(?usize, 4), native.openCallIndex(open, null, "read", "left"));
    try equal(@as(?usize, null), native.openCallIndex(open, null, "nonmatching", "left"));

    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const absent: native.Event = .{ .payload = try wire.parse(scratch, "{\"step\":null}") };
    try expect(try native.callScope(allocator, absent) == null);
    const empty: native.Event = .{ .payload = try wire.parse(scratch, "{\"step\":{}}") };
    const blank = (try native.callScope(allocator, empty)).?;
    defer allocator.free(blank);
    try strings("[null,null,null,null,null,null,null]", blank);
    const historic: native.Event = .{ .payload = try wire.parse(scratch, "{\"step\":{\"scope\":{\"p\":9,\"8\":3,\"2\":1,\"01\":4},\"ask\":1.0,\"generation\":0}}") };
    const historic_key = (try native.callScope(allocator, historic)).?;
    defer allocator.free(historic_key);
    try strings("[null,null,null,1,null,{\"2\":1,\"8\":3,\"p\":9,\"01\":4},0]", historic_key);
    const reordered: native.Event = .{ .payload = try wire.parse(scratch, "{\"step\":{\"scope\":{\"01\":4,\"p\":9,\"2\":1,\"8\":3},\"ask\":1.0,\"generation\":0}}") };
    const different = (try native.callScope(allocator, reordered)).?;
    defer allocator.free(different);
    try expect(!std.mem.eql(u8, historic_key, different));

    const legacy = try @import("../canonical.zig").parseDocumentWith(allocator, "{\"step\":{\"scope\":\"\\ud800\"}}", .{ .lone_surrogates = .escape });
    var detached = kept: {
        defer legacy.deinit();
        const escaped: native.Event = .{ .payload = legacy.value };
        const escaped_key = (try native.callScope(allocator, escaped)).?;
        defer allocator.free(escaped_key);
        try strings("[null,null,null,null,null,\"\\ud800\",null]", escaped_key);
        var filter: native.Filter = .init(allocator);
        defer filter.deinit();
        break :kept try filter.push(escaped);
    };
    defer detached.deinit();
    try strings("\xed\xa0\x80", detached.keep.value.payload.object.get("step").?.object.get("scope").?.string);
}

test "action fact events resume raw prefix positions and advance over suppressed duplicates" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const telemetry_start = try telemetry(scratch, 10, projection.call_started, first_call, "provisional", null);
    const same_sequence = try telemetry(scratch, 10, "control.agent.output-written", null, "historical", null);
    const native_start = try nativeCall(scratch, 11, first_call, 1, .invoked, "durable");
    const native_repeat = try nativeCall(scratch, 11, first_call, 1, .invoked, "durable");
    const extra = try telemetry(scratch, 11, "control.agent.output-written", null, "new row", null);
    const past = try telemetry(scratch, 9, "control.agent.output-written", null, "out of order", null);
    const prefix = [_]native.Event{ telemetry_start, same_sequence };
    const after: native.Position = .{ .sequence = 10, .offset = 1 };
    try expectError(error.IncompleteCheckpoint, native.Follower.initAfter(allocator, &prefix, .{ .sequence = 10, .offset = 2 }));

    var follower = try native.Follower.initAfter(allocator, &prefix, after);
    defer follower.deinit();
    try equal(after, follower.cursor().?);
    try checkFollow(&follower, telemetry_start, .{ .sequence = 10, .offset = 0 }, null);
    try equal(after, follower.cursor().?);
    try checkFollow(&follower, same_sequence, after, null);
    try checkFollow(&follower, native_start, .{ .sequence = 11, .offset = 0 }, .rewrite);
    try checkFollow(&follower, native_repeat, .{ .sequence = 11, .offset = 1 }, .drop);
    try checkFollow(&follower, extra, .{ .sequence = 11, .offset = 2 }, .keep);
    try expectError(error.SequenceMovedBackward, follower.push(past));
    try expectError(error.MissingSequence, follower.push(.{}));
    try equal(native.Position{ .sequence = 11, .offset = 2 }, follower.cursor().?);

    // Resuming before the second expansion delivers that same-sequence suffix.
    var earlier = try native.Follower.initAfter(allocator, &prefix, .{ .sequence = 10, .offset = 0 });
    defer earlier.deinit();
    try checkFollow(&earlier, telemetry_start, .{ .sequence = 10, .offset = 0 }, null);
    try checkFollow(&earlier, same_sequence, .{ .sequence = 10, .offset = 1 }, .keep);

    var beginning: native.Follower = .init(allocator);
    defer beginning.deinit();
    var zero = extra;
    zero.sequence = 0;
    try checkFollow(&beginning, zero, .{ .sequence = 0, .offset = 0 }, .keep);
}

const Phase = enum { invoked, settled };

fn nativeCall(scratch: Allocator, sequence: u53, call_id: []const u8, ordinal: i64, phase: Phase, output: []const u8) !native.Event {
    const identity = try wire.record(scratch, &.{
        .{ "runId", wire.text(run) },          .{ "frame", wire.natural(2) },            .{ "cell", wire.text("cell") },
        .{ "ordinal", wire.natural(ordinal) }, .{ "declaration", wire.text("fixture") }, .{ "layers", try wire.parse(scratch, "[\"base\"]") },
    });
    var fields = try wire.record(scratch, &.{
        .{ "version", wire.natural(1) },     .{ "callId", wire.text(call_id) },        .{ "identity", identity },
        .{ "flowName", wire.text("write") }, .{ "phase", wire.text(@tagName(phase)) },
    });
    if (phase == .invoked) {
        try fields.object.put(scratch, "input", wire.text(output));
    } else {
        try fields.object.put(scratch, "outcome", wire.text(if (ordinal == 2) "failure" else "success"));
        try fields.object.put(scratch, "value", wire.text(output));
    }
    const source = try std.fmt.allocPrint(scratch, "call-fact-v1:{s}:{s}", .{ call_id, @tagName(phase) });
    return bridge(scratch, sequence, 0, 0, source, call.event_type, fields);
}

const StepOptions = struct {
    transport_generation: i64 = 0,
    recorded_generation: i64 = 0,
    source_sequence: i64 = 0,
    attempt: i64 = 1,
};

fn step(scratch: Allocator, sequence: u53, kind: []const u8, call_id: ?[]const u8, output: []const u8, options: StepOptions) !native.Event {
    const coordinates = try wire.record(scratch, &.{
        .{ "stepId", wire.text(step_id) },             .{ "executionId", wire.text(execution) }, .{ "action", wire.text("fixture") },
        .{ "attempt", wire.natural(options.attempt) }, .{ "ask", wire.natural(0) },              .{ "retry", wire.natural(1) },
        .{ "scope", wire.text("left") },
    });
    var body = try wire.record(scratch, &.{
        .{ "flowName", wire.text("write") }, .{ "value", wire.text(output) },
    });
    if (call_id) |key| try body.object.put(scratch, "callId", wire.text(key));
    const fact = try wire.record(scratch, &.{
        .{ "version", wire.natural(1) }, .{ "step", coordinates },          .{ "generation", wire.natural(options.recorded_generation) },
        .{ "frame", wire.natural(-1) },  .{ "ordinal", wire.natural(0) },   .{ "cell", wire.text("cell") },
        .{ "at", wire.natural(12) },     .{ "eventType", wire.text(kind) }, .{ "sourceSequence", wire.natural(options.source_sequence) },
        .{ "payload", body },
    });
    const source = try std.fmt.allocPrint(scratch, "step-fact-v1:{s}:{d}:0:1", .{ step_id, options.attempt });
    return bridge(scratch, sequence, options.transport_generation, options.source_sequence, source, step_facts.event_type, fact);
}

fn bridge(scratch: Allocator, sequence: u53, generation: i64, source_sequence: i64, source: []const u8, kind: []const u8, payload: Json) !native.Event {
    return .{
        .kind = projection.bridge_event,
        .run_id = run,
        .sequence = sequence,
        .occurred_at_ms = @floatFromInt(sequence),
        .payload = try wire.record(scratch, &.{
            .{ "version", wire.natural(1) },         .{ "executionId", wire.text(execution) },                  .{ "generation", wire.natural(generation) },
            .{ "sequence", wire.natural(sequence) }, .{ "emittedAtMs", wire.natural(@as(i64, sequence) * 10) }, .{ "sourceSequence", wire.natural(source_sequence) },
            .{ "sourceId", wire.text(source) },      .{ "eventType", wire.text(kind) },                         .{ "payload", payload },
        }),
    };
}

fn telemetry(scratch: Allocator, sequence: u53, kind: []const u8, call_id: ?[]const u8, output: []const u8, scope: ?Json) !native.Event {
    var payload = try wire.record(scratch, &.{ .{ "flowName", wire.text("write") }, .{ "value", wire.text(output) } });
    if (call_id) |id| try payload.object.put(scratch, "callId", wire.text(id));
    if (scope) |value| try payload.object.put(scratch, "step", value);
    return .{ .kind = kind, .run_id = run, .sequence = sequence, .occurred_at_ms = @floatFromInt(sequence), .payload = payload };
}

fn checkPush(filter: *native.Filter, event: native.Event, expected: std.meta.Tag(native.Verdict)) !void {
    var result = try filter.push(event);
    defer result.deinit();
    try equal(expected, std.meta.activeTag(result));
}

fn checkFollow(follower: *native.Follower, event: native.Event, position: native.Position, expected: ?std.meta.Tag(native.Verdict)) !void {
    var next = try follower.push(event);
    defer next.deinit();
    try equal(position, next.position);
    const got = if (next.verdict) |verdict| std.meta.activeTag(verdict) else null;
    try equal(expected, got);
}

fn field(event: native.Event, name: []const u8) []const u8 {
    const value = event.payload.object.get(name).?;
    return value.string;
}
