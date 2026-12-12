//! Committed source projection over two disposable journals.
const std = @import("std");
const database = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const native = @import("../journal_upstream_store.zig");
const migrations = @import("../journal_upstream_sql.zig");
const archive = @import("../time_travel/archive_migrations.zig");
const journal = @import("../journal.zig");
const projection = @import("engine_projection.zig");
const wire = @import("engine_projection_wire.zig");
const action_fact = @import("action_fact_projection.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const testing = std.testing;
const expect = testing.expect;
const equal = testing.expectEqual;
const strings = testing.expectEqualStrings;
const scope: projection.Binding = .{ .control_run_id = "control-fixture", .execution_id = "native-root" };
const binding_id = "engine-projection:183ad6662aff3790199034a84986d040225ca9331db0e1d1ae36639e09422487";
const producer_id = "engine-projection:3eef93a31cacdfeddd1e7df2e8ef9285ba624b4e49dd5d4672c1c3e28cede300";
const next_producer = "engine-projection:b7e85fbfb1c44b1df0c6e6fdbae99be6fad5cc28837ee9d98041710f8222f490";
const rewind_id = "engine-projection:0777997f1babf167c843956eb073c4284beb52ab1711cf7ef29425ac99a9c1d6";
const read_failure_id = "engine-projection:e38036073e9c3cf0c3b16980a40ead3ab5d5433b117d12f7bba61d6dd49fc028";
const compacted_id = "engine-projection:ae7205fe05587147a89b45ae0873aa903a49d55b8f671aa5885b773300afba94";
const invalid_event_id = "engine-projection:1e97d6eeb5da49d4b75a447439b475fa16009ceba628b58cde0d21dec3dfcc84";
const call_id = "cell-call-v1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

test "engine projection producer keys match the ordered pinned SHA-256 tuples" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    try strings(binding_id, (try wire.binding(allocator, .standard, scope)).source_id);
    try strings(producer_id, try wire.copiedSource(allocator, .standard, scope, .{}));
    try strings(next_producer, try wire.copiedSource(allocator, .standard, scope, .{ .value = 1 }));
    try strings(rewind_id, (try wire.gap(allocator, .standard, scope, 1, .{ .rewound = -1 })).source_id);
    try strings(read_failure_id, (try wire.gap(allocator, .standard, scope, null, .{
        .generation_read = .{ .code = .read_failed, .last = null, .after = -1 },
    })).source_id);
    try strings("engine-projection:ef35182df08e203acff04183498cccfcf71adbdc53ea8394fda975edc2b5f28f", (try wire.binding(allocator, .standard, .{
        .control_run_id = "control🧪\x01",
        .execution_id = "native\nroot",
    })).source_id);
}

test "engine projection discards a page that crosses a generation change and refuses an unauthorized pair" {
    const allocator = testing.allocator;
    const io = testing.io;
    var fixture: Fixture = .{ .rewrite_during_read = true, .allowed = false };
    var destination = journal.MemoryStore.init(allocator);
    defer destination.deinit();
    const sink: projection.JournalDestination = .{ .control = journalOf(io, &destination) };
    fixture.destination = sink.service();
    var bridge = try projection.Projector.init(allocator, fixture.options());
    defer bridge.deinit();

    try testing.expectError(error.FenceLost, bridge.catchUp(io, 1));
    try equal(@as(usize, 0), fixture.pages);
    try equal(@as(usize, 0), fixture.generations);
    try expect((try sink.control.head(scope.control_run_id)).max_seq == null);
    fixture.allowed = true;
    const pending = try bridge.catchUp(io, 1);
    try equal(.pending, pending.status);
    try expect(pending.position == null);
    const complete = try bridge.catchUp(io, 1);
    try equal(.drained, complete.status);
    try equal(@as(u53, 1), complete.position.?.generation.value);
    try equal(@as(?u64, 3), complete.position.?.sequence);

    var result = try sink.control.entries(allocator, .{ .run_id = scope.control_run_id, .limit = 16 });
    defer result.deinit();
    try equal(@as(usize, 4), result.entries.len);
    try strings(binding_id, result.entries[0].source_id);
    try strings(rewind_id, result.entries[1].source_id);
    try strings(next_producer, result.entries[2].source_id);
    try strings(next_producer, result.entries[3].source_id);
    try equal(@as(u64, 1), result.entries[2].source_seq);
    try equal(@as(u64, 3), result.entries[3].source_seq);
    try expect(std.mem.indexOf(u8, result.entries[2].payload_json, "\"record\":\"after\"") != null);
    try expect(std.mem.indexOf(u8, result.entries[2].payload_json, "before") == null);
}

test "engine projection keeps omission evidence and resumes a failed generation read without inventing one" {
    const allocator = testing.allocator;
    const io = testing.io;
    var fixture: Fixture = .{ .fail_generation = true, .reject_sequence = 3 };
    var destination = journal.MemoryStore.init(allocator);
    defer destination.deinit();
    const sink: projection.JournalDestination = .{ .control = journalOf(io, &destination) };
    fixture.destination = sink.service();
    var bridge = try projection.Projector.init(allocator, fixture.options());
    defer bridge.deinit();

    try testing.expectError(error.ReadFailed, bridge.catchUp(io, 1));
    try expect(bridge.position == null);
    try equal(@as(usize, 0), fixture.pages);
    fixture.compacted = true;
    const pending = try bridge.catchUp(io, 1);
    try equal(.pending, pending.status);
    try equal(@as(?u64, 2), pending.position.?.sequence);
    const complete = try bridge.catchUp(io, 1);
    try equal(@as(?u64, 3), complete.position.?.sequence);
    try equal(.drained, complete.status);

    var result = try sink.control.entries(allocator, .{ .run_id = scope.control_run_id, .limit = 16 });
    defer result.deinit();
    try equal(@as(usize, 4), result.entries.len);
    try strings(read_failure_id, result.entries[1].source_id);
    try strings(compacted_id, result.entries[2].source_id);
    try strings(invalid_event_id, result.entries[3].source_id);
    const unknown = try parseEntry(allocator, result.entries[1]);
    defer unknown.deinit();
    try equal(.null, std.meta.activeTag(unknown.value.object.get("generation").?));
    try equal(.null, std.meta.activeTag(unknown.value.object.get("lastObservedGeneration").?));
    try strings("source-generation", unknown.value.object.get("phase").?.string);
}

test "engine projection rejects a foreign page and will not advance a pending destination receipt" {
    const allocator = testing.allocator;
    const io = testing.io;
    var fixture: Fixture = .{ .foreign = true };
    var destination = journal.MemoryStore.init(allocator);
    defer destination.deinit();
    const sink: projection.JournalDestination = .{ .control = journalOf(io, &destination) };
    fixture.destination = sink.service();
    var bridge = try projection.Projector.init(allocator, fixture.options());
    defer bridge.deinit();

    try testing.expectError(error.DecodeFailed, bridge.catchUp(io, 1));
    try expect(bridge.position == null);
    try equal(@as(?u64, 0), (try sink.control.head(scope.control_run_id)).max_seq);
    fixture.foreign = false;
    fixture.pending = true;
    try testing.expectError(error.ProjectionFailed, bridge.catchUp(io, 1));
    try expect(bridge.position == null);
    fixture.pending = false;
    try equal(.drained, (try bridge.catchUp(io, 1)).status);

    var result = try sink.control.entries(allocator, .{ .run_id = scope.control_run_id, .limit = 16 });
    defer result.deinit();
    try equal(@as(usize, 3), result.entries.len);
    try expect(std.mem.indexOf(u8, result.entries[1].payload_json, "prefix-lookalike") == null);
}

test "engine projection rechecks the granted pair after the prepublication observer" {
    const allocator = testing.allocator;
    const io = testing.io;
    var fixture: Fixture = .{ .revoke_on_observe = true };
    var destination = journal.MemoryStore.init(allocator);
    defer destination.deinit();
    const sink: projection.JournalDestination = .{ .control = journalOf(io, &destination) };
    fixture.destination = sink.service();
    var bridge = try projection.Projector.init(allocator, fixture.options());
    defer bridge.deinit();

    try testing.expectError(error.FenceLost, bridge.catchUp(io, 1));
    try expect(bridge.position == null);
    try equal(@as(?u64, 0), (try sink.control.head(scope.control_run_id)).max_seq);
    fixture.allowed = true;
    fixture.revoke_on_observe = false;
    try equal(.drained, (try bridge.catchUp(io, 1)).status);
    try equal(@as(?u64, 2), (try sink.control.head(scope.control_run_id)).max_seq);
}

/// Uses independently opened engine and Control journals in disposable SQLite connections.
pub fn runSqlite(allocator: Allocator, io: Io, library_path: []const u8) !void {
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var engine = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer engine.close() catch |err| std.log.err("fixture engine close failed: {t}", .{err});
    var control = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer control.close() catch |err| std.log.err("fixture Control close failed: {t}", .{err});
    const observer: database.WriteObserver = .{ .context = null, .event = observeDatabase };
    var engine_writer: database.DurableWriter = .{ .client = engine.service(), .io = io, .allocator = allocator, .observer = observer };
    var control_writer: database.DurableWriter = .{ .client = control.service(), .io = io, .allocator = allocator, .observer = observer };
    var engine_migrations = try migrations.run(allocator, &engine_writer);
    defer engine_migrations.deinit();
    var control_migrations = try migrations.run(allocator, &control_writer);
    defer control_migrations.deinit();
    try engine_writer.write(.{ .context = null, .run = archive.initialize });

    const source: native.Store = .{ .writer = &engine_writer, .consensus = .sql };
    var now: u64 = 45;
    const deps: native.AppendServices = .{ .clock = .{ .context = &now, .now = timestamp }, .redactor = .structural, .digest = .standard };
    try appendNative(allocator, source, deps, scope.execution_id, "first", "flows.engine.fixture", "{\"value\":\"prior\"}");
    try appendNative(allocator, source, deps, "native-root-lookalike", "foreign", "flows.engine.fixture", "{\"value\":\"unowned\"}");
    try appendNative(allocator, source, deps, scope.execution_id, "call-fact-v1:" ++ call_id ++ ":invoked", "flows.harness.call-fact.v1", "{\"version\":1,\"phase\":\"invoked\",\"callId\":\"" ++ call_id ++
        "\",\"flowName\":\"durable fixture\",\"identity\":{\"runId\":\"control-fixture\",\"frame\":0,\"cell\":\"fixture\",\"ordinal\":1,\"declaration\":\"call\",\"layers\":[]},\"input\":{\"historical\":true}}");
    try engine_writer.write(.{ .context = null, .run = reserveHole });

    const reader: projection.sql.Reader = .{ .engine = source };
    const dest: projection.sql.Destination = .{ .control = .{ .writer = &control_writer, .consensus = .sql }, .services = deps };
    var custody: Fixture = .{ .destination = dest.service(), .lose_sequence = 0 };
    var opts = custody.options();
    opts.source = reader.service();
    opts.limit = 1;
    var bridge = try projection.Projector.init(allocator, opts);
    defer bridge.deinit();

    try testing.expectError(error.SinkFailed, bridge.catchUp(io, 4));
    try expect(bridge.position == null);
    const one = try bridge.catchUp(io, 1);
    try equal(.pending, one.status);
    try equal(@as(?u64, 0), one.position.?.sequence);
    const two = try bridge.catchUp(io, 1);
    try equal(.drained, two.status);
    try equal(@as(?u64, 3), two.position.?.sequence);
    try equal(@as(usize, 3), custody.observed); // Reobserved the first entry after lost acknowledgement.

    var projected = try dest.control.entries(allocator, .{ .run_id = scope.control_run_id, .limit = 16 }, null);
    defer projected.deinit();
    try equal(@as(usize, 3), projected.entries.len);
    try strings(binding_id, projected.entries[0].source_id);
    try strings(producer_id, projected.entries[1].source_id);
    try strings(producer_id, projected.entries[2].source_id);
    const copy = try parseEntry(allocator, projected.entries[2]);
    defer copy.deinit();
    try equal(@as(i64, 3), copy.value.object.get("sequence").?.integer);
    try equal(@as(i64, 0), copy.value.object.get("sourceSequence").?.integer);
    try equal(@as(i64, 45), copy.value.object.get("emittedAtMs").?.integer);
    try strings("native", copy.value.object.get("meta").?.object.get("fixture").?.string);
    var normalized = (try action_fact.normalize(allocator, .{
        .run_id = scope.control_run_id,
        .kind = projected.entries[2].event_type,
        .sequence = @intCast(projected.entries[2].seq),
        .payload = copy.value,
    })).?;
    defer normalized.deinit();
    try strings(action_fact.call_started, normalized.value.kind);

    try engine_writer.write(.{ .context = null, .run = rewind });
    try equal(.drained, (try bridge.catchUp(io, 4)).status);
    var restarted = try projection.Projector.init(allocator, opts);
    defer restarted.deinit();
    try equal(.drained, (try restarted.catchUp(io, 4)).status);
    var after = try dest.control.entries(allocator, .{ .run_id = scope.control_run_id, .limit = 16 }, null);
    defer after.deinit();
    try equal(@as(usize, 6), after.entries.len);
    try strings(rewind_id, after.entries[3].source_id);
    try strings(next_producer, after.entries[4].source_id);
    try strings(next_producer, after.entries[5].source_id);
    try expect(std.mem.indexOf(u8, after.entries[4].payload_json, "\"value\":\"after rewind\"") != null);
}

fn journalOf(io: Io, memory: *journal.MemoryStore) journal.Journal {
    return .{ .io = io, .store = memory.store(), .redactor = .structural, .digest = .standard };
}

const Fixture = struct {
    allowed: bool = true,
    revoke_on_observe: bool = false,
    rewrite_during_read: bool = false,
    fail_generation: bool = false,
    compacted: bool = false,
    foreign: bool = false,
    pending: bool = false,
    reject_sequence: ?u64 = null,
    lose_sequence: ?u64 = null,
    generations: usize = 0,
    pages: usize = 0,
    observed: usize = 0,
    before_publication: ?u64 = null,
    destination: projection.Destination = undefined,

    fn options(fixture: *Fixture) projection.Options {
        return .{
            .scope = scope,
            .authority = .{ .context = fixture, .verify = authority },
            .source = .{ .context = fixture, .generations = .{ .versioned = generation }, .entries = entries },
            .destination = .{ .context = fixture, .append = append },
            .digest = .standard,
            .on_record = .{ .context = fixture, .observe = observe },
        };
    }

    fn authority(context: ?*const anyopaque, _: Allocator, io: Io, pair: projection.Binding) projection.Error!bool {
        const fixture: *const Fixture = @ptrCast(@alignCast(context orelse return error.FenceLost));
        try io.checkCancel();
        return fixture.allowed and std.mem.eql(u8, pair.execution_id, scope.execution_id) and std.mem.eql(u8, pair.control_run_id, scope.control_run_id);
    }

    fn generation(context: ?*const anyopaque, _: Io, id: []const u8) projection.Error!projection.Generation {
        const fixture: *Fixture = @ptrCast(@alignCast(@constCast(context orelse return error.ReadFailed)));
        if (!std.mem.eql(u8, id, scope.execution_id)) return error.ReadFailed;
        fixture.generations += 1;
        if (fixture.fail_generation) {
            fixture.fail_generation = false;
            return error.ReadFailed;
        }
        return .{ .value = @intFromBool(fixture.rewrite_during_read and fixture.generations >= 2) };
    }

    fn entries(context: ?*const anyopaque, allocator: Allocator, _: Io, options_value: journal.EntriesOptions, detail: *journal.ErrorDetail) projection.Error!journal.EntriesPage {
        const fixture: *Fixture = @ptrCast(@alignCast(@constCast(context orelse return error.ReadFailed)));
        if (!std.mem.eql(u8, options_value.run_id, scope.execution_id)) return error.ReadFailed;
        fixture.pages += 1;
        if (fixture.compacted and options_value.after == null) {
            detail.checkpoint_seq = 3;
            return error.Compacted;
        }
        const examples = [_]journal.Entry{
            .{ .run_id = scope.execution_id, .seq = 1, .source_seq = 0, .source_id = "first", .event_id = "native-one", .event_type = "flows.engine.fixture", .emitted_at_ms = 15, .payload_json = if (fixture.rewrite_during_read and fixture.pages == 1) "{\"record\":\"before\"}" else "{\"record\":\"after\"}", .meta_json = "{}" },
            .{ .run_id = if (fixture.foreign) "native-root-prefix-lookalike" else scope.execution_id, .seq = 3, .source_seq = 0, .source_id = "second", .event_id = "native-three", .event_type = "flows.engine.fixture", .emitted_at_ms = 16, .payload_json = "{\"record\":3}", .meta_json = "{}" },
        };
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const scratch = arena.allocator();
        var result: std.ArrayList(journal.Entry) = .empty;
        for (examples) |entry| {
            if (options_value.after) |after| if (entry.seq <= after) continue;
            try result.append(scratch, entry);
        }
        return .{ .arena = arena, .entries = result.items, .has_more = false };
    }

    fn append(context: ?*const anyopaque, allocator: Allocator, io: Io, input: journal.Input) projection.Error!journal.DurableReceipt {
        const fixture: *Fixture = @ptrCast(@alignCast(@constCast(context orelse return error.SinkFailed)));
        const copy = std.mem.eql(u8, input.event_type, projection.copied_event);
        if (copy) {
            if (fixture.before_publication == null or fixture.before_publication != input.source_seq) return error.DecodeFailed;
            fixture.before_publication = null;
        }
        if (copy and fixture.reject_sequence != null and fixture.reject_sequence == input.source_seq) return error.InvalidEvent;
        if (copy and fixture.pending) return .{ .duplicate = .{ .seq = 1, .source_seq = input.source_seq.?, .status = .pending } };
        const result = try fixture.destination.append(fixture.destination.context, allocator, io, input);
        if (copy and fixture.lose_sequence != null and fixture.lose_sequence == input.source_seq) {
            fixture.lose_sequence = null;
            return error.SinkFailed;
        }
        return result;
    }

    fn observe(context: ?*const anyopaque, _: Io, entry: journal.Entry, _: projection.Generation) Io.Cancelable!void {
        const fixture: *Fixture = @ptrCast(@alignCast(@constCast(context orelse return)));
        fixture.observed += 1;
        fixture.before_publication = entry.seq;
        if (fixture.revoke_on_observe) fixture.allowed = false;
    }
};

fn parseEntry(allocator: Allocator, entry: journal.Entry) !std.json.Parsed(std.json.Value) {
    return std.json.parseFromSlice(std.json.Value, allocator, entry.payload_json, .{});
}

fn timestamp(context: ?*anyopaque, _: Io) projection.Error!u64 {
    const value: *const u64 = @ptrCast(@alignCast(context orelse return error.InvalidEvent));
    return value.*;
}

fn observeDatabase(_: ?*anyopaque, event: database.WriteObserver.Event, err: database.DatabaseError) void {
    std.log.warn("fixture database {t}: {t}", .{ event, err });
}

fn appendNative(allocator: Allocator, store: native.Store, services: native.AppendServices, id: []const u8, source: []const u8, kind: []const u8, body: []const u8) !void {
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, body, .{});
    defer parsed.deinit();
    const meta = try std.json.parseFromSlice(std.json.Value, allocator, "{\"fixture\":\"native\"}", .{});
    defer meta.deinit();
    _ = try store.append(allocator, .{
        .run_id = id,
        .source_id = source,
        .source_seq = 0,
        .event_type = kind,
        .payload = parsed.value,
        .meta = meta.value,
    }, .unfenced, services);
}

fn reserveHole(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
    _ = try tx.execute("UPDATE flows_journal_events SET seq = 3 WHERE run_id = 'native-root' AND seq = 1", &.{}, null);
}

fn rewind(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
    _ = try tx.execute("INSERT INTO flows_journal_generations (run_id, generation, after_seq) VALUES ('native-root', 1, -1)", &.{}, null);
    _ = try tx.execute("UPDATE flows_journal_events SET payload_json = ?1 WHERE run_id = 'native-root' AND seq = 0", &.{.{ .text = "{\"value\":\"after rewind\"}" }}, null);
}
