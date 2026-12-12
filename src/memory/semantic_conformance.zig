//! Semantic vectors and authoritative recall over the physical memory catalog.
const std = @import("std");
const db = @import("../database.zig");
const memory = @import("../memory.zig");
const capability = @import("../capability.zig");

pub fn verify(writer: *db.DurableWriter) !void {
    const Fixture = struct {
        fn now(_: ?*const anyopaque, _: std.Io) std.Io.Cancelable!i64 {
            return 610;
        }
    };
    const allocator = writer.allocator;
    const io = writer.io;
    var grants = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.parsePattern("memory:*:flow-vector-fixture")});
    defer grants.deinit();
    const authority: memory.namespace.ScopedAuthority = .{
        .namespaces = &.{.{ .kind = .flow, .id = "vector-fixture" }},
        .capabilities = &grants,
    };
    const store = try memory.MemoryStore.open(allocator, .{
        .writer = writer,
        .clock = .{ .context = null, .now_ms = Fixture.now },
        .random = .system,
        .authority = authority.authority(),
    });
    const namespace: memory.NamespaceInput = .{ .bank = "vector-fixture" };
    const name = memory.embedding.in_process_model;
    const source = memory.facts.PutFactInput{
        .namespace = namespace,
        .key = "remembered",
        .value = .{ .string = "a" },
        .provenance = .{ .object = .empty },
    };
    try store.search_service.facts.putFact(allocator, source);
    const semantic = store.semanticRecall(.in_process, .standard);
    try semantic.projectOnce(allocator, io, .{
        .bank = "vector-fixture",
        .record_kind = .fact,
        .record_id = source.key,
        .text = "a",
        .updated_at_ms = 610,
    });
    var first = try semantic.recall(allocator, io, .{ .banks = &.{ "vector-fixture", "flow-vector-fixture" }, .query = "a" });
    defer first.deinit();
    try std.testing.expectEqual(@as(usize, 1), first.value.len);
    try std.testing.expectEqualStrings("a", first.value[0].text);
    try std.testing.expectEqual(@as(f64, 1), first.value[0].score);
    var update = source;
    update.value = .{ .string = "b" };
    try store.search_service.facts.putFact(allocator, update);
    var stale = try semantic.recall(allocator, io, .{ .banks = &.{"vector-fixture"}, .query = "a" });
    defer stale.deinit();
    try std.testing.expectEqual(@as(usize, 0), stale.value.len);

    const previous = try memory.embedding.inProcessVector(allocator, "a");
    const previous_digest = try semantic.contentDigest("a");
    var rejected: memory.vectors.Upsert = .{
        .bank = "flow-vector-fixture",
        .record_kind = .fact,
        .record_id = source.key,
        .model = name,
        .content_digest = &previous_digest,
        .dimensions = previous.len,
        .vector = &previous,
        .text = "a",
        .updated_at_ms = 900,
    };
    try std.testing.expect(!try store.vectors_service.upsert(allocator, rejected));
    rejected.text = null;
    rejected.updated_at_ms = 609;
    try std.testing.expect(!try store.vectors_service.upsert(allocator, rejected));
    try semantic.projectOnce(allocator, io, .{
        .bank = "vector-fixture",
        .record_kind = .fact,
        .record_id = source.key,
        .text = "b",
        .updated_at_ms = 500,
    });
    var repaired = try semantic.recall(allocator, io, .{ .banks = &.{"vector-fixture"}, .query = "b", .budget = .low });
    defer repaired.deinit();
    try std.testing.expectEqual(@as(usize, 1), repaired.value.len);
    try std.testing.expectEqualStrings("b", repaired.value[0].text);
    try std.testing.expect(repaired.value[0].score > 0.9 and repaired.value[0].score < 1);

    var conflicting = semantic;
    conflicting.model = "separate-vector-space";
    try std.testing.expectError(error.VectorModelMismatch, conflicting.recall(allocator, io, .{ .banks = &.{"vector-fixture"}, .query = "b" }));
    rejected.dimensions = 1;
    try std.testing.expectError(error.InvalidArgument, store.vectors_service.upsert(allocator, rejected));

    try verifyScan(store.vectors_service, writer);
    try verifyRepair(store, namespace, source, writer);
    try verifyObservation(store, writer);
}

fn verifyObservation(store: memory.MemoryStore, writer: *db.DurableWriter) !void {
    const Obs = memory.instrument;
    const Trace = struct {
        method: ?Obs.Operation = null,
        attributes: Obs.Attributes = .{},
        outcome: Obs.Outcome = .failure,
        sizes: Obs.Result = .none,
        events: usize = 0,

        fn start(context: ?*anyopaque, _: std.Io, _: []const u8, attributes: Obs.Attributes) u64 {
            const trace: *@This() = @ptrCast(@alignCast(context.?));
            trace.attributes = attributes;
            return 1;
        }

        fn finish(context: ?*anyopaque, _: std.Io, _: u64, method: Obs.Operation, outcome: Obs.Outcome, sizes: Obs.Result) void {
            const trace: *@This() = @ptrCast(@alignCast(context.?));
            trace.method = method;
            trace.outcome = outcome;
            trace.sizes = sizes;
            trace.events += 1;
        }
    };
    var capture: Trace = .{};
    const observer: Obs.Observer = .{ .context = &capture, .start = Trace.start, .finish = Trace.finish };
    var observed = store;
    observed.search_service.observer = observer;
    observed.search_service.facts.observer = observer;
    var rows = try observed.search_service.searchRows(writer.allocator, .{
        .namespace = .{ .namespace = .{ .kind = .flow, .id = "vector-fixture" } },
        .limit = 1,
    });
    defer rows.deinit();
    try std.testing.expectEqual(@as(?Obs.Operation, .searchRows), capture.method);
    try std.testing.expectEqual(Obs.Attributes{ .namespace_kind = .flow, .limit = 1 }, capture.attributes);
    try std.testing.expectEqual(Obs.Outcome.success, capture.outcome);
    try std.testing.expectEqual(@as(usize, 1), capture.sizes.rows);
    try std.testing.expectError(error.InvalidNamespace, observed.search_service.facts.getFact(writer.allocator, .{ .namespace = .{ .bank = "foreign" }, .key = "remembered" }));
    try std.testing.expectEqual(@as(?Obs.Operation, .getFact), capture.method);
    try std.testing.expectEqual(Obs.Attributes{}, capture.attributes);
    try std.testing.expectEqual(Obs.Outcome.failure, capture.outcome);
    try std.testing.expectEqual(@as(usize, 2), capture.events);
}

fn verifyRepair(store: memory.MemoryStore, namespace: memory.NamespaceInput, source: memory.facts.PutFactInput, writer: *db.DurableWriter) !void {
    const Projection = memory.semantic_projection;
    const Fixture = struct {
        failing: bool = true,
        attempts: usize = 0,
        failures: usize = 0,

        fn embed(context: ?*anyopaque, allocator: std.mem.Allocator, io: std.Io, input: []const []const u8) memory.Error![]const []const f64 {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            if (std.mem.eql(u8, input[0], "c")) {
                fixture.attempts += 1;
                if (fixture.failing) return error.EmbeddingUnavailable;
            }
            return memory.embedding.Service.in_process.provide(null, allocator, io, input);
        }

        fn observe(context: ?*anyopaque, failure: Projection.Failure) void {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            switch (failure) {
                .projection => |reason| if (reason == error.EmbeddingUnavailable) {
                    fixture.failures += 1;
                },
                else => {},
            }
        }
    };
    const allocator = writer.allocator;
    const io = writer.io;
    var fixture: Fixture = .{};
    const service = store.semanticRecall(.{ .context = &fixture, .provide = Fixture.embed, .model = memory.embedding.in_process_model }, .standard);
    var projector = try Projection.Projector.init(allocator, io, service, .{ .context = &fixture, .report = Fixture.observe }, memory.semantic.default_projection_timeout_ms);
    defer projector.deinit() catch |err| std.log.err("semantic fixture teardown: {t}", .{err});
    const decorated = store.withSemanticProjection(&projector);
    var update = source;
    update.value = .{ .string = "c" };
    try decorated.putFact(allocator, update);
    var retained = (try store.search_service.facts.getFact(allocator, .{ .namespace = namespace, .key = source.key })) orelse return error.TestUnexpectedResult;
    defer retained.deinit();
    try std.testing.expectEqualStrings("c", retained.value.value.string);
    try std.testing.expectEqual(@as(usize, 2), fixture.attempts);
    try std.testing.expectEqual(@as(usize, 1), fixture.failures);
    var note = try decorated.putNote(allocator, .{ .namespace = namespace, .id = "projected-note", .text = "d", .tags = &.{} });
    defer note.deinit();
    try std.testing.expectEqualStrings("d", note.value.text);
    const banks: []const []const u8 = &.{ "vector-fixture", "flow-vector-fixture" };
    const failed = try projector.reconcile(allocator, banks);
    try std.testing.expectEqual(Projection.ReconcileResult{ .examined = 2, .failed = 1 }, failed);
    try std.testing.expectEqual(@as(usize, 3), fixture.attempts);
    try std.testing.expectEqual(@as(usize, 2), fixture.failures);
    fixture.failing = false;
    const repaired = try projector.reconcile(allocator, banks);
    try std.testing.expectEqual(Projection.ReconcileResult{ .examined = 2, .repaired = 1 }, repaired);
    const steady = try projector.reconcile(allocator, banks);
    try std.testing.expectEqual(Projection.ReconcileResult{ .examined = 2 }, steady);
    try std.testing.expectEqual(@as(usize, 4), fixture.attempts);
    var recalled = try service.recall(allocator, io, .{ .banks = banks, .query = "c" });
    defer recalled.deinit();
    try std.testing.expectEqual(@as(usize, 1), recalled.value.len);
    try std.testing.expectEqualStrings("c", recalled.value[0].text);
}

fn verifyScan(vectors: memory.vectors.Store, writer: *db.DurableWriter) !void {
    const allocator = writer.allocator;
    const Capture = struct {
        allocator: std.mem.Allocator,
        store: memory.vectors.Store,
        count: usize = 0,
        pages: usize = 0,

        fn receive(context: ?*anyopaque, _: std.Io, page: []const memory.vectors.Vector) memory.Error!void {
            const capture: *@This() = @ptrCast(@alignCast(context.?));
            if (page.len == 0 or page.len > memory.vectors.page_size) return error.Store;
            for (page) |record| if (std.mem.eql(u8, record.record_id, "new-after-scan")) return error.Store;
            if (capture.pages == 0) {
                const stored = try capture.store.upsert(capture.allocator, .{
                    .bank = "vector-fixture",
                    .record_kind = .note,
                    .record_id = "new-after-scan",
                    .model = "fixture-vector-page",
                    .content_digest = "synthetic-vector",
                    .dimensions = 1,
                    .vector = &.{1},
                    .updated_at_ms = 2,
                });
                if (!stored) return error.Store;
            }
            capture.count += page.len;
            capture.pages += 1;
        }
    };
    const cte = "WITH RECURSIVE ids(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM ids WHERE n<67) " ++
        "INSERT INTO memory_vectors(record_kind,record_id,namespace_kind,namespace_id,embedding_model,content_digest,dimensions,vector_bytes,updated_at_ms) " ++
        "SELECT 'note','row-' || CAST(n AS TEXT),'flow','vector-fixture','fixture-vector-page','synthetic-vector',1,";
    const statement = if (writer.client.dialect == .sqlite)
        cte ++ "X'0000803f',1 FROM ids"
    else
        cte ++ "decode('0000803f','hex'),1 FROM ids";
    _ = try writer.client.execute(allocator, writer.io, statement, &.{}, null);
    var captured: Capture = .{ .allocator = allocator, .store = vectors };
    const sink: memory.vectors.Sink = .{ .context = &captured, .receive = Capture.receive };
    try vectors.scan(allocator, &.{ "vector-fixture", "flow-vector-fixture" }, "fixture-vector-page", sink);
    try std.testing.expectEqual(@as(usize, 2), captured.pages);
    try std.testing.expectEqual(@as(usize, 67), captured.count);
}
