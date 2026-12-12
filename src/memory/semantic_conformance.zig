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
