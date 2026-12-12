//! Keyword recall through the SQL-backed memory composition.
const std = @import("std");
const db = @import("../database.zig");
const memory = @import("../memory.zig");
const capability = @import("../capability.zig");

pub fn verify(writer: *db.DurableWriter) !void {
    const Fixture = struct {
        fn now(_: ?*const anyopaque, _: std.Io) std.Io.Cancelable!i64 {
            return 3000;
        }
    };
    const allocator = writer.allocator;
    const io = writer.io;
    var grants = try capability.CapabilitySet.fromPatterns(allocator, &.{
        try capability.parsePattern("memory:*:flow-recall-fixture"),
        try capability.parsePattern("memory:*:global-full-text-fixture"),
        try capability.parsePattern("memory:*:agent-disabled-fixture"),
    });
    defer grants.deinit();
    const authority: memory.namespace.ScopedAuthority = .{
        .namespaces = &.{
            .{ .kind = .flow, .id = "recall-fixture" },
            .{ .kind = .global, .id = "full-text-fixture" },
            .{ .kind = .agent, .id = "disabled-fixture" },
        },
        .capabilities = &grants,
    };
    const store = try memory.MemoryStore.open(allocator, .{
        .writer = writer,
        .clock = .{ .context = null, .now_ms = Fixture.now },
        .random = .system,
        .authority = authority.authority(),
    });
    const namespace = memory.NamespaceInput{ .bank = "recall-fixture" };
    for ([_][]const u8{
        "WITH RECURSIVE ids(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM ids WHERE n<519) " ++
            "INSERT INTO memory_facts(namespace_kind,namespace_id,fact_key,value_json,provenance_json,created_at_ms,updated_at_ms) " ++
            "SELECT 'flow','recall-fixture','newer-' || CAST(n AS TEXT),'\"keyword noise\"','{}',n+10,n+10 FROM ids",
        "INSERT INTO memory_facts(namespace_kind,namespace_id,fact_key,value_json,provenance_json,created_at_ms,updated_at_ms) " ++
            "VALUES ('flow','recall-fixture','old-fact','{\"content\":\"Café expedition\",\"tags\":[\"source:fixture\",7]}','{}',1,1)",
    }) |statement| _ = try writer.client.execute(allocator, io, statement, &.{}, null);
    var note = try store.search_service.notes.putNote(allocator, .{
        .namespace = namespace,
        .id = "accepted-note",
        .text = "café lantern",
        .tags = &.{"source:fixture"},
    });
    defer note.deinit();
    var pending = try store.search_service.notes.putNote(allocator, .{
        .namespace = namespace,
        .id = "private-candidate",
        .text = "café lantern",
        .tags = &.{"source:fixture"},
        .status = .pending,
    });
    defer pending.deinit();
    const group: memory.TagGroup = .{ .leaf = .{ .tags = &.{"source:fixture"}, .mode = .any_strict } };
    var page = try store.search_service.searchRows(allocator, .{
        .namespace = namespace,
        .limit = 1,
        .tag_groups = &.{group},
        .kinds = &.{.fact},
    });
    defer page.deinit();
    try std.testing.expectEqual(@as(usize, 1), page.value.len);
    try std.testing.expectEqualStrings("old-fact", page.value[0].key);
    try std.testing.expectEqual(@as(usize, 1), page.value[0].tags.len);
    var next = try store.search_service.searchRows(allocator, .{
        .namespace = namespace,
        .limit = 1,
        .tag_groups = &.{group},
        .kinds = &.{.fact},
        .after = .{ .key = page.value[0].key, .updated_at_ms = page.value[0].updated_at_ms },
    });
    defer next.deinit();
    try std.testing.expectEqual(@as(usize, 0), next.value.len);
    try std.testing.expectError(error.InvalidArgument, store.search_service.searchRows(allocator, .{
        .namespace = namespace,
        .after = .{ .key = "old-fact", .updated_at_ms = 1 },
    }));

    const keyword = store.keyword();
    var result = try keyword.recall(allocator, io, .{
        .banks = &.{ "recall-fixture", "flow-recall-fixture" },
        .query = "Ｃａｆé lantern",
        .tag_groups = &.{group},
    });
    defer result.deinit();
    try std.testing.expectEqual(@as(usize, 2), result.value.len);
    try std.testing.expectEqualStrings("accepted-note", result.value[0].key);
    try std.testing.expectEqual(@as(f64, 2), result.value[0].score);
    try std.testing.expectEqualStrings("old-fact", result.value[1].key);
    try std.testing.expectEqual(@as(f64, 1), result.value[1].score);
    try std.testing.expectEqualStrings("recall-fixture", result.value[1].bank);
    try verifyFts(writer, store);
}

fn verifyFts(writer: *db.DurableWriter, store: memory.MemoryStore) !void {
    const allocator = writer.allocator;
    const namespace: memory.NamespaceInput = .{ .bank = "global-full-text-fixture" };
    try std.testing.expectError(error.FtsNotEnabled, store.searchFts(allocator, .{
        .namespace = .{ .bank = "agent-disabled-fixture" },
        .query = "",
        .limit = 0,
    }));
    const pending = "WITH RECURSIVE ids(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM ids WHERE n<519) " ++
        "INSERT INTO memory_notes(namespace_kind,namespace_id,id,text,tags_json,provenance_json,created_at_ms,status) " ++
        "SELECT 'global','full-text-fixture','pending-' || CAST(n AS TEXT),'café café café','[]','{}',1,'pending' FROM ids";
    _ = try writer.client.execute(allocator, writer.io, pending, &.{}, null);
    try store.enableFts(.global);
    for ([_][]const u8{ "first-reviewed", "later-reviewed" }) |id| {
        var row = try store.search_service.notes.putNote(allocator, .{
            .namespace = namespace,
            .id = id,
            .text = "Café under the blue lantern",
            .tags = &.{"source:fixture"},
        });
        defer row.deinit();
    }
    const group: memory.TagGroup = .{ .leaf = .{ .tags = &.{"source:fixture"}, .mode = .any_strict } };
    var found = try store.searchFts(allocator, .{ .namespace = namespace, .query = "cafe lantern", .limit = 2, .tag_groups = &.{group} });
    defer found.deinit();
    try std.testing.expectEqual(@as(usize, 2), found.value.len);
    try std.testing.expectEqualStrings("first-reviewed", found.value[0].row.id);
    try std.testing.expectEqualStrings("later-reviewed", found.value[1].row.id);
    try std.testing.expectEqual(@as(u64, 1), found.value[0].rank);
    try std.testing.expectEqual(@as(u64, 1), found.value[1].rank);
    try std.testing.expectEqual(@as(f64, 1), found.value[1].score);
    var older = try store.searchFts(allocator, .{ .namespace = namespace, .query = "cafe", .limit = 2, .tag_groups = &.{group} });
    defer older.deinit();
    try std.testing.expectEqual(@as(usize, 2), older.value.len);
    try std.testing.expectEqualStrings(found.value[0].row.id, older.value[0].row.id);
    var literal = try store.searchFts(allocator, .{ .namespace = namespace, .query = "cafe OR missing" });
    defer literal.deinit();
    try std.testing.expectEqual(@as(usize, 0), literal.value.len);
    var selected = try store.searchFts(allocator, .{
        .namespace = namespace,
        .query = "cafe",
        .limit = 2,
        .records = &.{
            .{ .kind = .note, .id = "later-reviewed" }, .{ .kind = .fact, .id = "first-reviewed" },
        },
    });
    defer selected.deinit();
    try std.testing.expectEqual(@as(usize, 1), selected.value.len);
    try std.testing.expectEqualStrings("later-reviewed", selected.value[0].row.id);
    var recalled = try store.fullText().recall(allocator, writer.io, .{
        .banks = &.{"global-full-text-fixture"},
        .query = "cafe",
        .tag_groups = &.{group},
        .max_tokens = 220,
    });
    defer recalled.deinit();
    try std.testing.expectEqual(@as(usize, 1), recalled.value.len);
    try std.testing.expectEqualStrings("first-reviewed", recalled.value[0].key);
}
