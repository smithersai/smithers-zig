//! Isolated SQLite fixtures for the public memory note store.
const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const caps = @import("../capability.zig");
const schema = @import("schema.zig");
const scope = @import("namespace.zig");
const notes = @import("notes.zig");
const model = @import("model.zig");

pub fn sqliteConformance(allocator: std.mem.Allocator, io: std.Io, library_path: []const u8) !void {
    const Fixture = struct {
        ms: i64 = 100,

        fn now(ctx: ?*const anyopaque, _: std.Io) std.Io.Cancelable!i64 {
            const self: *const @This() = @ptrCast(@alignCast(ctx.?));
            return self.ms;
        }

        fn databaseEvent(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}

        fn indexFailure(_: ?*anyopaque, _: *db.Transaction, _: model.Note) db.DatabaseError!void {
            return error.DatabaseIo;
        }
    };
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var connection = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer connection.close() catch |err| std.log.err("Memory fixture close failed: {s}", .{@errorName(err)});
    var writer: db.DurableWriter = .{
        .client = connection.service(),
        .io = io,
        .allocator = allocator,
        .observer = .{ .context = null, .event = Fixture.databaseEvent },
    };
    try schema.install(&writer);
    try schema.install(&writer);

    var grants = try caps.CapabilitySet.fromPatterns(allocator, &.{
        try caps.parsePattern("memory:*:flow-local"),
        try caps.parsePattern("memory:*:user-local"),
        try caps.parsePattern("memory:read:agent-report"),
    });
    defer grants.deinit();
    const allowed: scope.ScopedAuthority = .{
        .namespaces = &.{ .{ .kind = .flow, .id = "local" }, .{ .kind = .user, .id = "local" }, .{
            .kind = .agent,
            .id = "report",
        } },
        .capabilities = &grants,
    };
    var clock: Fixture = .{};
    var store: notes.Store = .{
        .writer = &writer,
        .authority = allowed.authority(),
        .clock = .{ .context = &clock, .now_ms = Fixture.now },
    };
    const flow: scope.Input = .{ .bank = "local" };
    const user: scope.Input = .{ .bank = "user-local" };
    var original = try store.putNote(allocator, .{
        .namespace = flow,
        .id = "shared-id",
        .text = "fixture original",
        .tags = &.{"scope:test"},
    });
    defer original.deinit();
    var peer = try store.putNote(allocator, .{
        .namespace = user,
        .id = "shared-id",
        .text = "fixture from distinct namespace",
        .tags = &.{},
    });
    defer peer.deinit();
    try std.testing.expectEqualStrings("fixture from distinct namespace", peer.value.text);
    var same = (try store.getNote(allocator, .{ .namespace = .{ .bank = "flow-local" }, .id = "shared-id" })).?;
    defer same.deinit();
    try std.testing.expectEqualStrings(original.value.text, same.value.text);
    try std.testing.expectError(error.InvalidNamespace, store.getNote(allocator, .{
        .namespace = .{ .bank = "global-local" },
        .id = "shared-id",
    }));
    try std.testing.expectError(error.InvalidNamespace, store.putNote(allocator, .{
        .namespace = .{ .bank = "agent-report" },
        .id = "forbidden-write",
        .text = "fixture",
        .tags = &.{},
    }));

    var other = try store.putNote(allocator, .{
        .namespace = user,
        .id = "peer-only",
        .text = "fixture only in the peer namespace",
        .tags = &.{},
    });
    defer other.deinit();
    try std.testing.expectError(error.NotFound, store.setNoteStatus(allocator, .{
        .namespace = flow,
        .id = "peer-only",
        .status = .rejected,
    }));
    try std.testing.expectError(error.SupersedeConflict, store.putNote(allocator, .{
        .namespace = flow,
        .id = "rollback",
        .text = "fixture",
        .tags = &.{},
        .supersedes = &.{"peer-only"},
    }));
    try std.testing.expect((try store.getNote(allocator, .{ .namespace = flow, .id = "rollback" })) == null);

    var attributes: std.heap.ArenaAllocator = .init(allocator);
    defer attributes.deinit();
    var provenance: std.json.ObjectMap = .empty;
    try provenance.put(attributes.allocator(), "runId", .{ .string = "fixture-run" });
    try provenance.put(attributes.allocator(), "nodeId", .{ .string = "fixture-node" });
    clock.ms = 200;
    var pending_input: model.PutNoteInput = .{
        .namespace = flow,
        .id = "proposal",
        .text = "fixture proposal",
        .tags = &.{ "scope:test", "source:fixture" },
        .provenance = .{ .object = provenance },
        .status = .pending,
        .supersedes = &.{ "shared-id", "shared-id" },
    };
    var pending = try store.putNote(allocator, pending_input);
    defer pending.deinit();
    try std.testing.expectEqual(.pending, pending.value.status);
    var only_accepted = try store.listNotes(allocator, .{ .namespace = flow, .limit = 1 });
    defer only_accepted.deinit();
    try std.testing.expectEqualStrings("shared-id", only_accepted.value[0].id);

    clock.ms = 300;
    const accept: model.SetNoteStatusInput = .{
        .namespace = flow,
        .id = "proposal",
        .status = .accepted,
        .accepted_todo = "fixture-todo",
    };
    try store.setNoteStatus(allocator, accept);
    clock.ms = 400;
    try store.setNoteStatus(allocator, accept);
    const with_same_name: model.SupersedeInput = .{
        .namespace = flow,
        .superseder_id = "proposal",
        .target_id = "shared-id",
    };
    try store.supersede(allocator, with_same_name);
    try store.supersede(allocator, with_same_name);
    try std.testing.expectError(error.SupersedeConflict, store.supersede(allocator, .{
        .namespace = flow,
        .superseder_id = "shared-id",
        .target_id = "proposal",
    }));
    try std.testing.expectError(error.IdempotencyConflict, store.setNoteStatus(allocator, .{
        .namespace = flow,
        .id = "proposal",
        .status = .accepted,
        .accepted_todo = "different-todo",
    }));
    try std.testing.expectError(error.IdempotencyConflict, store.setNoteStatus(allocator, .{
        .namespace = flow,
        .id = "proposal",
        .status = .rejected,
    }));
    var swapped: std.json.ObjectMap = .empty;
    try swapped.put(attributes.allocator(), "nodeId", .{ .string = "fixture-node" });
    try swapped.put(attributes.allocator(), "runId", .{ .string = "fixture-run" });
    pending_input.provenance = .{ .object = swapped };
    var retry = try store.putNote(allocator, pending_input);
    defer retry.deinit();
    try std.testing.expectEqual(.accepted, retry.value.status);
    try std.testing.expectEqual(@as(i64, 200), retry.value.created_at_ms);
    try std.testing.expectEqual(@as(?i64, 300), retry.value.status_at_ms);
    try std.testing.expectEqualStrings("fixture-todo", retry.value.accepted_todo.?);
    pending_input.supersedes = &.{};
    try std.testing.expectError(error.SupersedeConflict, store.putNote(allocator, pending_input));

    var all = try store.listNotes(allocator, .{ .namespace = flow, .status = .any, .include_superseded = true });
    defer all.deinit();
    try std.testing.expectEqual(@as(usize, 2), all.value.len);
    var active = try store.listNotes(allocator, .{ .namespace = flow, .limit = 1 });
    defer active.deinit();
    try std.testing.expectEqualStrings("proposal", active.value[0].id);
    var unaffected = try store.listNotes(allocator, .{ .namespace = user, .limit = 2 });
    defer unaffected.deinit();
    try std.testing.expectEqualStrings("peer-only", unaffected.value[0].id);
    try std.testing.expectEqualStrings("shared-id", unaffected.value[1].id);
    try store.setNoteStatus(allocator, .{
        .namespace = user,
        .id = "shared-id",
        .status = .accepted,
        .accepted_todo = "fixture-existing-acceptance",
    });
    var bound = (try store.getNote(allocator, .{ .namespace = user, .id = "shared-id" })).?;
    defer bound.deinit();
    try std.testing.expect(bound.value.status_at_ms == null);
    try std.testing.expectEqualStrings("fixture-existing-acceptance", bound.value.accepted_todo.?);

    store.index = .{ .context = null, .insert = Fixture.indexFailure };
    try std.testing.expectError(error.Store, store.putNote(allocator, .{
        .namespace = flow,
        .id = "index-failed",
        .text = "fixture",
        .tags = &.{},
        .supersedes = &.{"proposal"},
    }));
    try std.testing.expect((try store.getNote(allocator, .{ .namespace = flow, .id = "index-failed" })) == null);
    store.index = null;

    for (0..100) |i| {
        var buf: [32]u8 = undefined;
        const id = try std.fmt.bufPrint(&buf, "tagged-{d:0>3}", .{i});
        const tags: []const []const u8 = if (i == 99) &.{"source:fixture"} else &.{};
        var stored = try store.putNote(allocator, .{ .namespace = flow, .id = id, .text = "fixture", .tags = tags });
        stored.deinit();
    }
    var filtered = try store.listNotes(allocator, .{
        .namespace = flow,
        .prefix = "tagged-",
        .limit = 1,
        .tag_groups = &.{.{ .leaf = .{ .tags = &.{"source:fixture"} } }},
    });
    defer filtered.deinit();
    try std.testing.expectEqual(@as(usize, 1), filtered.value.len);
    try std.testing.expectEqualStrings("tagged-099", filtered.value[0].id);
}

pub fn sqliteSchemaConformance(allocator: std.mem.Allocator, io: std.Io, library_path: []const u8) !void {
    const Fixture = struct {
        fn event(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}
    };
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var connection = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer connection.close() catch |err| std.log.err("Memory fixture close failed: {s}", .{@errorName(err)});
    const client = connection.service();
    _ = try client.execute(allocator, io, "CREATE TABLE memory_notes (id TEXT PRIMARY KEY NOT NULL)", &.{}, null);
    var writer: db.DurableWriter = .{
        .client = client,
        .io = io,
        .allocator = allocator,
        .observer = .{ .context = null, .event = Fixture.event },
    };
    try std.testing.expectError(error.Schema, schema.install(&writer));
    try std.testing.expectError(error.Schema, client.execute(
        allocator,
        io,
        "SELECT * FROM memory_note_supersedes",
        &.{},
        null,
    ));
}
