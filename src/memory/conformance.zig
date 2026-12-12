//! Isolated SQLite and PostgreSQL fixtures for the public memory note store.
const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const postgres = @import("../database_postgres.zig");
const caps = @import("../capability.zig");
const schema = @import("schema.zig");
const scope = @import("namespace.zig");
const notes = @import("notes.zig");
const model = @import("model.zig");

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

pub fn sqliteConformance(allocator: std.mem.Allocator, io: std.Io, library_path: []const u8) !void {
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
    try verify(&writer);
}

fn verify(writer: *db.DurableWriter) !void {
    const allocator = writer.allocator;
    try schema.install(writer);
    try schema.install(writer);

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
        .writer = writer,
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
    var selected = try store.listNotes(allocator, .{ .namespace = flow, .ids = &.{ "tagged-099", "peer-only" } });
    defer selected.deinit();
    try std.testing.expectEqual(@as(usize, 1), selected.value.len);
    try std.testing.expectEqualStrings("tagged-099", selected.value[0].id);
    var none = try store.listNotes(allocator, .{ .namespace = flow, .ids = &.{} });
    defer none.deinit();
    try std.testing.expectEqual(@as(usize, 0), none.value.len);
}

pub fn postgresConformance(allocator: std.mem.Allocator, io: std.Io, library_path: []const u8, socket: []const u8, port: u16) !void {
    var library = try postgres.Library.open(library_path);
    defer library.close();
    var options: postgres.Options = .{ .socket_dir = socket, .port = port, .database_name = "postgres", .user = "fixture_admin", .schema = "public" };
    {
        var setup = try postgres.Connection.open(&library, allocator, io, .system, options);
        defer setup.close();
        _ = try setup.service().execute(allocator, io, "CREATE SCHEMA memory_note_fixture", &.{}, null);
        _ = try setup.service().execute(allocator, io, "CREATE SCHEMA memory_note_legacy_fixture", &.{}, null);
    }
    options.schema = "memory_note_fixture";
    var connection = try postgres.Connection.open(&library, allocator, io, .system, options);
    defer connection.close();
    var writer: db.DurableWriter = .{ .client = connection.service(), .io = io, .allocator = allocator, .observer = .{ .context = null, .event = Fixture.databaseEvent } };
    try verify(&writer);
    var peer = try postgres.Connection.open(&library, allocator, io, .system, options);
    defer peer.close();
    var second: db.DurableWriter = .{ .client = peer.service(), .io = io, .allocator = allocator, .observer = writer.observer };
    try compareWrites(&writer, &second);

    options.schema = "memory_note_legacy_fixture";
    var legacy = try postgres.Connection.open(&library, allocator, io, .system, options);
    defer legacy.close();
    var legacy_writer: db.DurableWriter = .{ .client = legacy.service(), .io = io, .allocator = allocator, .observer = writer.observer };
    try invalidLegacy(&legacy_writer);
}

fn compareWrites(writer: *db.DurableWriter, peer: *db.DurableWriter) !void {
    const allocator = writer.allocator;
    const io = writer.io;
    var capability = try caps.CapabilitySet.fromPatterns(allocator, &.{try caps.parsePattern("memory:*:flow-local")});
    defer capability.deinit();
    const allowed: scope.ScopedAuthority = .{
        .namespaces = &.{.{ .kind = .flow, .id = "local" }},
        .capabilities = &capability,
    };
    const stamp: Fixture = .{ .ms = 1_724_040_000_000 };
    const clock: notes.Clock = .{ .context = &stamp, .now_ms = Fixture.now };
    const first: notes.Store = .{ .writer = writer, .authority = allowed.authority(), .clock = clock };
    const second: notes.Store = .{ .writer = peer, .authority = allowed.authority(), .clock = clock };
    const namespace: scope.Input = .{ .bank = "local" };
    for ([_][]const u8{ "cycle-a", "cycle-b" }) |id| {
        var note = try first.putNote(allocator, .{ .namespace = namespace, .id = id, .text = "synthetic", .tags = &.{} });
        defer note.deinit();
        try std.testing.expectEqual(stamp.ms, note.value.created_at_ms);
    }
    var pending = try io.concurrent(notes.Store.supersede, .{
        first, allocator, model.SupersedeInput{ .namespace = namespace, .superseder_id = "cycle-a", .target_id = "cycle-b" },
    });
    const other = second.supersede(allocator, .{ .namespace = namespace, .superseder_id = "cycle-b", .target_id = "cycle-a" });
    const original = pending.await(io);
    if (original) |_| {
        try std.testing.expectError(error.SupersedeConflict, other);
    } else |err| {
        try std.testing.expectEqual(error.SupersedeConflict, err);
        try other;
    }
    var current = try first.listNotes(allocator, .{ .namespace = namespace, .ids = &.{ "cycle-a", "cycle-b" } });
    defer current.deinit();
    try std.testing.expectEqual(@as(usize, 1), current.value.len);
}

pub fn sqliteSchemaConformance(allocator: std.mem.Allocator, io: std.Io, library_path: []const u8) !void {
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
    try invalidLegacy(&writer);
}

fn invalidLegacy(writer: *db.DurableWriter) !void {
    const client = writer.client;
    const allocator = writer.allocator;
    const io = writer.io;
    _ = try client.execute(allocator, io, "CREATE TABLE memory_notes (id TEXT PRIMARY KEY NOT NULL)", &.{}, null);
    try std.testing.expectError(error.Schema, schema.install(writer));
    try std.testing.expectError(error.Schema, client.execute(
        allocator,
        io,
        "SELECT * FROM memory_note_supersedes",
        &.{},
        null,
    ));
}
