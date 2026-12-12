//! Hosted action-cache statement results and pinned schema fixtures.
const std = @import("std");
const sqlite = @import("../../database_sqlite.zig");
const db = @import("../../database.zig");
const artifacts = @import("../../artifacts.zig");
const crypto = @import("../../crypto.zig");
const d1 = @import("../d1_action_cache.zig");
const action = @import("../action_cache.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const scope = "d1/fixture";
const key: action.Key = .{ .namespace = scope, .text = "cache/example" };
const allocation = std.testing.allocator;
const sample: action.Entry = .{ .body = " { \"x\" : \"\\ud800\" } ", .result_json = "{\"x\":\"\\ud800\"}", .created_at_ms = 22, .references = &.{} };
const changed: action.Entry = .{ .body = "{\"x\":1}", .result_json = "{\"x\":1}", .created_at_ms = null, .references = &.{} };

test "D1 action cache bounds missing-row retries and classifies the first durable winner" {
    const Script = struct {
        maximum_inserts: usize,
        inserts: usize = 0,
        selects: usize = 0,
        deadline: ?Io.Clock.Timestamp = null,

        fn execute(context: ?*anyopaque, _: Allocator, _: Io, timeout: Io.Timeout, statement: []const u8, args: []const db.Value, sink: db.RowSink) db.DatabaseError!void {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            if (timeout != .deadline) return error.InvalidStatement;
            if (fixture.deadline) |expected| {
                if (expected.raw.nanoseconds != timeout.deadline.raw.nanoseconds) return error.InvalidStatement;
            } else fixture.deadline = timeout.deadline;

            if (std.mem.startsWith(u8, statement, "INSERT")) {
                fixture.inserts += 1;
                if (args.len != 4 or args[0] != .text or !std.mem.eql(u8, args[0].text, key.text)) return error.InvalidStatement;
                if (fixture.inserts == fixture.maximum_inserts) try sink.row(sink.context, &.{.{ .name = "key_digest", .value = args[0] }});
                return;
            }
            if (std.mem.find(u8, statement, "AS result_json") == null) return error.InvalidStatement;
            fixture.selects += 1;
        }
    };
    const rt = artifacts.runtime(std.testing.io, .standard);
    var probes: Script = .{ .maximum_inserts = 2 };
    const store = try d1.Store.init(scope, allocation, .{ .context = &probes, .execute = Script.execute });
    try std.testing.expectError(error.InvalidScope, store.get(rt, allocation, .{ .namespace = "elsewhere", .text = key.text }, 10));
    try std.testing.expectError(error.TransportFailed, store.put(rt.bounded(0), allocation, key, sample));
    try std.testing.expectEqual(@as(usize, 0), probes.inserts);
    try std.testing.expectEqual(action.Result.inserted, try store.put(rt, allocation, key, sample));
    try std.testing.expectEqual(@as(usize, 2), probes.inserts);
    try std.testing.expectEqual(@as(usize, 1), probes.selects);

    probes = .{ .maximum_inserts = 10 };
    try std.testing.expectError(error.D1PublicationLost, store.put(rt, allocation, key, sample));
    try std.testing.expectEqual(d1.max_publication_attempts, probes.inserts);
    try std.testing.expectEqual(d1.max_publication_attempts, probes.selects);
}

test "D1 action cache distinguishes provider shape, invalid JSON, and noncanonical results" {
    const Script = struct {
        value: db.Value,
        duplicate: bool = false,

        fn execute(context: ?*anyopaque, _: Allocator, _: Io, _: Io.Timeout, statement: []const u8, _: []const db.Value, sink: db.RowSink) db.DatabaseError!void {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            if (std.mem.startsWith(u8, statement, "INSERT")) return;
            const fields: []const db.Field = &.{.{ .name = "result_json", .value = fixture.value }};
            try sink.row(sink.context, fields);
            if (fixture.duplicate) try sink.row(sink.context, fields);
        }
    };
    const rt = artifacts.runtime(std.testing.io, .standard);
    var probe: Script = .{ .value = .{ .integer = 12 } };
    const store = try d1.Store.init(scope, allocation, .{ .context = &probe, .execute = Script.execute });
    try std.testing.expectError(error.D1ResultInvalid, store.put(rt, allocation, key, sample));
    probe.value = .{ .text = "{" };
    try std.testing.expectError(error.D1ResultInvalid, store.put(rt, allocation, key, sample));
    probe.value = .{ .text = "-0" };
    try std.testing.expectError(error.D1ResultInvalid, store.put(rt, allocation, key, sample));
    probe.value = .{ .text = " { \"x\":\"\\ud800\" } " };
    try std.testing.expectError(error.D1ResultNonCanonical, store.put(rt, allocation, key, sample));
    probe.value = .{ .text = sample.result_json };
    try std.testing.expectEqual(action.Result.identical, try store.put(rt, allocation, key, sample));
    probe.duplicate = true;
    try std.testing.expectError(error.D1ResultInvalid, store.put(rt, allocation, key, sample));
}

pub fn sqliteConformance(allocator: Allocator, io: Io, library_path: []const u8) !void {
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    var path: [std.fs.max_path_bytes]u8 = undefined;
    const length = try temporary.dir.realPath(io, &path);
    const filename = try std.fmt.allocPrintSentinel(allocator, "{s}/action-cache.sqlite", .{path[0..length]}, 0);
    defer allocator.free(filename);
    const rt = artifacts.runtime(io, crypto.Digest.standard);
    {
        var first = try sqlite.Connection.open(&library, io, filename, .{});
        defer first.close() catch |err| std.log.err("closing D1 fixture: {t}", .{err});
        const client = first.service();
        for (d1.migrations) |migration| {
            for (migration) |statement| _ = try client.execute(allocator, io, statement, &.{}, null);
        }
        var binding = try d1.SqliteBinding.init(client);
        var store = try d1.Store.init(scope, allocator, binding.service());
        const service = store.service();
        try std.testing.expectEqual(action.Result.inserted, try service.put(service.context, rt, allocator, key, sample));
        try expectBody(service, rt, allocator, sample.body);
        try expectAccess(client, allocator, io, 0);
        try std.testing.expectError(error.D1RowInvalid, store.get(rt, allocator, key, sample.body.len - 1));

        _ = try client.execute(allocator, io, "UPDATE smithers_build_cache_entry SET last_accessed_at='2001-01-01T00:00:00.000Z'", &.{}, null);
        try expectBody(service, rt, allocator, sample.body);
        try expectBody(service, rt, allocator, sample.body);
        try expectAccess(client, allocator, io, 1);
        _ = try client.execute(allocator, io, "UPDATE smithers_build_cache_entry SET access_count=9223372036854775807", &.{}, null);
        try std.testing.expectEqual(action.Result.conflict, try service.put(service.context, rt, allocator, key, changed));
        try expectAccess(client, allocator, io, std.math.maxInt(i64));
        try std.testing.expectError(error.Constraint, client.execute(allocator, io, "UPDATE smithers_build_cache_entry SET recorded_run_id = 'legacy'", &.{}, null));
        _ = try client.execute(allocator, io, "UPDATE smithers_build_cache_entry SET recorded_run_id='legacy', recorded_event_seq=9", &.{}, null);
    }
    var reopened = try sqlite.Connection.open(&library, io, filename, .{ .create = false });
    defer reopened.close() catch |err| std.log.err("closing reopened D1 fixture: {t}", .{err});
    const connection = reopened.service();
    var binding = try d1.SqliteBinding.init(connection);
    var store = try d1.Store.init(scope, allocator, binding.service());
    const service = store.service();
    try expectBody(service, rt, allocator, sample.body);
    try std.testing.expectEqual(action.Result.identical, try store.put(rt, allocator, key, sample));
    try std.testing.expect(!try service.delete(service.context, rt, key, .{ .run_id = "legacy", .event_seq = 8 }));
    try std.testing.expect(try service.delete(service.context, rt, key, .{ .run_id = "legacy", .event_seq = 9 }));
    try std.testing.expectEqual(@as(?[]u8, null), try store.get(rt, allocator, key, 100));
    try std.testing.expectEqual(action.Result.inserted, try store.put(rt, allocator, key, changed));
    try std.testing.expect(!try store.delete(rt, key, .{ .run_id = "legacy", .event_seq = 9 }));
    try expectBody(service, rt, allocator, changed.body);
    try std.testing.expect(try store.delete(rt, key, null));
    try std.testing.expect(!try store.delete(rt, key, null));

    var peer = try sqlite.Connection.open(&library, io, filename, .{ .create = false });
    defer peer.close() catch |err| std.log.err("closing D1 fixture peer: {t}", .{err});
    var interleaving: Interleave = .{ .main = binding.service(), .peer = peer.service(), .next = .lose_winner };
    var racing = try d1.Store.init(scope, allocator, .{ .context = &interleaving, .execute = Interleave.execute });
    try std.testing.expectEqual(action.Result.inserted, try store.put(rt, allocator, key, sample));
    try std.testing.expectEqual(action.Result.inserted, try racing.put(rt, allocator, key, changed));
    try std.testing.expectEqual(Interleave.Mode.normal, interleaving.next);
    try expectBody(service, rt, allocator, changed.body);

    _ = try connection.execute(allocator, io, "UPDATE smithers_build_cache_entry SET recorded_run_id='legacy', recorded_event_seq=9", &.{}, null);
    interleaving.next = .replace_before_fence;
    try std.testing.expect(!try racing.delete(rt, key, .{ .run_id = "legacy", .event_seq = 9 }));
    try std.testing.expectEqual(Interleave.Mode.normal, interleaving.next);
    try expectBody(service, rt, allocator, sample.body);
    try std.testing.expect(try racing.delete(rt, key, .{ .run_id = "new-run", .event_seq = 1 }));
}

const Interleave = struct {
    const Mode = enum { normal, lose_winner, replace_before_fence };
    main: d1.Binding,
    peer: db.SqlClient,
    next: Mode,

    fn execute(context: ?*anyopaque, allocator: Allocator, io: Io, timeout: Io.Timeout, statement: []const u8, args: []const db.Value, sink: db.RowSink) db.DatabaseError!void {
        const fixture: *Interleave = @ptrCast(@alignCast(context.?));
        switch (fixture.next) {
            .lose_winner => if (std.mem.find(u8, statement, "AS result_json") != null) {
                _ = try fixture.peer.execute(allocator, io, "DELETE FROM smithers_build_cache_entry", &.{}, null);
                fixture.next = .normal;
            },
            .replace_before_fence => if (std.mem.find(u8, statement, "AND recorded_run_id = ?") != null) {
                _ = try fixture.peer.execute(allocator, io, "DELETE FROM smithers_build_cache_entry", &.{}, null);
                _ = try fixture.peer.execute(allocator, io,
                    \\INSERT INTO smithers_build_cache_entry(
                    \\key_digest, entry_json, result_json, recorded_run_id, recorded_event_seq
                    \\) VALUES (?, ?, ?, 'new-run', 1)
                , &.{ .{ .text = key.text }, .{ .text = sample.body }, .{ .text = sample.result_json } }, null);
                fixture.next = .normal;
            },
            .normal => {},
        }
        try fixture.main.execute(fixture.main.context, allocator, io, timeout, statement, args, sink);
    }
};

fn expectBody(service: action.Store, runtime: artifacts.Runtime, allocator: Allocator, expected: []const u8) !void {
    const owned = try service.get(service.context, runtime, allocator, key, action.max_body_bytes);
    const text = owned orelse return error.TestUnexpectedResult;
    defer allocator.free(text);
    try std.testing.expectEqualStrings(expected, text);
}

fn expectAccess(client: db.SqlClient, allocator: Allocator, io: Io, expected: i64) !void {
    const Counter = struct {
        observed: ?i64 = null,

        fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
            const result: *@This() = @ptrCast(@alignCast(context.?));
            if (fields.len != 1 or fields[0].value != .integer or result.observed != null) return error.InvalidStatement;
            result.observed = fields[0].value.integer;
        }
    };
    var result: Counter = .{};
    _ = try client.execute(allocator, io, "SELECT access_count FROM smithers_build_cache_entry", &.{}, .{ .context = &result, .row = Counter.read });
    try std.testing.expectEqual(@as(?i64, expected), result.observed);
}
