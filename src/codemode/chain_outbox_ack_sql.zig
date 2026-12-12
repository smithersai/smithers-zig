//! Read-only confirmation of projected outbox evidence in the physical journal.
const std = @import("std");
const outbox = @import("chain_outbox.zig");
const projection = @import("chain_journal_projection.zig");
const events = @import("chain_events.zig");
const db = @import("../database.zig");
const journal = @import("../journal/model.zig");
const canonical = @import("../canonical.zig");
const json = @import("../rpc/json.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = outbox.Error;

pub const Reader = struct {
    writer: *db.DurableWriter,
    projector: *const projection.Projector,

    /// The projector and connection must belong to the authorized destination.
    /// Only a live, committed journal row can confirm a source coordinate.
    pub fn service(reader: *const Reader) outbox.Acknowledgement {
        return .{ .context = reader, .confirms = confirm };
    }

    fn confirm(context: ?*const anyopaque, arena: Allocator, io: Io, record: projection.Record) Error!bool {
        const reader: *const Reader = @ptrCast(@alignCast(context orelse return error.ReadFailed));
        try io.checkCancel();
        const options = reader.projector.options;
        if (!record.scope.eql(options.scope) or record.event_json.len > events.max_event_bytes) return false;
        if (!try options.authority.verify(options.authority.context, arena, io, options.scope)) return error.FenceLost;
        const source = &reader.projector.source_id;
        const expected_id = try journal.makeEventId(arena, options.scope.run_id, source, record.position);
        const args: []const db.Value = &.{
            .{ .text = options.scope.run_id },      .{ .text = source },  .{ .integer = record.position }, .{ .text = projection.event_type },
            .{ .integer = events.max_event_bytes }, .{ .integer = 8192 },
        };
        const statement = switch (reader.writer.client.dialect) {
            .sqlite => query("?", "length(CAST(payload_json AS BLOB))", "length(CAST(meta_json AS BLOB))"),
            .postgres => query("$", "octet_length(payload_json)", "octet_length(meta_json)"),
        };
        var row: Row = .{ .arena = arena };
        reader.writer.query(statement, args, .{ .context = &row, .row = Row.read }) catch |err| return switch (err) {
            error.Canceled, error.OutOfMemory => |host| host,
            error.InvalidStatement, error.Schema => error.DecodeFailed,
            else => error.ReadFailed,
        };
        const id = row.id orelse return false;
        if (!std.mem.eql(u8, id, expected_id)) return false;

        const metadata = json.parseTyped(Meta, arena, row.meta, .{ .max_frame = 8192, .max_depth = 8, .max_tokens = 128 }, true) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => false,
        };
        defer metadata.deinit();
        const seen = metadata.value.chainJournal;
        const hash = options.digest.digest(record.event_json) catch return error.ReadFailed;
        if (!std.mem.eql(u8, options.scope.lineage_id, metadata.value.lineageId) or !std.mem.eql(u8, options.scope.chain, seen.chain) or
            seen.version != 1 or seen.generation != options.scope.generation or seen.position != record.position or
            seen.revision != record.revision or !std.mem.eql(u8, seen.evidenceDigest, &hash)) return false;

        const original = try canonicalEvent(arena, record.event_json);
        const actual = try canonicalEvent(arena, row.body);
        if (!try options.authority.verify(options.authority.context, arena, io, options.scope)) return error.FenceLost;
        return std.mem.eql(u8, original, actual);
    }
};

const Meta = struct {
    lineageId: []const u8,
    chainJournal: struct {
        version: u8,
        chain: []const u8,
        generation: u53,
        position: u53,
        revision: u53,
        evidenceDigest: []const u8,
    },
};

const Row = struct {
    arena: Allocator,
    id: ?[]const u8 = null,
    body: []const u8 = "",
    meta: []const u8 = "",

    fn read(context: ?*anyopaque, columns: []const db.Field) db.DatabaseError!void {
        const row: *Row = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (row.id != null or columns.len != 3 or columns[0].value != .text or columns[1].value != .text or columns[2].value != .text)
            return error.InvalidStatement;
        row.id = try row.arena.dupe(u8, columns[0].value.text);
        row.body = try row.arena.dupe(u8, columns[1].value.text);
        row.meta = try row.arena.dupe(u8, columns[2].value.text);
    }
};

fn query(comptime prefix: []const u8, comptime body: []const u8, comptime meta: []const u8) []const u8 {
    return "SELECT event_id, CASE WHEN " ++ body ++ "<=" ++ prefix ++ "5 THEN payload_json END, " ++
        "CASE WHEN " ++ meta ++ "<=" ++ prefix ++ "6 THEN meta_json END FROM flows_journal_events WHERE run_id=" ++ prefix ++
        "1 AND source_id=" ++ prefix ++ "2 AND source_seq=" ++ prefix ++ "3 AND event_type=" ++ prefix ++ "4";
}

fn canonicalEvent(arena: Allocator, body: []const u8) Error![]const u8 {
    var parsed = events.decode(arena, body) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.DecodeFailed,
    };
    defer parsed.deinit();
    const projected = events.toValue(arena, parsed.event) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.DecodeFailed,
    };
    return canonical.serialize(arena, projected) catch |err| return switch (err) {
        error.OutOfMemory, error.WriteFailed => error.OutOfMemory,
        else => error.DecodeFailed,
    };
}
