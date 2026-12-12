//! Keyset paging for the two durable artifact root tables.
const std = @import("std");
const db = @import("../database.zig");
const roots = @import("disaster_recovery_roots.zig");

const Allocator = std.mem.Allocator;
pub const Source = enum { step_cache, attempts };
pub const Error = db.DatabaseError || roots.DecodeError;

pub fn mark(allocator: Allocator, writer: *db.DurableWriter, addresses: *roots.Addresses, source: Source, page_size: i64) Error!void {
    var cursor: Cursor = .{};
    defer cursor.deinit(allocator);
    const postgres = writer.client.dialect == .postgres;
    while (true) {
        var page: Page = .{ .allocator = allocator, .addresses = addresses, .source = source };
        defer page.cursor.deinit(allocator);
        const sink: db.RowSink = .{ .context = &page, .row = Page.row };
        const result = switch (source) {
            .step_cache => writer.query(if (postgres) cache_postgres else cache_sqlite, &.{
                .{ .text = cursor.key orelse "" },
                .{ .integer = page_size },
            }, sink),
            .attempts => writer.query(if (postgres) attempts_postgres else attempts_sqlite, &.{
                .{ .text = cursor.run_id orelse "" },
                .{ .text = cursor.key orelse "" },
                .{ .integer = cursor.attempt },
                .{ .integer = page_size },
            }, sink),
        };
        result catch |err| {
            if (page.corrupt and err == error.InvalidStatement) return error.ArtifactRootDecodeError;
            return err;
        };
        if (page.rows < page_size) return;
        // Bound params from the previous page stay alive until execution ends.
        std.mem.swap(Cursor, &cursor, &page.cursor);
    }
}

const cache_prefix = "SELECT key_digest, meta_json FROM flows_step_cache WHERE key_digest > ";
const cache_sqlite = cache_prefix ++ "?1 ORDER BY key_digest LIMIT ?2";
const cache_postgres = cache_prefix ++ "$1 ORDER BY key_digest LIMIT $2";
const attempts_prefix = "SELECT run_id, step_key_digest, attempt, meta_json, checkpoint_json FROM flows_attempts " ++
    "WHERE (run_id, step_key_digest, attempt) > ";
const attempts_order = " ORDER BY run_id, step_key_digest, attempt LIMIT ";
const attempts_sqlite = attempts_prefix ++ "(?1,?2,?3)" ++ attempts_order ++ "?4";
const attempts_postgres = attempts_prefix ++ "($1,$2,$3)" ++ attempts_order ++ "$4";

const Cursor = struct {
    run_id: ?[]u8 = null,
    key: ?[]u8 = null,
    attempt: i64 = -1,

    fn deinit(cursor: *Cursor, allocator: Allocator) void {
        if (cursor.run_id) |owned| allocator.free(owned);
        if (cursor.key) |owned| allocator.free(owned);
        cursor.* = .{};
    }
};

const Page = struct {
    allocator: Allocator,
    addresses: *roots.Addresses,
    source: Source,
    cursor: Cursor = .{},
    rows: i64 = 0,
    corrupt: bool = false,

    fn row(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const page: *Page = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        switch (page.source) {
            .step_cache => {
                if (fields.len != 2 or fields[0].value != .text or fields[0].value.text.len == 0 or fields[1].value != .text)
                    return page.invalid();
                try page.add(fields[1].value.text, null);
                page.cursor.deinit(page.allocator);
                page.cursor.key = try page.allocator.dupe(u8, fields[0].value.text);
            },
            .attempts => {
                if (fields.len != 5 or fields[0].value != .text or fields[0].value.text.len == 0 or
                    fields[1].value != .text or fields[1].value.text.len == 0 or
                    fields[2].value != .integer or fields[3].value != .text)
                    return page.invalid();
                const checkpoint = switch (fields[4].value) {
                    .null => null,
                    .text => |text| text,
                    else => return page.invalid(),
                };
                try page.add(fields[3].value.text, checkpoint);
                page.cursor.deinit(page.allocator);
                page.cursor.run_id = try page.allocator.dupe(u8, fields[0].value.text);
                page.cursor.key = try page.allocator.dupe(u8, fields[1].value.text);
                page.cursor.attempt = fields[2].value.integer;
            },
        }
        page.rows += 1;
    }

    fn add(page: *Page, meta: []const u8, checkpoint: ?[]const u8) db.DatabaseError!void {
        roots.addRow(page.addresses, page.allocator, page.allocator, meta, checkpoint) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.ArtifactRootDecodeError => return page.invalid(),
        };
    }

    fn invalid(page: *Page) db.DatabaseError {
        page.corrupt = true;
        return error.InvalidStatement;
    }
};
