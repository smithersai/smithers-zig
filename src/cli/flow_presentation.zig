//! Read project presentation without running authored declarations.
const std = @import("std");
const smithers = @import("smithers");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
const LeafOpener = smithers.platform_node.LeafOpener;
const factory = smithers.targets.factory_catalog;
const home = smithers.targets.home;

pub const App = home.App;
pub const Row = struct {
    flowId: []const u8,
    description: []const u8,
    inputSchema: ?Json = null,
    featured: ?bool = null,
    summary: ?[]const u8 = null,
};

pub const Presentation = struct {
    catalog: ?[]const factory.Entry = null,
    apps: []const App = &.{},

    pub fn read(arena: Allocator, io: Io, root: Io.Dir, opener: LeafOpener, max_bytes: usize) !Presentation {
        const directory = root.openDir(io, ".smithers", .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.Canceled => return err,
            else => return .{},
        };
        defer directory.close(io);
        var result: Presentation = .{};
        if (try generated(arena, io, directory, opener, "factory.json", max_bytes)) |value| {
            result.catalog = factory.read(arena, value) catch |err| switch (err) {
                error.InvalidFactoryProjection => null,
                error.OutOfMemory => return err,
            };
        }
        if (try generated(arena, io, directory, opener, "home.json", max_bytes)) |value| {
            result.apps = home.apps(arena, value) catch |err| switch (err) {
                error.InvalidHomeDocument => &.{},
                error.OutOfMemory => return err,
            };
        }
        return result;
    }

    pub fn present(presentation: Presentation, arena: Allocator, rows: []const Row) ![]const Row {
        const catalog = presentation.catalog orelse return rows;
        var by_id: std.StringHashMapUnmanaged(factory.Entry) = .empty;
        defer by_id.deinit(arena);
        for (catalog) |entry| try by_id.put(arena, entry.id, entry);
        var listed: std.StringHashMapUnmanaged(Row) = .empty;
        defer listed.deinit(arena);
        for (rows) |row| try listed.put(arena, row.flowId, decorate(row, by_id.get(row.flowId)));
        var featured: std.StringHashMapUnmanaged(void) = .empty;
        defer featured.deinit(arena);
        var result: std.ArrayList(Row) = .empty;
        errdefer result.deinit(arena);
        for (catalog) |entry| {
            if (!entry.featured) continue;
            const row = listed.get(entry.id) orelse continue;
            try result.append(arena, row);
            try featured.put(arena, entry.id, {});
        }
        for (rows) |row| {
            if (featured.contains(row.flowId)) continue;
            try result.append(arena, decorate(row, by_id.get(row.flowId)));
        }
        return result.toOwnedSlice(arena);
    }
};

fn decorate(row: Row, entry: ?factory.Entry) Row {
    return .{
        .flowId = row.flowId,
        .description = row.description,
        .featured = if (entry != null and entry.?.featured) true else null,
        .summary = if (entry) |found| found.summary else null,
    };
}

fn generated(arena: Allocator, io: Io, directory: Io.Dir, opener: LeafOpener, name: []const u8, max_bytes: usize) !?Json {
    const file = opener.open(opener.context, io, directory, name, .read) catch |err| switch (err) {
        error.Canceled => return err,
        else => return null,
    };
    defer file.close(io);
    const stat = file.stat(io) catch |err| switch (err) {
        error.Canceled => return err,
        else => return null,
    };
    if (stat.kind != .file or stat.nlink != 1 or stat.size > max_bytes) return null;
    var buffer: [4096]u8 = undefined;
    var reader = file.readerStreaming(io, &buffer);
    const bytes = reader.interface.allocRemaining(arena, .limited(max_bytes +| 1)) catch |err| switch (err) {
        error.OutOfMemory => return err,
        error.ReadFailed => {
            if (reader.err) |cause| if (cause == error.Canceled) return error.Canceled;
            return null;
        },
        error.StreamTooLong => return null,
    };
    return std.json.parseFromSliceLeaky(Json, arena, bytes, .{ .duplicate_field_behavior = .use_last }) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => return null,
    };
}
