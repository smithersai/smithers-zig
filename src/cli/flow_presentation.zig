//! Read project presentation without running authored declarations.
const std = @import("std");
const smithers = @import("smithers");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
const LeafOpener = smithers.platform_node.LeafOpener;
const factory = smithers.targets.factory_catalog;
const home = smithers.targets.home;
const json = smithers.targets.generated_json;

pub const App = home.App;
pub const Source = enum { local, remote };
pub const Row = struct {
    flowId: []const u8,
    description: []const u8,
    inputSchema: ?Json = null,
    featured: ?bool = null,
    summary: ?[]const u8 = null,

    pub fn jsonStringify(row: Row, stream: *std.json.Stringify) Io.Writer.Error!void {
        const String = smithers.canonical.LegacyString;
        try stream.write(.{
            .flowId = row.flowId,
            .description = row.description,
            .inputSchema = row.inputSchema,
            .featured = row.featured,
            .summary = if (row.summary) |summary| String{ .bytes = summary } else null,
        });
    }
};

pub const Presentation = struct {
    catalog: ?[]const factory.Entry = null,
    apps: []const App = &.{},

    pub fn read(allocator: Allocator, arena: Allocator, io: Io, root: Io.Dir, opener: LeafOpener) !Presentation {
        const directory = root.openDir(io, ".smithers", .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.Canceled => return err,
            else => return .{},
        };
        defer directory.close(io);
        var result: Presentation = .{};
        if (try generated(allocator, io, directory, opener, "factory.json")) |parsed| {
            defer parsed.deinit();
            const catalog = factory.read(allocator, parsed.value) catch |err| switch (err) {
                error.InvalidFactoryProjection => null,
                error.OutOfMemory => return err,
            };
            if (catalog) |entries| {
                defer allocator.free(entries);
                const stored = try arena.dupe(factory.Entry, entries);
                for (stored) |*entry| {
                    try io.checkCancel();
                    entry.id = try arena.dupe(u8, entry.id);
                    if (entry.summary) |summary| entry.summary = try arena.dupe(u8, summary);
                }
                result.catalog = stored;
            }
        }
        if (try generated(allocator, io, directory, opener, "home.json")) |parsed| {
            defer parsed.deinit();
            const apps = home.appsCancelable(allocator, io, parsed.value) catch |err| switch (err) {
                error.InvalidHomeDocument => return result,
                error.OutOfMemory, error.Canceled => |cause| return cause,
            };
            defer allocator.free(apps);
            const stored = try arena.dupe(App, apps);
            for (stored) |*app| {
                try io.checkCancel();
                app.flow = try arena.dupe(u8, app.flow);
                app.title = try arena.dupe(u8, app.title);
            }
            result.apps = stored;
        }
        return result;
    }

    pub fn present(presentation: Presentation, arena: Allocator, rows: []const Row, max_rows: usize, source: Source) !?[]const Row {
        const catalog = presentation.catalog orelse return null;
        var by_id: std.StringHashMapUnmanaged(factory.Entry) = .empty;
        defer by_id.deinit(arena);
        for (catalog) |entry| try by_id.put(arena, entry.id, entry);
        var listed: std.StringHashMapUnmanaged(Row) = .empty;
        defer listed.deinit(arena);
        for (rows) |row| try listed.put(arena, row.flowId, decorate(row, by_id.get(row.flowId), source));
        var featured: std.StringHashMapUnmanaged(void) = .empty;
        defer featured.deinit(arena);
        var result: std.ArrayList(Row) = .empty;
        defer result.deinit(arena);
        for (catalog) |entry| {
            if (!entry.featured) continue;
            const row = listed.get(entry.id) orelse continue;
            if (result.items.len == max_rows) return null;
            try result.append(arena, row);
            try featured.put(arena, entry.id, {});
        }
        for (rows) |row| {
            if (featured.contains(row.flowId)) continue;
            if (result.items.len == max_rows) return null;
            try result.append(arena, decorate(row, by_id.get(row.flowId), source));
        }
        return @as([]const Row, try result.toOwnedSlice(arena));
    }
};

fn decorate(row: Row, entry: ?factory.Entry, source: Source) Row {
    return .{
        .flowId = row.flowId,
        .description = row.description,
        .inputSchema = if (source == .remote) row.inputSchema else null,
        .featured = if (entry != null and entry.?.featured) true else null,
        .summary = if (entry) |found| found.summary else null,
    };
}

fn generated(allocator: Allocator, io: Io, directory: Io.Dir, opener: LeafOpener, name: []const u8) !?std.json.Parsed(Json) {
    const max_bytes = json.max_source_bytes;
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
    const bytes = reader.interface.allocRemaining(allocator, .limited(max_bytes +| 1)) catch |err| switch (err) {
        error.OutOfMemory => return err,
        error.ReadFailed => {
            if (reader.err) |cause| if (cause == error.Canceled) return error.Canceled;
            return null;
        },
        error.StreamTooLong => return null,
    };
    defer allocator.free(bytes);
    if (bytes.len > max_bytes) return null;
    try io.checkCancel();
    return json.parse(allocator, bytes) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => return null,
    };
}
