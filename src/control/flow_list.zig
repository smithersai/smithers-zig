//! A detached Control flow listing over a scoped Registry view.
const std = @import("std");
const registry = @import("../registry.zig");
const json = @import("../rpc/json.zig");
const protocol = @import("protocol.zig");
const offset = @import("offset.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const Row = struct {
    flowId: []const u8,
    description: []const u8,
    inputSchema: ?json.Json = null,
};
pub const Page = struct {
    _tag: []const u8 = "flows",
    items: []const Row,
    warnings: ?[]const registry.Warning = null,
    nextCursor: ?[]const u8 = null,
};
pub const Result = protocol.DomainPage;
pub const ReadError = Allocator.Error || Io.Cancelable || error{DiscoveryUnavailable};

/// The caller grants a registry projection for this authenticated principal.
pub const Source = struct {
    context: *const anyopaque,
    view: *const fn (*const anyopaque, Io, protocol.Access) ReadError!registry.View,
};

pub const Local = struct {
    registry: *registry.Registry,

    pub fn source(local: *const Local) Source {
        return .{ .context = local, .view = acquire };
    }

    fn acquire(context: *const anyopaque, io: Io, _: protocol.Access) ReadError!registry.View {
        try io.checkCancel();
        const local: *const Local = @ptrCast(@alignCast(context));
        return local.registry.view() catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |host| host,
            else => error.DiscoveryUnavailable,
        };
    }
};

pub fn list(arena: Allocator, io: Io, access: protocol.Access, source: ?Source, fields: json.Object) !Result {
    const request = try offset.Request.decode(fields);
    const start = request.start() catch return .{ .fail = .{ .InvalidInput = "cursor: must be a cursor this listing returned" } };
    const port = source orelse return .{ .page = try protocol.objectFrom(arena, Page{ .items = &.{} }) };
    var view = port.view(port.context, io, access) catch |err| switch (err) {
        error.DiscoveryUnavailable => return .{ .fail = .{ .Unavailable = "flow discovery" } },
        else => |host| return host,
    };
    defer view.deinit();
    const entries = view.entries();
    const first: usize = @intCast(@min(start, entries.len));
    const end = @min(first + request.limit, entries.len);
    const rows = try arena.alloc(Row, end - first);
    defer arena.free(rows);
    for (entries[first..end], rows) |entry, *row| {
        try io.checkCancel();
        row.* = try projectRow(arena, entry);
    }
    const warnings = view.warnings();
    return .{ .page = try protocol.objectFrom(arena, Page{
        .items = rows,
        .warnings = if (warnings.len != 0) warnings else null,
        .nextCursor = try offset.Request.next(arena, end, entries.len),
    }) };
}

/// The descriptor stays alive while the projected row is in use.
pub fn projectRow(arena: Allocator, entry: registry.Descriptor) !Row {
    const document = try json.object(entry.value);
    return .{
        .flowId = entry.name,
        .description = try json.field(document, "description"),
        .inputSchema = try schema(arena, try json.require(document, "input")),
    };
}

fn schema(arena: Allocator, input: json.Json) !?json.Json {
    const fields = try json.object(input);
    const tag = try json.field(fields, "_tag");
    if (std.mem.eql(u8, tag, "Inline") or std.mem.eql(u8, tag, "Module")) return fields.get("document");
    if (!std.mem.eql(u8, tag, "MarkdownArgs")) return null;
    return try protocol.objectFrom(arena, .{
        .dialect = "draft-2020-12",
        .schema = .{
            .type = "object",
            .properties = .{ .args = .{ .type = "string" } },
            .required = [_][]const u8{"args"},
            .additionalProperties = true,
        },
        .definitions = json.Json{ .object = .empty },
    });
}

test {
    _ = @import("offset.zig");
}

test "Control lists pinned discovery metadata without evaluating flow bodies" {
    const Fixture = struct {
        fn scan(_: ?*anyopaque, allocator: Allocator, _: Io, input: registry.Source) registry.DiscoveryError!registry.SourceScan {
            const bodies = try allocator.alloc(json.Json, 3);
            const refs = [_][]const u8{
                "{\"_tag\":\"MarkdownArgs\"}",
                "{\"_tag\":\"Module\",\"path\":\"/flows/module/flow.zig\",\"field\":\"input\",\"document\":{\"type\":\"integer\"}}",
                "{\"_tag\":\"None\"}",
            };
            for ([_][]const u8{ "prompt", "module", "private" }, refs, bodies) |name, ref, *body| {
                const descriptor = try std.fmt.allocPrint(allocator,
                    \\{{"name":"{s}","description":"Fixture","path":"/flows/{s}/flow.zig",
                    \\  "body":{{"_tag":"Module","path":"/flows/{s}/flow.zig"}},
                    \\  "input":{s},"output":{{"_tag":"None"}},"effects":{{}},"frontmatter":{{}},
                    \\  "flows":[],"capabilities":[],"model":{{"_tag":"None"}},"placement":{{"_tag":"None"}},
                    \\  "modelInvocable":false,"provenance":{{"source":"fixture","root":"{s}"}}}}
                , .{ name, name, name, ref, input.root });
                body.* = std.json.parseFromSliceLeaky(json.Json, allocator, descriptor, .{}) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.ReadFailed,
                };
            }
            const warnings = try allocator.dupe(registry.Warning, &.{.{
                .code = .unsupported_module_metadata,
                .path = "/flows/no-meta/flow.zig",
                .message = "Declared metadata is unavailable",
            }});
            return .{ .entries = bodies, .warnings = warnings };
        }

        fn read(_: ?*anyopaque, _: Allocator, _: Io, _: []const u8, _: []const u8, _: usize) registry.RegistryError![]u8 {
            return error.BodyUnavailable;
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var service = try registry.Registry.init(allocator, io, .standard, .{ .context = null, .scan = Fixture.scan }, .{
        .context = null,
        .read = Fixture.read,
    }, &.{.{ .name = "fixture", .root = "/flows" }});
    defer service.deinit();
    const local: Local = .{ .registry = &service };
    const access: protocol.Access = .{ .principal = .{ .actor = .{ .id = "viewer", .kind = "user" }, .stamped_at = 0 } };
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const first = try protocol.objectFrom(scratch, .{ .limit = 2 });
    const projected = (try list(scratch, io, access, local.source(), first.object)).page.object;
    try std.testing.expectEqualStrings("flows", projected.get("_tag").?.string);
    try std.testing.expectEqualStrings("2", projected.get("nextCursor").?.string);
    const rows = projected.get("items").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), rows.len);
    try std.testing.expectEqualStrings("prompt", rows[0].object.get("flowId").?.string);
    const markdown = rows[0].object.get("inputSchema").?.object;
    try std.testing.expectEqualStrings("draft-2020-12", markdown.get("dialect").?.string);
    try std.testing.expect(markdown.get("definitions").? == .object);
    try std.testing.expectEqualStrings("string", markdown.get("schema").?.object.get("properties").?.object.get("args").?.object.get("type").?.string);
    try std.testing.expectEqualStrings("integer", rows[1].object.get("inputSchema").?.object.get("type").?.string);
    try std.testing.expectEqualStrings("unsupported_module_metadata", projected.get("warnings").?.array.items[0].object.get("code").?.string);

    const second = try protocol.objectFrom(scratch, .{ .cursor = "2" });
    const continued = (try list(scratch, io, access, local.source(), second.object)).page.object;
    const remaining = continued.get("items").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), remaining.len);
    try std.testing.expectEqualStrings("private", remaining[0].object.get("flowId").?.string);
    try std.testing.expect(remaining[0].object.get("inputSchema") == null);
    try std.testing.expect(continued.get("nextCursor") == null);
    const missing = (try list(scratch, io, access, null, first.object)).page.object;
    try std.testing.expectEqual(@as(usize, 0), missing.get("items").?.array.items.len);
}
