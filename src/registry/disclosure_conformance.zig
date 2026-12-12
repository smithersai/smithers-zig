const std = @import("std");
const disclosure = @import("disclosure.zig");
const registry = @import("../registry.zig");
const crypto = @import("../crypto.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const allocator = std.testing.allocator;
const io = std.testing.io;
const private_path = "/fixture/PRIVATE_PATH";
const private_source = "PRIVATE_PROVENANCE";
const private_prompt = "PRIVATE_BODY_TEXT";
const private_receipt = "PRIVATE_RECEIPT";
const private_frontmatter = "PRIVATE_FRONTMATTER";

fn sample(arena: Allocator, name: []const u8, prose: []const u8, visible: bool) !registry.Descriptor {
    var value: std.json.ObjectMap = .empty;
    try value.put(arena, "name", .{ .string = name });
    try value.put(arena, "description", .{ .string = prose });
    try value.put(arena, "receipt", .{ .string = private_receipt });
    try value.put(arena, "frontmatter", .{ .string = private_frontmatter });
    try value.put(arena, "prompt", .{ .string = private_prompt });
    return .{
        .value = .{ .object = value },
        .name = name,
        .path = private_path,
        .root = private_path,
        .source = private_source,
        .body_path = private_path,
        .body_kind = .Markdown,
        .content_digest = try crypto.Digest.standard.digest(private_prompt),
        .model_invocable = visible,
    };
}

test "registry Disclosure preserves stable JavaScript string order and model-hidden autocomplete entries" {
    var names = "alpha".*;
    var fixture: std.heap.ArenaAllocator = .init(allocator);
    defer fixture.deinit();
    const arena = fixture.allocator();
    const entries = [_]registry.Descriptor{
        try sample(arena, "\u{e000}", "BMP private-use character", true),
        try sample(arena, &names, "First alpha", false),
        try sample(arena, "\u{1f600}", "Astral character", true),
        try sample(arena, "alpha", "Second alpha", true),
        try sample(arena, "\xed\xa0\xbd", "Leading high surrogate", true),
    };
    var listed = try disclosure.toEntries(allocator, &entries);
    defer listed.deinit();
    for (listed.items, [5][]const u8{ "First alpha", "Second alpha", "Leading high surrogate", "Astral character", "BMP private-use character" }) |entry, expected|
        try std.testing.expectEqualStrings(expected, entry.description);
    const rendered = try disclosure.toXml(allocator, &entries);
    defer allocator.free(rendered);
    try std.testing.expectEqualStrings(
        "<available_skills>\n" ++
            "  <skill>\n    <name>alpha</name>\n    <description>Second alpha</description>\n  </skill>\n" ++
            "  <skill>\n    <name>\u{fffd}</name>\n    <description>Leading high surrogate</description>\n  </skill>\n" ++
            "  <skill>\n    <name>😀</name>\n    <description>Astral character</description>\n  </skill>\n" ++
            "  <skill>\n    <name>\u{e000}</name>\n    <description>BMP private-use character</description>\n  </skill>\n" ++
            "</available_skills>",
        rendered,
    );
    @memset(&names, 'x');
    try std.testing.expectEqualStrings("alpha", listed.items[0].name);
    try expectPrivate(rendered);
}

test "registry Disclosure repairs XML character data and escapes all five XML metacharacters" {
    var fixture: std.heap.ArenaAllocator = .init(allocator);
    defer fixture.deinit();
    const arena = fixture.allocator();
    const markup = "a<&>\"'";
    const prose = "\x00\x1f\r\n\ta\xed\xa0\x80\u{fdd0}\xed\xb0\x80\u{fdef}\u{fffe}\u{1fffe}\u{10ffff}😀e\u{0301}\u{feff}" ++ markup;
    const entry = try sample(arena, markup, prose, true);
    const rendered = try disclosure.toXml(allocator, &.{entry});
    defer allocator.free(rendered);
    try std.testing.expectEqualStrings(
        "<available_skills>\n  <skill>\n    <name>a&lt;&amp;&gt;&quot;&apos;</name>\n" ++
            "    <description>\u{fffd}\u{fffd}\r\n\ta\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}😀e\u{0301}\u{feff}a&lt;&amp;&gt;&quot;&apos;</description>\n" ++
            "  </skill>\n</available_skills>",
        rendered,
    );
    try std.testing.expect(std.unicode.utf8ValidateSlice(rendered));
    const empty = try disclosure.toXml(allocator, &.{try sample(arena, "hidden", "Private administrative flow", false)});
    defer allocator.free(empty);
    try std.testing.expectEqualStrings("<available_skills>\n</available_skills>", empty);
    try expectPrivate(rendered);
}

const declared_source: registry.Source = .{ .name = private_source, .root = private_path };
const Fixture = struct {
    host: ?*registry.Registry = null,
    changed: bool = false,
    refresh_before_grant: bool = false,
    alpha_revoked: bool = false,
    unavailable: bool = false,
    body_reads: usize = 0,
    seen: [16]Token = undefined,
    count: usize = 0,

    const Name = enum { alpha, hidden, private, zebra };
    const Token = struct { audience: disclosure.Audience, name: Name };

    fn scan(context: ?*anyopaque, arena: Allocator, host: Io, source: registry.Source) registry.DiscoveryError!registry.SourceScan {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        const names: []const Name = if (fixture.changed) &.{.zebra} else &.{ .private, .zebra, .hidden, .alpha };
        const output = try arena.alloc(std.json.Value, names.len);
        const content = crypto.Digest.standard.digest(private_prompt) catch return error.Unknown;
        var projector: registry.markdown.Projector = .{ .frontmatter = registry.markdown.json_frontmatter };
        const project = projector.service();
        for (names, output) |name, *slot| {
            const label = @tagName(name);
            const directory = try std.fmt.allocPrint(arena, "{s}/{s}", .{ source.root, label });
            const header = try std.fmt.allocPrint(
                arena,
                "---\n{{\"description\":\"{s} description\",\"disable-model-invocation\":{s},\"metadata\":{{\"secret\":\"{s}\"}},\"capabilities\":[\"memory:read:PRIVATE_CAPABILITY\"]}}\n---\n{s}",
                .{ label, if (name == .hidden) "true" else "false", private_frontmatter, private_prompt },
            );
            const projected = try project.project(project.context, arena, host, .{
                .filename = "flow.mdx",
                .path = try std.mem.concat(arena, u8, &.{ directory, "/flow.mdx" }),
                .directory = directory,
                .root = source.root,
                .path_name = label,
                .metadata = header,
                .content_digest = content,
                .source = source,
            });
            slot.* = projected.descriptor orelse return error.ReadFailed;
            try slot.object.put(arena, "executionReceipt", .{ .string = private_receipt });
        }
        return .{ .entries = output };
    }

    fn body(context: ?*anyopaque, _: Allocator, _: Io, _: []const u8, _: []const u8, _: usize) registry.RegistryError![]u8 {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        fixture.body_reads += 1;
        return error.BodyUnavailable;
    }

    fn authorize(context: ?*anyopaque, _: Allocator, host: Io, audience: disclosure.Audience, name: []const u8) disclosure.Error!bool {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        try host.checkCancel();
        const label = std.meta.stringToEnum(Name, name) orelse return error.GrantUnavailable;
        if (fixture.count == fixture.seen.len) return error.GrantUnavailable;
        fixture.seen[fixture.count] = .{ .audience = audience, .name = label };
        fixture.count += 1;
        if (fixture.refresh_before_grant) {
            fixture.refresh_before_grant = false;
            fixture.changed = true;
            const registry_host = fixture.host orelse return error.GrantUnavailable;
            registry_host.refresh(&.{declared_source}) catch |err| switch (err) {
                error.OutOfMemory, error.Canceled => |native| return native,
                else => return error.GrantUnavailable,
            };
        }
        if (fixture.unavailable and label == .zebra) return error.GrantUnavailable;
        return label != .private and (label != .alpha or !fixture.alpha_revoked);
    }
};

fn expectPrivate(text: []const u8) !void {
    for ([_][]const u8{ private_path, private_source, private_prompt, private_receipt, private_frontmatter, "PRIVATE_CAPABILITY" }) |needle|
        try std.testing.expect(std.mem.indexOf(u8, text, needle) == null);
}

test "registry Disclosure holds one registry snapshot and applies current grants before copying metadata" {
    var fixture: Fixture = .{};
    var retained = scope: {
        var host = try registry.Registry.init(allocator, io, .standard, .{ .context = &fixture, .scan = Fixture.scan }, .{ .context = &fixture, .read = Fixture.body }, &.{declared_source});
        defer host.deinit();
        fixture.host = &host;
        const catalog: disclosure.Catalog = .{ .registry = &host, .grant = .{ .context = &fixture, .allows = Fixture.authorize } };
        const once = try catalog.xml(allocator, io);
        defer allocator.free(once);
        try expectPrivate(once);
        try std.testing.expect(std.mem.indexOf(u8, once, "<name>hidden</name>") == null);
        try std.testing.expect(std.mem.indexOf(u8, once, "<name>private</name>") == null);
        try std.testing.expectEqualSlices(Fixture.Token, &.{
            .{ .audience = .model, .name = .alpha }, .{ .audience = .model, .name = .private }, .{ .audience = .model, .name = .zebra },
        }, fixture.seen[0..fixture.count]);
        fixture.count = 0;
        const twice = try catalog.xml(allocator, io);
        defer allocator.free(twice);
        try std.testing.expectEqualStrings(once, twice);

        fixture.count = 0;
        fixture.alpha_revoked = true;
        const revoked = try catalog.xml(allocator, io);
        defer allocator.free(revoked);
        try std.testing.expect(std.mem.indexOf(u8, revoked, "<name>alpha</name>") == null);
        try std.testing.expect(std.mem.indexOf(u8, revoked, "<name>zebra</name>") != null);
        fixture.alpha_revoked = false;

        fixture.count = 0;
        fixture.unavailable = true;
        try std.testing.expectError(error.GrantUnavailable, catalog.entries(allocator, io));
        fixture.unavailable = false;
        fixture.count = 0;
        fixture.refresh_before_grant = true;
        var earlier = try catalog.entries(allocator, io);
        errdefer earlier.deinit();
        try std.testing.expectEqualSlices(Fixture.Token, &.{
            .{ .audience = .autocomplete, .name = .alpha },   .{ .audience = .autocomplete, .name = .hidden },
            .{ .audience = .autocomplete, .name = .private }, .{ .audience = .autocomplete, .name = .zebra },
        }, fixture.seen[0..fixture.count]);
        var after = try catalog.entries(allocator, io);
        defer after.deinit();
        try std.testing.expectEqual(@as(usize, 1), after.items.len);
        try std.testing.expectEqualStrings("zebra", after.items[0].name);
        break :scope earlier;
    };
    defer retained.deinit();
    try std.testing.expectEqual(@as(usize, 3), retained.items.len);
    for (retained.items, [3][]const u8{ "alpha", "hidden", "zebra" }) |entry, name| {
        try std.testing.expectEqualStrings(name, entry.name);
        try expectPrivate(entry.description);
    }
    try std.testing.expectEqual(@as(usize, 0), fixture.body_reads);
}
