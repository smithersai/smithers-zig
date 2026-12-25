//! Verify generated catalog admission and JSON transport of projected apps.
const std = @import("std");
const smithers = @import("smithers");
const home = smithers.targets.home;
const factory = smithers.targets.factory_catalog;
const Json = std.json.Value;
const testing = std.testing;

fn generated(_: void, smith: *testing.Smith) !void {
    const allocator = testing.allocator;
    var buffer: [4096]u8 = undefined;
    const input = smith.in orelse buffer[0..smith.slice(&buffer)];
    const bytes = input[0..@min(input.len, buffer.len)];
    var replacement: std.ArrayList(u8) = .empty;
    defer replacement.deinit(allocator);
    const utf8 = try smithers.text_decode.replaceInvalidText(allocator, &replacement, bytes);
    try testing.expect(std.unicode.utf8ValidateSlice(utf8));
    if (std.unicode.utf8ValidateSlice(bytes)) try testing.expectEqualStrings(bytes, utf8);
    const parsed = smithers.targets.generated_json.parse(allocator, bytes) catch |err| switch (err) {
        error.CanonicalMalformed, error.CanonicalDocumentTooLarge, error.CanonicalDuplicateMember => return,
        error.OutOfMemory => return err,
    };
    defer parsed.deinit();
    if (home.apps(allocator, testing.io, parsed.value)) |apps| {
        defer allocator.free(apps);
        var offset: usize = 0;
        if (parsed.value.object.get("blocks")) |blocks| {
            try expectBlocks(blocks, apps, &offset);
        } else {
            const sections = parsed.value.object.get("sections").?.array.items;
            for (sections) |section| try expectBlocks(section.object.get("blocks").?, apps, &offset);
        }
        try testing.expectEqual(apps.len, offset);
        var wire: std.Io.Writer.Allocating = .init(allocator);
        defer wire.deinit();
        try std.json.Stringify.value(apps, .{}, &wire.writer);
        try testing.expect(std.unicode.utf8ValidateSlice(wire.written()));
        const decoded = try smithers.canonical.parseDocumentWith(allocator, wire.written(), .{ .lone_surrogates = .escape });
        defer decoded.deinit();
        try testing.expectEqual(apps.len, decoded.value.array.items.len);
        for (apps, decoded.value.array.items) |app, value| {
            try testing.expectEqualStrings(app.flow, value.object.get("flow").?.string);
            try testing.expectEqualStrings(app.title, value.object.get("title").?.string);
            try testing.expectEqualStrings(@tagName(app.picture), value.object.get("picture").?.string);
        }
    } else |err| switch (err) {
        error.InvalidHomeDocument => {},
        error.OutOfMemory, error.Canceled => |cause| return cause,
    }
    if (factory.read(allocator, parsed.value)) |entries| {
        defer allocator.free(entries);
        const rows = parsed.value.object.get("flows").?.array.items;
        try testing.expectEqual(rows.len, entries.len);
        for (rows, entries) |row, entry| {
            try testing.expectEqualStrings(row.object.get("id").?.string, entry.id);
            try testing.expectEqual(row.object.get("featured").?.bool, entry.featured);
            switch (row.object.get("summary").?) {
                .null => try testing.expect(entry.summary == null),
                .string => |summary| try testing.expectEqualStrings(summary, entry.summary.?),
                else => return error.InvalidProjectedSummary,
            }
        }
    } else |err| switch (err) {
        error.InvalidFactoryProjection => {},
        error.OutOfMemory => return err,
    }
}

fn expectBlocks(blocks: Json, apps: []const home.App, offset: *usize) !void {
    for (blocks.array.items) |block| {
        const fields = block.object;
        if (!std.mem.eql(u8, fields.get("type").?.string, "app")) continue;
        try testing.expect(offset.* < apps.len);
        const app = apps[offset.*];
        try testing.expectEqualStrings(fields.get("flow").?.string, app.flow);
        try testing.expectEqualStrings(fields.get("title").?.string, app.title);
        try testing.expectEqualStrings(fields.get("picture").?.string, @tagName(app.picture));
        offset.* += 1;
    }
}

test "generated projections admit bounded JSON and preserve projected fields" {
    try testing.fuzz({}, generated, .{ .corpus = &.{
        "",
        "null",
        "{\"blocks\":[]}",
        "{\"blocks\":[{\"type\":\"app\",\"flow\":\"daily\",\"title\":\"Missing UTF-8 \xe2\x82 plus \\udfff\",\"picture\":\"schedule\"}]}",
        "{\"blocks\":[{\"type\":\"app\",\"flow\":\"daily\",\"title\":\"Invalid leads \xc0\x80\xc1\xbf\xf5\x80\x80\x80\xf7\x80x\",\"picture\":\"schedule\"}]}",
        "{\"sections\":[{\"blocks\":[{\"type\":\"app\",\"flow\":\"a\",\"title\":\"A\",\"picture\":\"review\"}]},{\"blocks\":[{\"type\":\"app\",\"flow\":\"b\",\"title\":\"B\",\"picture\":\"wiki\"}]}]}",
        "{\"blocks\":[{\"type\":\"links\",\"links\":[{\"label\":\"Guide\",\"url\":\"https://[::1]:443/docs\"}]}]}",
        "{\"blocks\":[{\"type\":\"links\",\"links\":[{\"label\":\"Guide\",\"url\":\"https://bücher.xn--fa-hia/\"}]}]}",
        "{\"blocks\":[{\"type\":\"links\",\"links\":[{\"label\":\"Guide\",\"url\":\"https://a\u{200d}b/\"}]}]}",
        "{\"summary\":\"Factory\",\"flows\":[{\"id\":\"daily\",\"description\":\"Daily\",\"summary\":\"\\ud800\",\"featured\":true,\"kind\":\"mdx\",\"path\":\"daily\",\"model\":null,\"modelInvocable\":true,\"capabilities\":[]}],\"on\":[],\"github\":{\"mirror\":\"none\",\"issues\":\"none\",\"changes\":\"none\"}}",
    } });
}
