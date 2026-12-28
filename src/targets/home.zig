//! Admission and app projection for the generated homepage document.
const std = @import("std");
const canonical = @import("../canonical.zig");
const text = @import("../text_decode.zig");
const idna = @import("../url_idna.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Object = std.json.ObjectMap;
const maximum_blocks = 32;
const maximum_sections = 8;

pub const App = struct {
    flow: []const u8,
    title: []const u8,
    picture: Picture,

    pub fn jsonStringify(app: App, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.write(.{
            .flow = app.flow,
            .title = canonical.LegacyString{ .bytes = app.title },
            .picture = app.picture,
        });
    }
};

const Picture = enum { issue, review, wiki, schedule };
const Kind = enum { text, links, flows, prompt, app, markdown, stack, view, hero, code, cards, stats, releases, issues, runs, action };
pub const Error = Allocator.Error || error{InvalidHomeDocument};
pub const CancelableError = Error || std.Io.Cancelable;

/// Owns the returned slice. App text borrows from the admitted document.
pub fn apps(allocator: Allocator, document: Json) Error![]App {
    return projectApps(allocator, null, document) catch |err| switch (err) {
        error.Canceled => unreachable, // No cancellation checks without an I/O context.
        else => |cause| return cause,
    };
}

/// Like apps, with cancellation checks before admission and between blocks.
pub fn appsCancelable(allocator: Allocator, io: std.Io, document: Json) CancelableError![]App {
    return projectApps(allocator, io, document);
}

fn projectApps(allocator: Allocator, io: ?std.Io, document: Json) CancelableError![]App {
    if (io) |active| try active.checkCancel();
    if (document != .object) return error.InvalidHomeDocument;
    const fields = document.object;
    var result: std.ArrayList(App) = .empty;
    errdefer result.deinit(allocator);
    if (fields.get("blocks")) |blocks| {
        if (fields.contains("sections")) return error.InvalidHomeDocument;
        try appendApps(allocator, io, &result, blocks);
    } else {
        const sections = fields.get("sections") orelse return error.InvalidHomeDocument;
        if (sections != .array or sections.array.items.len > maximum_sections or
            !(try optionalWith(allocator, fields, "docs", docsUrl)) or !optional(fields, "contributors", contributors)) return error.InvalidHomeDocument;
        var remaining: usize = maximum_blocks;
        for (sections.array.items) |section| {
            if (section != .object) return error.InvalidHomeDocument;
            const fields_section = section.object;
            const blocks = fields_section.get("blocks") orelse return error.InvalidHomeDocument;
            if (blocks != .array or blocks.array.items.len > remaining or
                !optional(fields_section, "title", title) or !optional(fields_section, "audience", audience)) return error.InvalidHomeDocument;
            remaining -= blocks.array.items.len;
            try appendApps(allocator, io, &result, blocks);
        }
    }
    return result.toOwnedSlice(allocator);
}

fn appendApps(allocator: Allocator, io: ?std.Io, result: *std.ArrayList(App), blocks: Json) CancelableError!void {
    if (blocks != .array) return error.InvalidHomeDocument;
    for (blocks.array.items) |block| {
        if (io) |active| try active.checkCancel();
        const kind = (try validBlock(allocator, block)) orelse return error.InvalidHomeDocument;
        if (kind != .app) continue;
        try result.append(allocator, .{
            .flow = block.object.get("flow").?.string,
            .title = block.object.get("title").?.string,
            .picture = std.meta.stringToEnum(Picture, block.object.get("picture").?.string).?,
        });
    }
}

pub fn flowView(allocator: Allocator, value: Json) Allocator.Error!bool {
    if (value != .array or value.array.items.len == 0 or value.array.items.len > maximum_blocks) return false;
    for (value.array.items) |block| {
        switch ((try validBlock(allocator, block)) orelse return false) {
            .text, .links, .flows, .prompt, .stack, .app => {},
            else => return false,
        }
    }
    return true;
}

fn validBlock(allocator: Allocator, block: Json) Allocator.Error!?Kind {
    if (block != .object) return null;
    const fields = block.object;
    const raw = string(fields.get("type") orelse return null) orelse return null;
    const kind = std.meta.stringToEnum(Kind, raw) orelse return null;
    if (kind != .view and !optional(fields, "title", title)) return null;
    const valid = switch (kind) {
        .text => required(fields, "text", prose),
        .links => try arrayWith(allocator, fields.get("links"), 12, link),
        .flows, .stack, .issues, .runs => true,
        .prompt => optional(fields, "flow", flowName) and optional(fields, "placeholder", title),
        .app => fields.contains("title") and required(fields, "flow", flowName) and required(fields, "picture", picture),
        .markdown => required(fields, "path", repositoryPath),
        .view => required(fields, "flow", flowName),
        .hero => fields.contains("title") and optional(fields, "tagline", line) and optional(fields, "text", line) and
            optional(fields, "install", line) and (!fields.contains("actions") or try arrayWith(allocator, fields.get("actions"), 3, link)) and
            try optionalWith(allocator, fields, "announcement", link),
        .code => required(fields, "code", code) and optional(fields, "file", title) and optional(fields, "language", language),
        .cards => try arrayWith(allocator, fields.get("cards"), 12, card) and try optionalWith(allocator, fields, "more", link),
        .stats => array(fields.get("stats"), 6, stat),
        .releases => try arrayWith(allocator, fields.get("releases"), 12, release) and try optionalWith(allocator, fields, "more", link),
        .action => fields.contains("title") and required(fields, "flow", flowName) and optional(fields, "key", actionKey),
    };
    return if (valid) kind else null;
}

fn required(object: Object, name: []const u8, comptime check: fn (Json) bool) bool {
    return check(object.get(name) orelse return false);
}

fn optional(object: Object, name: []const u8, comptime check: fn (Json) bool) bool {
    return check(object.get(name) orelse return true);
}

fn array(raw: ?Json, maximum: usize, comptime check: fn (Json) bool) bool {
    const value = raw orelse return false;
    if (value != .array or value.array.items.len == 0 or value.array.items.len > maximum) return false;
    for (value.array.items) |item| if (!check(item)) return false;
    return true;
}

fn optionalWith(allocator: Allocator, object: Object, name: []const u8, comptime check: fn (Allocator, Json) Allocator.Error!bool) Allocator.Error!bool {
    return check(allocator, object.get(name) orelse return true);
}

fn arrayWith(allocator: Allocator, raw: ?Json, maximum: usize, comptime check: fn (Allocator, Json) Allocator.Error!bool) Allocator.Error!bool {
    const value = raw orelse return false;
    if (value != .array or value.array.items.len == 0 or value.array.items.len > maximum) return false;
    for (value.array.items) |item| if (!(try check(allocator, item))) return false;
    return true;
}

fn string(value: Json) ?[]const u8 {
    return if (value == .string) value.string else null;
}

fn bounded(value: Json, maximum: usize) ?[]const u8 {
    const sample = string(value) orelse return null;
    if (sample.len == 0 or sample.len > maximum * 3) return null;
    const units = std.unicode.calcWtf16LeLen(sample) catch return null;
    return if (units <= maximum) sample else null;
}

pub fn plain(value: Json, maximum: usize, single_line: bool) bool {
    const sample = bounded(value, maximum) orelse return false;
    if (single_line and std.mem.indexOfAny(u8, sample, "\r\n") != null) return false;
    var start: usize = 0;
    while (std.mem.indexOfScalarPos(u8, sample, start, '<')) |index| {
        start = index + 1;
        var next = start;
        if (next < sample.len and sample[next] == '/') next += 1;
        if (next < sample.len and (std.ascii.isAlphabetic(sample[next]) or sample[next] == '!' or sample[next] == '?')) return false;
    }
    return true;
}

pub fn title(value: Json) bool {
    return plain(value, 120, true);
}

fn line(value: Json) bool {
    return plain(value, 280, true);
}

fn prose(value: Json) bool {
    return plain(value, 4096, false);
}

fn flowName(value: Json) bool {
    const name = bounded(value, 120) orelse return false;
    var parts = std.mem.splitAny(u8, name, "./");
    while (parts.next()) |part| {
        if (part.len == 0) return false;
        for (part) |byte| if (!std.ascii.isLower(byte) and !std.ascii.isDigit(byte) and byte != '_' and byte != '-') return false;
    }
    return true;
}

fn repositoryPath(value: Json) bool {
    const name = bounded(value, 1024) orelse return false;
    if (std.mem.indexOfAny(u8, name, "\\%:?#") != null) return false;
    for (name) |byte| if (byte < 0x20) return false;
    var parts = std.mem.splitScalar(u8, name, '/');
    while (parts.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..")) return false;
    }
    return true;
}

fn url(allocator: Allocator, value: Json) Allocator.Error!bool {
    const address = bounded(value, 2048) orelse return false;
    const view = std.unicode.Wtf8View.init(address) catch return false;
    var iterator = view.iterator();
    while (iterator.nextCodepoint()) |point| {
        if (point < 0x20 or point == 0x7f or text.isWhitespace(point) or point == 0xfeff or
            point == '<' or point == '>' or point == '"' or point == '\'' or point == '\\') return false;
    }
    for (address, 0..) |byte, i| {
        if (byte == '%' and (i + 2 >= address.len or !std.ascii.isHex(address[i + 1]) or !std.ascii.isHex(address[i + 2]))) return false;
    }
    if (address[0] == '/') return address.len == 1 or address[1] != '/';
    const prefix: usize = if (std.ascii.startsWithIgnoreCase(address, "https://")) 8 else if (std.ascii.startsWithIgnoreCase(address, "http://")) 7 else return false;
    if (address.len == prefix or std.mem.indexOfScalar(u8, "/?#", address[prefix]) != null) return false;
    const rest = address[prefix..];
    const authority = rest[0 .. std.mem.indexOfAny(u8, rest, "/?#") orelse rest.len];
    const server = if (std.mem.lastIndexOfScalar(u8, authority, '@')) |index| authority[index + 1 ..] else authority;
    if (server.len == 0) return false;
    if (server[0] == '[') {
        const end = std.mem.indexOfScalar(u8, server, ']') orelse return false;
        _ = std.Io.net.Ip6Address.parse(server[1..end], 0) catch return false;
        return port(server[end + 1 ..]);
    }
    const end = std.mem.indexOfScalar(u8, server, ':') orelse server.len;
    if (end == 0 or !port(server[end..])) return false;
    var decoded: [2048 * 3]u8 = undefined;
    const host = (std.Uri.Component{ .percent_encoded = server[0..end] }).toRaw(&decoded) catch return false;
    const ascii = idna.toAscii(allocator, host) catch |err| switch (err) {
        error.InvalidDomain => return false,
        error.OutOfMemory => return error.OutOfMemory,
    };
    defer allocator.free(ascii);
    for (ascii) |byte| {
        if (byte <= 0x20 or byte == 0x7f or std.mem.indexOfScalar(u8, "#%/:<>?@[\\]^|", byte) != null) return false;
    }
    return ascii.len != 0 and numericHost(ascii);
}

// Special-scheme hosts ending in a number use the URL Standard's IPv4 grammar.
fn numericHost(host: []const u8) bool {
    const body = if (std.mem.endsWith(u8, host, ".")) host[0 .. host.len - 1] else host;
    const last = if (std.mem.lastIndexOfScalar(u8, body, '.')) |index| body[index + 1 ..] else body;
    if (last.len == 0) return true;
    var decimal = true;
    for (last) |byte| decimal = decimal and std.ascii.isDigit(byte);
    if (!decimal and ipv4Number(last) == null) return true;

    var pieces = std.mem.splitScalar(u8, body, '.');
    var count: u3 = 0;
    while (pieces.next()) |part| {
        count += 1;
        const number = ipv4Number(part) orelse return false;
        if (pieces.index == null) {
            const bits: u6 = 8 * (5 - @as(u6, count));
            return number < @as(u64, 1) << bits;
        }
        if (count == 4 or number > 255) return false;
    }
    return false;
}

fn ipv4Number(part: []const u8) ?u64 {
    if (part.len == 0) return null;
    const prefix: usize = if (std.ascii.startsWithIgnoreCase(part, "0x")) 2 else if (part.len >= 2 and part[0] == '0') 1 else 0;
    const base: u8 = switch (prefix) {
        2 => 16,
        1 => 8,
        else => 10,
    };
    var number: u64 = 0;
    for (part[prefix..]) |byte| {
        const digit = std.fmt.charToDigit(byte, base) catch return null;
        number = (number *| base) +| digit;
    }
    return number;
}

fn port(suffix: []const u8) bool {
    if (suffix.len == 0) return true;
    if (suffix[0] != ':') return false;
    var value: u16 = 0;
    for (suffix[1..]) |byte| {
        if (!std.ascii.isDigit(byte)) return false;
        value = std.math.mul(u16, value, 10) catch return false;
        value = std.math.add(u16, value, byte - '0') catch return false;
    }
    return true;
}

fn docsUrl(allocator: Allocator, value: Json) Allocator.Error!bool {
    const address = string(value) orelse return false;
    return std.ascii.startsWithIgnoreCase(address, "https://") and std.mem.indexOfScalar(u8, address, '@') == null and try url(allocator, value);
}

fn link(allocator: Allocator, value: Json) Allocator.Error!bool {
    if (value != .object or !required(value.object, "label", title)) return false;
    return url(allocator, value.object.get("url") orelse return false);
}

fn card(allocator: Allocator, value: Json) Allocator.Error!bool {
    if (value != .object) return false;
    const fields = value.object;
    return required(fields, "title", title) and optional(fields, "text", line) and optional(fields, "label", title) and
        try optionalWith(allocator, fields, "url", url);
}

fn stat(value: Json) bool {
    return value == .object and required(value.object, "value", title) and required(value.object, "label", title);
}

fn release(allocator: Allocator, value: Json) Allocator.Error!bool {
    if (value != .object) return false;
    const fields = value.object;
    return required(fields, "name", title) and required(fields, "date", isoDate) and optional(fields, "summary", line) and
        try url(allocator, fields.get("url") orelse return false);
}

fn isoDate(value: Json) bool {
    const date = string(value) orelse return false;
    if (date.len != 10 or date[4] != '-' or date[7] != '-') return false;
    for (date, 0..) |byte, index| if (index != 4 and index != 7 and !std.ascii.isDigit(byte)) return false;
    const year = std.fmt.parseUnsigned(u16, date[0..4], 10) catch return false;
    const month = std.fmt.parseUnsigned(u8, date[5..7], 10) catch return false;
    const day = std.fmt.parseUnsigned(u8, date[8..10], 10) catch return false;
    if (month == 0 or month > 12 or day == 0) return false;
    const leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0);
    const days = [_]u8{ 31, if (leap) 29 else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    return day <= days[month - 1];
}

fn code(value: Json) bool {
    return std.mem.indexOfScalar(u8, bounded(value, 4096) orelse return false, 0) == null;
}

fn language(value: Json) bool {
    const name = string(value) orelse return false;
    if (name.len == 0 or name.len > 20 or !std.ascii.isLower(name[0])) return false;
    for (name[1..]) |byte| if (!std.ascii.isLower(byte) and !std.ascii.isDigit(byte) and std.mem.indexOfScalar(u8, "+#-", byte) == null) return false;
    return true;
}

fn actionKey(value: Json) bool {
    const key = string(value) orelse return false;
    return key.len == 1 and std.ascii.isLower(key[0]);
}

fn picture(value: Json) bool {
    return std.meta.stringToEnum(Picture, string(value) orelse return false) != null;
}

fn audience(value: Json) bool {
    return std.meta.stringToEnum(enum { everyone, contributor, maintainer }, string(value) orelse return false) != null;
}

fn contributors(value: Json) bool {
    return std.meta.stringToEnum(enum { role, anyone }, string(value) orelse return false) != null;
}

test "apps preserves the original two-argument API and exhaustive error set" {
    const original: *const fn (Allocator, Json) Error![]App = &apps;
    const projected = original(std.testing.allocator, .null) catch |err| switch (err) {
        error.InvalidHomeDocument => return,
        error.OutOfMemory => return err,
    };
    defer std.testing.allocator.free(projected);
    return error.TestUnexpectedResult;
}

test "home admission checks every block before returning apps in document order" {
    const allocator = std.testing.allocator;
    const document = try std.json.parseFromSlice(Json, allocator,
        \\{"blocks":[
        \\{"type":"text","text":"First line\nSecond line"},
        \\{"type":"links","links":[{"label":"Docs","url":"https://[::1]:443/docs"}]},
        \\{"type":"flows"},{"type":"prompt","flow":"any.task"},{"type":"markdown","path":"docs/intro.md"},
        \\{"type":"stack"},{"type":"view","flow":"personal/plan"},
        \\{"type":"hero","title":"Example","actions":[{"label":"Guide","url":"/guide"}]},
        \\{"type":"code","language":"c++","code":"x < y"},
        \\{"type":"cards","cards":[{"title":"Sources","url":"https://example.test:"}]},
        \\{"type":"stats","stats":[{"label":"License","value":"MIT"}]},
        \\{"type":"releases","releases":[{"name":"V2","url":"/releases/v2","date":"2000-02-29"}]},
        \\{"type":"issues"},{"type":"runs"},{"type":"action","flow":"build","title":"Build","key":"b"},
        \\{"type":"app","flow":"check","title":"Check","picture":"review"},
        \\{"type":"app","flow":"schedule","title":"Schedule","picture":"schedule"}
        \\]}
    , .{});
    defer document.deinit();
    const projected = try apps(allocator, document.value);
    defer allocator.free(projected);
    try std.testing.expectEqual(@as(usize, 2), projected.len);
    try std.testing.expectEqualStrings("check", projected[0].flow);
    try std.testing.expectEqual(Picture.schedule, projected[1].picture);

    const blocks = document.value.object.get("blocks").?.array.items;
    blocks[4].object.getPtr("path").?.* = .{ .string = "docs/../outside.md" };
    try std.testing.expectError(error.InvalidHomeDocument, apps(allocator, document.value));
    try std.testing.expectError(error.InvalidHomeDocument, appsCancelable(allocator, std.testing.io, document.value));
    try std.testing.expect(!(try url(allocator, .{ .string = "https://example.test%2fescape/" })));
    try std.testing.expect(!(try url(allocator, .{ .string = "https://[::1]suffix/" })));
    try std.testing.expect(!(try url(allocator, .{ .string = "https://127.0.0.256/" })));
    try std.testing.expect(!(try url(allocator, .{ .string = "https://host.09/" })));
    try std.testing.expect(try url(allocator, .{ .string = "https://0377.1/" }));
    try std.testing.expect(try url(allocator, .{ .string = "https://127.0.0.1./" }));
    try std.testing.expect(!title(.{ .string = "Do not accept </a> tags" }));
}

test {
    _ = idna;
}
