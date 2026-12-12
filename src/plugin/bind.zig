//! Parses references and fills contribution arguments without evaluating code.
const std = @import("std");
const bounded = @import("../bounded_json.zig");
const manifest = @import("manifest.zig");
const schema = @import("manifest_schema.zig");
const data = @import("json_data.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
pub const Error = Allocator.Error || Io.Cancelable;
pub const maximum_segments = 4;

pub const Root = enum { item, event, key };
pub const Segment = union(enum) { field: []const u8, index: usize, event: []const u8 };
pub const Reference = struct { root: Root, path: []const Segment, at: []const u8 };
pub const Scope = struct { item: ?Json = null, event: ?Json = null, key_index: ?f64 = null };
pub const References = union(enum) { ok: []const Reference, refused: manifest.Refusal };
pub const Filled = union(enum) {
    ok: bounded.Admitted,
    failure: []const u8,

    pub fn deinit(result: *Filled) void {
        if (result.* == .ok) {
            var admission: bounded.Result = .{ .ok = result.ok };
            admission.deinit();
        }
        result.* = undefined;
    }
};

const limits: bounded.Limits = .{
    .max_bytes = manifest.maximum_manifest_bytes,
    .max_depth = manifest.maximum_depth,
    .max_members = 4_096,
    .max_nodes = 16_384,
    .max_string_bytes = manifest.maximum_manifest_bytes,
    .max_key_bytes = 256,
};

const Parsed = struct {
    root: Root,
    path: [maximum_segments]Segment = undefined,
    count: usize = 0,
};

fn parseReference(text: []const u8) ?Parsed {
    var parsed: Parsed = .{
        .root = inline for (std.enums.values(Root)) |root| {
            if (std.mem.startsWith(u8, text, "$" ++ @tagName(root))) break root;
        } else return null,
    };
    var rest = text[1 + @tagName(parsed.root).len ..];
    while (rest.len != 0) {
        if (parsed.count == maximum_segments) return null;
        const next: Segment = switch (rest[0]) {
            '.' => field: {
                rest = rest[1..];
                const end = std.mem.findAny(u8, rest, ".[") orelse rest.len;
                const field = rest[0..end];
                if (!schema.matches(.field, field)) return null;
                rest = rest[end..];
                break :field .{ .field = field };
            },
            '[' => bracket: {
                const end = std.mem.findScalar(u8, rest, ']') orelse return null;
                const inner = rest[1..end];
                rest = rest[end + 1 ..];
                if (std.mem.startsWith(u8, inner, "$event.")) {
                    const field = inner["$event.".len..];
                    if (!schema.matches(.field, field)) return null;
                    break :bracket .{ .event = field };
                }
                if (inner.len == 0 or inner.len > 6) return null;
                var index: usize = 0;
                for (inner) |byte| {
                    if (!std.ascii.isDigit(byte)) return null;
                    index = index * 10 + (byte - '0');
                }
                break :bracket .{ .index = index };
            },
            else => return null,
        };
        parsed.path[parsed.count] = next;
        parsed.count += 1;
    }
    return parsed;
}

/// Detaches the references and diagnostic into the caller-owned arena.
pub fn references(allocator: Allocator, arena: Allocator, io: Io, args: Json, at: []const u8) Error!References {
    try io.checkCancel();
    if (args != .object) return .{ .refused = .{ .path = try arena.dupe(u8, at), .detail = "binding arguments are a JSON object" } };
    var input = try bounded.admit(allocator, args, limits, .{});
    defer input.deinit();
    if (input == .refused) return .{ .refused = .{ .path = try arena.dupe(u8, at), .detail = try arena.dupe(u8, input.refused.complaint) } };
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    var found: std.ArrayList(Reference) = .empty;
    if (try collect(arena, scratch.allocator(), &found, input.ok.value, "")) |path| return .{ .refused = .{
        .path = try data.prefixPath(arena, at, path),
        .detail = "the reference is outside the binding grammar",
    } };
    return .{ .ok = try found.toOwnedSlice(arena) };
}

fn collect(arena: Allocator, scratch: Allocator, found: *std.ArrayList(Reference), value: Json, at: []const u8) Allocator.Error!?[]const u8 {
    switch (value) {
        .string => |text| {
            if (!std.mem.startsWith(u8, text, "$")) return null;
            const parsed = parseReference(text) orelse return at;
            const path = try arena.dupe(Segment, parsed.path[0..parsed.count]);
            for (path) |*segment| switch (segment.*) {
                .field, .event => |*name| name.* = try arena.dupe(u8, name.*),
                .index => {},
            };
            try found.append(arena, .{ .root = parsed.root, .path = path, .at = try arena.dupe(u8, at) });
        },
        .array => |array| for (array.items, 0..) |item, index| {
            if (try collect(arena, scratch, found, item, try data.indexPath(scratch, at, index))) |refusal| return refusal;
        },
        .object => |object| for (object.keys(), object.values(), 0..) |key, item, index| {
            if (try collect(arena, scratch, found, item, try data.fieldPath(scratch, at, key, index))) |refusal| return refusal;
        },
        else => {},
    }
    return null;
}

/// A successful result owns detached JSON. Failure borrows the diagnostics arena.
pub fn bind(allocator: Allocator, diagnostics: Allocator, io: Io, args: Json, scope: Scope) Error!Filled {
    try io.checkCancel();
    if (args != .object) return .{ .failure = "binding arguments are a JSON object" };
    var input = try bounded.admit(allocator, args, limits, .{});
    defer input.deinit();
    if (input == .refused) return .{ .failure = try diagnostics.dupe(u8, input.refused.complaint) };
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    var state: Fill = .{ .arena = scratch.allocator(), .scope = scope };
    const filled = state.value(input.ok.value) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Refused => return .{ .failure = try diagnostics.dupe(u8, state.failure.?) },
    };
    var output = try bounded.admit(allocator, filled, limits, .{});
    switch (output) {
        .ok => |admitted| return .{ .ok = admitted },
        .refused => |refusal| {
            defer output.deinit();
            return .{ .failure = try diagnostics.dupe(u8, refusal.complaint) };
        },
    }
}

const Fill = struct {
    const WalkError = Allocator.Error || error{Refused};
    arena: Allocator,
    scope: Scope,
    failure: ?[]const u8 = null,

    fn value(fill: *Fill, input: Json) WalkError!Json {
        return switch (input) {
            .string => |source| if (std.mem.startsWith(u8, source, "$")) fill.lookup(source) else input,
            .array => |array| result: {
                var out = try std.json.Array.initCapacity(fill.arena, array.items.len);
                for (array.items) |item| out.appendAssumeCapacity(try fill.value(item));
                break :result .{ .array = out };
            },
            .object => |object| result: {
                var out: std.json.ObjectMap = .{};
                try out.ensureTotalCapacity(fill.arena, object.count());
                for (object.keys(), object.values()) |key, item| out.putAssumeCapacity(key, try fill.value(item));
                break :result .{ .object = out };
            },
            else => input,
        };
    }

    fn lookup(fill: *Fill, source: []const u8) WalkError!Json {
        const parsed = parseReference(source) orelse {
            fill.failure = try std.fmt.allocPrint(fill.arena, "{s} is outside the binding grammar", .{utf16Prefix(source, 64)});
            return error.Refused;
        };
        var current = switch (parsed.root) {
            .item => fill.scope.item,
            .event => fill.scope.event,
            .key => key: {
                const index = fill.scope.key_index orelse break :key null;
                var object: std.json.ObjectMap = .{};
                try object.put(fill.arena, "index", .{ .float = index });
                break :key Json{ .object = object };
            },
        };
        for (parsed.path[0..parsed.count]) |segment| {
            const present = current orelse break;
            current = switch (segment) {
                .field => |field| ownField(present, field),
                .index => |index| if (present == .array and index < present.array.items.len) present.array.items[index] else null,
                .event => |field| dynamicIndex(present, ownField(fill.scope.event orelse .null, field)),
            };
        }
        if (current) |present| return present;
        var output: Io.Writer.Allocating = .init(fill.arena);
        defer output.deinit();
        output.writer.print("{c}{s}", .{ '$', @tagName(parsed.root) }) catch return error.OutOfMemory;
        for (parsed.path[0..parsed.count]) |segment| {
            (switch (segment) {
                .field => |field| output.writer.print(".{s}", .{field}),
                .index => |index| output.writer.print("[{d}]", .{index}),
                .event => |field| output.writer.print("[$event.{s}]", .{field}),
            }) catch return error.OutOfMemory;
        }
        output.writer.writeAll(" is missing") catch return error.OutOfMemory;
        fill.failure = try output.toOwnedSlice();
        return error.Refused;
    }
};

fn ownField(input: Json, field: []const u8) ?Json {
    return if (input == .object) input.object.get(field) else null;
}

fn dynamicIndex(input: Json, selector: ?Json) ?Json {
    if (input != .array) return null;
    const index = data.number(selector orelse return null) orelse return null;
    const length: f64 = @floatFromInt(input.array.items.len);
    if (!std.math.isFinite(index) or index < 0 or index != @trunc(index) or index >= length) return null;
    return input.array.items[@as(usize, @intFromFloat(index))];
}

fn utf16Prefix(text: []const u8, max: usize) []const u8 {
    const view = std.unicode.Utf8View.init(text) catch return "";
    var iter = view.iterator();
    var units: usize = 0;
    while (iter.i < text.len) {
        const start = iter.i;
        const codepoint = iter.nextCodepoint() orelse break;
        units += if (codepoint > 0xffff) 2 else @as(usize, 1);
        if (units > max) return text[0..start];
    }
    return text;
}

test "plugin binding finds nested references in traversal order and hides malformed keys" {
    const allocator = std.testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const args = try std.json.parseFromSlice(Json, allocator,
        \\{"run":"$item.runId","value":{"list":["literal","$item.options[$event.index]","$item[0].a"]},"key":"$key.index"}
    , .{});
    defer args.deinit();
    const found = (try references(allocator, arena.allocator(), std.testing.io, args.value, "args")).ok;
    try std.testing.expectEqual(@as(usize, 4), found.len);
    try std.testing.expectEqualStrings("value.list[1]", found[1].at);
    try std.testing.expectEqualStrings("index", found[1].path[1].event);
    try std.testing.expectEqual(@as(usize, 0), found[2].path[0].index);
    const invalid = try std.json.parseFromSlice(Json, allocator,
        \\{"good":[{"fixed":true,"private note":"$item.a.b.c.d.e"}]}
    , .{});
    defer invalid.deinit();
    const refused = (try references(allocator, arena.allocator(), std.testing.io, invalid.value, "args")).refused;
    try std.testing.expectEqual(.invalid, refused.reason);
    try std.testing.expectEqualStrings("args.good[0][key:1]", refused.path.?);
}

test "plugin binding fills own values, detached results, and event indices" {
    const allocator = std.testing.allocator;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const input = try std.json.parseFromSlice(Json, allocator,
        \\{"args":{"value":"$item.options[$event.index]","fixed":[1,"$key.index"],"nil":"$event.nil"},"item":{"options":["a","b"]},"event":{"index":1,"nil":null}}
    , .{});
    const scope: Scope = .{ .item = input.value.object.get("item"), .event = input.value.object.get("event"), .key_index = 4 };
    var filled = try bind(allocator, scratch.allocator(), std.testing.io, input.value.object.get("args").?, scope);
    defer filled.deinit();
    const missing = try std.json.parseFromSlice(Json, allocator,
        \\{"v":"$item.options[000004]","w":"$item.constructor"}
    , .{});
    defer missing.deinit();
    var refused = try bind(allocator, scratch.allocator(), std.testing.io, missing.value, scope);
    defer refused.deinit();
    try std.testing.expectEqualStrings("$item.options[4] is missing", refused.failure);
    input.deinit();
    const result = filled.ok.value.object;
    try std.testing.expectEqualStrings("b", result.get("value").?.string);
    try std.testing.expectEqual(@as(?f64, 4), data.number(result.get("fixed").?.array.items[1]));
    try std.testing.expectEqual(.null, std.meta.activeTag(result.get("nil").?));
}
