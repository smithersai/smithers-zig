//! JSON identity material consumed by the injected digest service.
const std = @import("std");
const model = @import("model.zig");
const wire = @import("wire.zig");
const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Error = Allocator.Error || model.PlanError;

pub const KeyText = ["key1_".len + 64]u8;

pub fn node(
    arena: Allocator,
    draft: model.NodeDraft,
    indices: std.StringHashMapUnmanaged(usize),
    resolved: []const ?KeyText,
) Error!Json {
    const material = draft.material;
    var inputs: std.json.ObjectMap = .empty;
    for (material.inputs, 0..) |input, i| {
        const index = try std.fmt.allocPrint(arena, "{d}", .{i});
        try inputs.put(arena, index, try inputIdentity(arena, input, indices, resolved));
    }
    const capabilities = try wire.object(arena, &.{
        .{ .name = "declared", .value = try sortedStrings(arena, material.capabilities) },
    });
    const sealed = material.kind == .sealed;
    var identity = try wire.object(arena, &.{
        .{ .name = "kind", .value = wire.str(if (sealed) "content" else "plan-declaration") },
        .{ .name = "body", .value = try materialBody(arena, draft) },
        .{ .name = "inputs", .value = .{ .object = inputs } },
        .{ .name = "layers", .value = try sortedStrings(arena, material.layers) },
        .{ .name = "capabilities", .value = capabilities },
    });
    if (!sealed) try identity.object.put(arena, "tier", wire.str(@tagName(material.kind)));
    return identity;
}

pub fn materialBody(arena: Allocator, draft: model.NodeDraft) Allocator.Error!Json {
    const material = draft.material;
    var body = try wire.object(arena, &.{
        .{ .name = "version", .value = wire.str(model.material_version) },
        .{ .name = "declaration", .value = material.body },
        .{ .name = "effects", .value = try wire.effects(arena, draft.effects) },
    });
    if (material.nondeterministic) try body.object.put(arena, "nondeterministic", .{ .bool = true });
    if (material.placement) |placement| try body.object.put(arena, "placement", placement);
    return body;
}

fn inputIdentity(
    arena: Allocator,
    input: model.InputRef,
    indices: std.StringHashMapUnmanaged(usize),
    resolved: []const ?KeyText,
) Error!Json {
    if (input == .literal) return literalIdentity(arena, input.literal);
    const from = input.dependency() orelse return error.InvalidNode;
    const index = indices.get(from) orelse return error.UnknownDependency;
    const key = resolved[index] orelse return error.UnknownDependency;
    return referenceIdentity(arena, input, try arena.dupe(u8, &key));
}

pub fn referenceIdentity(arena: Allocator, input: model.InputRef, digest: []const u8) Allocator.Error!Json {
    const projected = input == .ref and input.ref.path.len != 0;
    const reference = if (projected) "ref-projected" else if (input == .ref) "ref" else "pending";
    var out = try wire.object(arena, &.{
        .{ .name = "kind", .value = wire.str("digest") },
        .{ .name = "digest", .value = wire.str(digest) },
        .{ .name = "reference", .value = wire.str(reference) },
    });
    if (projected) try out.object.put(arena, "path", try wire.strings(arena, input.ref.path));
    return out;
}

pub fn literalIdentity(arena: Allocator, value: ?Json) Allocator.Error!Json {
    var literal = try wire.object(arena, &.{.{ .name = "kind", .value = wire.str("literal") }});
    if (value) |item| try literal.object.put(arena, "value", item);
    return literal;
}

/// Projects only own data. An absent segment remains distinct from JSON null.
pub fn project(root: Json, path: []const []const u8) ?Json {
    var value = root;
    for (path) |segment| {
        value = switch (value) {
            .object => |record| record.get(segment) orelse return null,
            .array => |array| item: {
                if (std.mem.eql(u8, segment, "length"))
                    break :item .{ .integer = std.math.cast(i64, array.items.len) orelse return null };
                if (segment.len == 0 or (segment.len > 1 and segment[0] == '0')) return null;
                for (segment) |digit| if (!std.ascii.isDigit(digit)) return null;
                const index = std.fmt.parseUnsigned(usize, segment, 10) catch return null;
                if (index >= array.items.len) return null;
                break :item array.items[index];
            },
            else => return null,
        };
    }
    return value;
}

test "step projection distinguishes exact array properties, absent fields and null" {
    const allocator = std.testing.allocator;
    const value = try std.json.parseFromSlice(Json, allocator, "{\"rows\":[null,7],\"__proto__\":9}", .{});
    defer value.deinit();
    try std.testing.expect(project(value.value, &.{ "rows", "0" }).? == .null);
    try std.testing.expectEqual(@as(i64, 7), project(value.value, &.{ "rows", "1" }).?.integer);
    try std.testing.expectEqual(@as(i64, 2), project(value.value, &.{ "rows", "length" }).?.integer);
    try std.testing.expectEqual(@as(i64, 9), project(value.value, &.{"__proto__"}).?.integer);
    try std.testing.expect(project(value.value, &.{ "rows", "01" }) == null);
    try std.testing.expect(project(value.value, &.{ "rows", "constructor" }) == null);
    try std.testing.expect(project(value.value, &.{ "rows", "0", "field" }) == null);
}

fn sortedStrings(arena: Allocator, items: []const []const u8) Allocator.Error!Json {
    const sorted = try arena.dupe([]const u8, items);
    std.mem.sortUnstable([]const u8, sorted, {}, lessThan);
    var count: usize = 0;
    for (sorted) |item| {
        if (count != 0 and std.mem.eql(u8, sorted[count - 1], item)) continue;
        sorted[count] = item;
        count += 1;
    }
    return wire.strings(arena, sorted[0..count]);
}

fn lessThan(_: void, left: []const u8, right: []const u8) bool {
    var a = std.unicode.Utf8View.initUnchecked(left).iterator();
    var b = std.unicode.Utf8View.initUnchecked(right).iterator();
    while (a.nextCodepoint()) |point| {
        const other = b.nextCodepoint() orelse return false;
        if (point == other) continue;
        return utf16Index(point) < utf16Index(other);
    }
    return b.nextCodepoint() != null;
}

fn utf16Index(point: u21) u22 {
    if (point >= 0x10000) return @as(u22, point) - 0x10000 + 0xd800;
    if (point >= 0xe000) return @as(u22, point) + 0x100000;
    return point;
}
