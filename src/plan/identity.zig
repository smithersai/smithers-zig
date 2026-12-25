//! JSON identity material consumed by the injected digest service.
const std = @import("std");
const canonical = @import("../canonical.zig");
const nfc = @import("../unicode_nfc.zig");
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

fn sortedStrings(arena: Allocator, items: []const []const u8) Error!Json {
    const texts = normalizedSet(arena, items) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidText => return error.InvalidNode,
    };
    return wire.strings(arena, texts);
}

/// The hashed form of every set-like key field: NFC, deduplicated and in UTF-16 code-unit order.
pub fn normalizedSet(arena: Allocator, items: []const []const u8) nfc.Error![]const []const u8 {
    const texts = try arena.alloc([]const u8, items.len);
    for (items, texts) |item, *text| text.* = try nfc.normalize(arena, item);
    std.mem.sortUnstable([]const u8, texts, {}, lessThan);
    var count: usize = 0;
    for (texts) |text| {
        if (count != 0 and std.mem.eql(u8, texts[count - 1], text)) continue;
        texts[count] = text;
        count += 1;
    }
    return texts[0..count];
}

fn lessThan(_: void, left: []const u8, right: []const u8) bool {
    return canonical.utf16LessThan(left, right);
}
