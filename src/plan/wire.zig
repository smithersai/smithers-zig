//! Smithers plan JSON projections. The supplied arena owns all containers.
const std = @import("std");
const file_set = @import("file_set.zig");
const model = @import("model.zig");

pub const Json = std.json.Value;
const Allocator = std.mem.Allocator;

pub const Field = struct { name: []const u8, value: Json };

pub fn object(allocator: Allocator, fields: []const Field) Allocator.Error!Json {
    var out: std.json.ObjectMap = .empty;
    try out.ensureTotalCapacity(allocator, @intCast(fields.len));
    errdefer out.deinit(allocator);
    for (fields) |field| out.putAssumeCapacity(field.name, field.value);
    return .{ .object = out };
}

pub fn array(allocator: Allocator, length: usize) Allocator.Error!Json {
    var out = try std.json.Array.initCapacity(allocator, length);
    out.items.len = length;
    return .{ .array = out };
}

pub fn str(s: []const u8) Json {
    return .{ .string = s };
}

pub fn strings(allocator: Allocator, items: []const []const u8) Allocator.Error!Json {
    const out = try array(allocator, items.len);
    for (items, out.array.items) |item, *slot| slot.* = str(item);
    return out;
}

pub fn effects(allocator: Allocator, value: model.NodeEffects) Allocator.Error!Json {
    const reads = try declarations(allocator, value.reads);
    const writes = try declarations(allocator, value.writes);
    var out = try object(allocator, &.{
        .{ .name = "reads", .value = reads },
        .{ .name = "writes", .value = writes },
        .{ .name = "boundaryMode", .value = str(@tagName(value.boundary_mode)) },
    });
    if (value.removes) |removals| try out.object.put(allocator, "removes", try strings(allocator, removals));
    return out;
}

fn declarations(allocator: Allocator, values: []const file_set.Declaration) Allocator.Error!Json {
    const out = try array(allocator, values.len);
    for (values, out.array.items) |declaration, *slot| {
        if (declaration == .filegroup) {
            const group = declaration.filegroup;
            const entries = try array(allocator, group.entries.len);
            for (group.entries, entries.array.items) |entry, *item| item.* = try entryValue(allocator, entry);
            slot.* = try object(allocator, &.{
                .{ .name = "_tag", .value = str("Filegroup") },
                .{ .name = "name", .value = str(group.name) },
                .{ .name = "entries", .value = entries },
            });
            continue;
        }
        var buf: [1]file_set.Entry = undefined;
        slot.* = try entryValue(allocator, declaration.expand(&buf)[0]);
    }
    return out;
}

pub fn entryValue(allocator: Allocator, entry: file_set.Entry) Allocator.Error!Json {
    return switch (entry) {
        .path => |path| str(path),
        .tree_artifact => |path| object(allocator, &.{
            .{ .name = "_tag", .value = str("TreeArtifact") },
            .{ .name = "path", .value = str(path) },
        }),
        .glob => |glob| blk: {
            var out = try object(allocator, &.{
                .{ .name = "_tag", .value = str("Glob") },
                .{ .name = "include", .value = try strings(allocator, glob.include) },
            });
            if (glob.exclude) |exclude| try out.object.put(allocator, "exclude", try strings(allocator, exclude));
            break :blk out;
        },
    };
}

pub fn material(allocator: Allocator, value: model.KeyMaterial, effect_json: Json) Allocator.Error!Json {
    const inputs = try array(allocator, value.inputs.len);
    for (value.inputs, inputs.array.items) |input, *slot| slot.* = try inputValue(allocator, input);
    var out = try object(allocator, &.{
        .{ .name = "version", .value = str(model.material_version) },
        .{ .name = "kind", .value = str(@tagName(value.kind)) },
        .{ .name = "body", .value = value.body },
        .{ .name = "inputs", .value = inputs },
        .{ .name = "layers", .value = try strings(allocator, value.layers) },
        .{ .name = "capabilities", .value = try strings(allocator, value.capabilities) },
        .{ .name = "effects", .value = effect_json },
    });
    if (value.placement) |placement| try out.object.put(allocator, "placement", placement);
    if (value.nondeterministic) try out.object.put(allocator, "nondeterministic", .{ .bool = true });
    return out;
}

pub fn inputValue(allocator: Allocator, value: model.InputRef) Allocator.Error!Json {
    return switch (value) {
        .literal => |literal| blk: {
            var out = try object(allocator, &.{.{ .name = "_tag", .value = str("Literal") }});
            if (literal) |present| try out.object.put(allocator, "value", present);
            break :blk out;
        },
        .ref => |ref| object(allocator, &.{
            .{ .name = "_tag", .value = str("Ref") },
            .{ .name = "from", .value = str(ref.from) },
            .{ .name = "path", .value = try strings(allocator, ref.path) },
        }),
        .pending => |from| object(allocator, &.{
            .{ .name = "_tag", .value = str("Pending") },
            .{ .name = "from", .value = str(from) },
        }),
    };
}

pub fn conflicts(allocator: Allocator, items: []const model.ConflictAnnotation) Allocator.Error!Json {
    const out = try array(allocator, items.len);
    for (items, out.array.items) |item, *slot| slot.* = try object(allocator, &.{
        .{ .name = "with", .value = str(item.with) },
        .{ .name = "paths", .value = try strings(allocator, item.paths) },
        .{ .name = "strategy", .value = str(@tagName(item.strategy)) },
        .{ .name = "runtime", .value = str(@tagName(item.runtime)) },
    });
    return out;
}
