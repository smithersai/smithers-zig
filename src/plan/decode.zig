//! Structural wire decoding before independently rebuilding a stored plan.
const std = @import("std");
const model = @import("model.zig");
const files = @import("file_set.zig");
const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Error = Allocator.Error || model.PlanError;

pub const Declaration = struct {
    plan_id: []const u8,
    flow: []const u8,
    generation: u32,
    sources: []const model.Source,
};

pub fn plan(arena: Allocator, value: Json) Error!Declaration {
    const nodes = try list(try field(value, "nodes"));
    if (nodes.len > model.maximum_nodes) return error.GraphTooLarge;
    const generation = try integer(u32, try field(value, "generation"));
    if (generation > nodes.len) return error.InvalidPlan;
    const sources = try arena.alloc(model.Source, nodes.len);
    var previous: u32 = 0;
    for (nodes, sources) |item, *source| {
        source.* = try node(arena, item);
        if (source.generation < previous or source.generation > previous + 1) return error.InvalidPlan;
        previous = source.generation;
    }
    if (previous != generation) return error.InvalidPlan;
    return .{
        .plan_id = try string(try field(value, "planId")),
        .flow = try string(try field(value, "flow")),
        .generation = generation,
        .sources = sources,
    };
}

fn node(arena: Allocator, value: Json) Error!model.Source {
    return .{
        .draft = .{
            .id = try string(try field(value, "id")),
            .kind = try enumeration(model.NodeKind, try field(value, "kind")),
            .priority = try integer(i64, try field(value, "priority")),
            .material = try material(arena, try field(value, "material")),
            .effects = try effects(arena, try field(value, "effects")),
            .conflict_strategy = try enumeration(model.ConflictStrategy, try field(value, "strategy")),
            .runtime_strategy = try enumeration(model.RuntimeStrategy, try field(value, "runtime")),
        },
        .generation = try integer(u32, try field(value, "generation")),
    };
}

fn material(arena: Allocator, value: Json) Error!model.KeyMaterial {
    const version = try string(try field(value, "version"));
    if (!std.mem.eql(u8, version, model.material_version)) return error.InvalidPlan;
    const raw_inputs = try list(try field(value, "inputs"));
    const inputs = try arena.alloc(model.InputRef, raw_inputs.len);
    for (raw_inputs, inputs) |raw, *item| item.* = try input(arena, raw);
    return .{
        .kind = try enumeration(model.Tier, try field(value, "kind")),
        .body = try field(value, "body"),
        .inputs = inputs,
        .layers = try strings(arena, try field(value, "layers")),
        .capabilities = try strings(arena, try field(value, "capabilities")),
        .placement = value.object.get("placement"),
        .nondeterministic = value.object.contains("nondeterministic"),
    };
}

fn input(arena: Allocator, value: Json) Error!model.InputRef {
    switch (try enumeration(enum { Literal, Ref, Pending }, try field(value, "_tag"))) {
        .Literal => return .{ .literal = value.object.get("value") },
        .Ref => return .{ .ref = .{
            .from = try string(try field(value, "from")),
            .path = try strings(arena, try field(value, "path")),
        } },
        .Pending => return .{ .pending = try string(try field(value, "from")) },
    }
}

fn effects(arena: Allocator, value: Json) Error!model.NodeEffects {
    const reads = try declarations(arena, try field(value, "reads"));
    return .{
        .reads = reads,
        .writes = try declarations(arena, try field(value, "writes")),
        .removes = if (value.object.get("removes")) |removals| try strings(arena, removals) else null,
        .boundary_mode = try enumeration(files.BoundaryMode, try field(value, "boundaryMode")),
    };
}

fn declarations(arena: Allocator, value: Json) Error![]const files.Declaration {
    const entries = try list(value);
    const result = try arena.alloc(files.Declaration, entries.len);
    for (entries, result) |entry, *item| {
        if (entry == .object) {
            const tag = try string(try field(entry, "_tag"));
            if (std.mem.eql(u8, tag, "Filegroup")) {
                const group = try list(try field(entry, "entries"));
                const children = try arena.alloc(files.Entry, group.len);
                for (group, children) |child, *out| out.* = try leaf(arena, child);
                item.* = .{ .filegroup = .{ .name = try string(try field(entry, "name")), .entries = children } };
                continue;
            }
        }
        item.* = switch (try leaf(arena, entry)) {
            .path => |path| .{ .path = path },
            .tree_artifact => |tree| .{ .tree_artifact = tree },
            .glob => |glob| .{ .glob = glob },
        };
    }
    return result;
}

fn leaf(arena: Allocator, value: Json) Error!files.Entry {
    if (value == .string) return .{ .path = value.string };
    return switch (try enumeration(enum { Glob, TreeArtifact }, try field(value, "_tag"))) {
        .TreeArtifact => .{ .tree_artifact = try string(try field(value, "path")) },
        .Glob => .{ .glob = .{
            .include = try strings(arena, try field(value, "include")),
            .exclude = if (value.object.get("exclude")) |exclude| try strings(arena, exclude) else null,
        } },
    };
}

fn field(value: Json, name: []const u8) Error!Json {
    if (value != .object) return error.InvalidPlan;
    return value.object.get(name) orelse error.InvalidPlan;
}

fn string(value: Json) Error![]const u8 {
    if (value != .string) return error.InvalidPlan;
    return value.string;
}

fn list(value: Json) Error![]const Json {
    if (value != .array) return error.InvalidPlan;
    return value.array.items;
}

fn strings(arena: Allocator, value: Json) Error![]const []const u8 {
    const values = try list(value);
    const result = try arena.alloc([]const u8, values.len);
    for (values, result) |item, *out| out.* = try string(item);
    return result;
}

fn enumeration(comptime T: type, value: Json) Error!T {
    return std.meta.stringToEnum(T, try string(value)) orelse error.InvalidPlan;
}

fn integer(comptime T: type, value: Json) Error!T {
    const n: i64 = switch (value) {
        .integer => value.integer,
        .float => |f| blk: {
            if (!(f >= -model.max_safe_integer and f <= model.max_safe_integer) or @trunc(f) != f) {
                return error.InvalidPlan;
            }
            break :blk @intFromFloat(f);
        },
        else => return error.InvalidPlan,
    };
    return std.math.cast(T, n) orelse error.InvalidPlan;
}
