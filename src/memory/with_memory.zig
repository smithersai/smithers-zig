//! Advisory memory policy carried by a detached declaration tree.
const std = @import("std");
const flow = @import("../flow.zig");
const core = @import("../core.zig");
const recall = @import("recall.zig");
const namespace = @import("namespace.zig");
const model = @import("model.zig");

const Allocator = std.mem.Allocator;
const Error = model.Error;
pub const annotation_name = "flows/memory/Annotations/MemoryPolicy";

pub const Policy = struct {
    banks: []const []const u8,
    max_tokens: usize,
    recall: ?enum { none } = null,
    retain: ?enum { never } = null,

    pub fn validate(policy: Policy) Error!void {
        if (policy.banks.len == 0 or policy.max_tokens > recall.max_tokens) return error.InvalidArgument;
        for (policy.banks) |bank| {
            const width = std.unicode.calcUtf16LeLen(bank) catch return error.InvalidArgument;
            if (width == 0 or width > recall.max_bank_code_units) return error.InvalidArgument;
            _ = namespace.resolveIdentity(.{ .bank = bank }) catch return error.InvalidArgument;
        }
    }

    pub fn requireBank(policy: Policy, bank: []const u8) Error!void {
        const wanted = try namespace.resolveIdentity(.{ .bank = bank });
        for (policy.banks) |allowed| {
            const known = try namespace.resolveIdentity(.{ .bank = allowed });
            if (known.eql(wanted)) return;
        }
        return error.InvalidNamespace;
    }
};

pub const Reference = union(enum) {
    name: []const u8,
    declaration: *const Declaration,
};

pub const Declaration = struct {
    name: []const u8,
    /// Same callable declaration and context. The owner of the declaration's
    /// executable must keep that context alive while using an annotated view.
    callable: ?flow.Flow = null,
    annotations: core.annotations = .{},
    references: []const Reference = &.{},
    policy: ?Policy = null,
};

pub const Annotated = model.Owned(*const Declaration);

pub fn withMemory(allocator: Allocator, declaration: *const Declaration, policy: Policy) Error!Annotated {
    try policy.validate();
    const arena = try model.newArena(allocator);
    errdefer model.release(arena);
    const scratch = arena.allocator();
    var private = policy;
    private.banks = try strings(scratch, policy.banks);
    var copy: Copy = .{ .allocator = scratch, .policy = private };
    const root = try copy.visit(declaration, 0);
    return .{ .arena = arena, .value = root };
}

const Copy = struct {
    allocator: Allocator,
    policy: Policy,
    nodes: std.AutoHashMapUnmanaged(*const Declaration, ?*const Declaration) = .empty,

    fn visit(copy: *Copy, declaration: *const Declaration, depth: usize) Error!*const Declaration {
        if (depth >= 64) return error.InvalidArgument;
        if (copy.nodes.get(declaration)) |found| return found orelse error.InvalidArgument;
        if (copy.nodes.count() >= 4096 or declaration.references.len > 4096) return error.InvalidArgument;
        const allocator = copy.allocator;
        try copy.nodes.put(allocator, declaration, null);
        const owned = try allocator.create(Declaration);
        const refs = try allocator.alloc(Reference, declaration.references.len);
        for (declaration.references, refs) |reference, *retained| retained.* = switch (reference) {
            .name => |name| .{ .name = try allocator.dupe(u8, name) },
            .declaration => |child| .{ .declaration = try copy.visit(child, depth + 1) },
        };
        var annotations = declaration.annotations;
        if (annotations.placement) |placement| annotations.placement = try placement.clone(allocator);
        if (annotations.capabilities) |caps| annotations.capabilities = try strings(allocator, caps);
        if (annotations.effects) |declared| {
            var detached = declared;
            detached.reads = try strings(allocator, declared.reads);
            detached.writes = try strings(allocator, declared.writes);
            annotations.effects = detached;
        }
        var callable = declaration.callable;
        if (callable) |*item| item.tag = try allocator.dupe(u8, item.tag);
        owned.* = .{
            .name = try allocator.dupe(u8, declaration.name),
            .callable = callable,
            .annotations = annotations,
            .references = refs,
            .policy = copy.policy,
        };
        try copy.nodes.put(allocator, declaration, owned);
        return owned;
    }
};

fn strings(allocator: Allocator, input: []const []const u8) Allocator.Error![]const []const u8 {
    const output = try allocator.alloc([]const u8, input.len);
    for (input, output) |text, *value| value.* = try allocator.dupe(u8, text);
    return output;
}

test "memory policy overlays declared callable children and preserves unrelated annotations and references" {
    const leaf: Declaration = .{
        .name = "remember",
        .policy = .{ .banks = &.{"other"}, .max_tokens = 9 },
        .annotations = .{ .priority = 4, .capabilities = &.{"memory:write"} },
    };
    const top: Declaration = .{
        .name = "agent",
        .references = &.{ .{ .declaration = &leaf }, .{ .name = "pending" }, .{ .declaration = &leaf } },
    };
    var name = [_]u8{ 'm', 'a', 'i', 'n' };
    var tree = try withMemory(std.testing.allocator, &top, .{ .banks = &.{&name}, .max_tokens = 80, .retain = .never });
    defer tree.deinit();
    name[0] = 'X';
    const bound = tree.value.references[0].declaration;
    try std.testing.expect(bound == tree.value.references[2].declaration);
    try std.testing.expectEqualStrings("main", bound.policy.?.banks[0]);
    try std.testing.expectEqualStrings("other", leaf.policy.?.banks[0]);
    try std.testing.expectEqualStrings("pending", tree.value.references[1].name);
    try std.testing.expectEqual(@as(?i64, 4), bound.annotations.priority);
    try std.testing.expectEqualStrings("memory:write", bound.annotations.capabilities.?[0]);
    try bound.policy.?.requireBank("flow-main");
    try std.testing.expectError(error.InvalidNamespace, bound.policy.?.requireBank("user-main"));
}
