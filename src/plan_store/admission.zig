//! Rules a plan must meet before its keys are rebuilt, in the pinned order.
const std = @import("std");
const files = @import("../plan/file_set.zig");
const plan = @import("../plan.zig");
const planning = @import("../plan/model.zig");
const PlanStoreFailure = @import("failure.zig").PlanStoreFailure;

/// The first record rule the plan breaks, or null when it may be verified.
pub fn record(value: plan.Plan) ?PlanStoreFailure {
    if (!conforms(value)) return refused(.contract);
    if (value.generation != 0) return refused(.{ .record_generation = .{ .plan_id = value.plan_id, .generation = value.generation } });
    if (!std.mem.eql(u8, &value.base_digest.hash, &value.digest.hash)) return refused(.{ .record_base_digest = .{
        .plan_id = value.plan_id,
        .base_digest = value.base_digest,
        .digest = value.digest,
    } });
    for (value.nodes) |node| if (node.generation != 0) return refused(.{ .record_node_generation = .{
        .plan_id = value.plan_id,
        .node_id = node.id,
        .generation = node.generation,
    } });
    return null;
}

/// The first append rule the plan breaks. Generation 0 passes when it holds
/// nodes. No stored head precedes it, so the database step refuses it.
pub fn append(value: plan.Plan) ?PlanStoreFailure {
    if (!conforms(value)) return refused(.contract);
    for (value.nodes) |node| {
        if (node.generation == value.generation) return null;
    }
    return refused(.{ .append_empty = .{ .plan_id = value.plan_id, .generation = value.generation } });
}

fn refused(message: PlanStoreFailure.Message) PlanStoreFailure {
    return .{ .code = .invalid_plan, .message = message };
}

/// The pinned Plan schema, for the fields a typed plan can still get wrong.
fn conforms(value: plan.Plan) bool {
    if (value.plan_id.len == 0 or value.flow.len == 0) return false;
    for (value.nodes) |node| {
        if (node.id.len == 0 or @abs(node.priority) > planning.max_safe_integer) return false;
        for (node.depends_on) |id| if (id.len == 0) return false;
        for (node.conflicts) |conflict| if (conflict.with.len == 0) return false;
        for (node.material.inputs) |input| if (input.dependency()) |from| if (from.len == 0) return false;
        for (node.effects.reads) |entry| if (!declares(entry, true)) return false;
        for (node.effects.writes) |entry| if (!declares(entry, false)) return false;
        if (node.effects.removes) |paths| if (!relative(paths)) return false;
    }
    return true;
}

fn declares(declaration: files.Declaration, read: bool) bool {
    if (declaration == .filegroup and declaration.filegroup.name.len == 0) return false;
    var buffer: [1]files.Entry = undefined;
    for (declaration.expand(&buffer)) |entry| switch (entry) {
        .path => |path| if (!files.workspaceRelative(path)) return false,
        .tree_artifact => |path| if (read or !files.workspaceRelative(path)) return false,
        .glob => |glob| {
            if (glob.include.len == 0 or !relative(glob.include)) return false;
            if (glob.exclude) |exclude| if (!relative(exclude)) return false;
        },
    };
    return true;
}

fn relative(paths: []const []const u8) bool {
    for (paths) |path| if (!files.workspaceRelative(path)) return false;
    return true;
}
