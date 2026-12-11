//! Inert declarations shared by plan authors and the graph compiler.
const std = @import("std");
const file_set = @import("file_set.zig");

pub const material_version = "flows/key-material/v2";
pub const maximum_nodes = 10_000;
pub const max_safe_integer = (1 << 53) - 1;

pub const Tier = enum { sealed, compensable, irreversible };
pub const NodeKind = enum { step, agent, merge };
pub const ConflictStrategy = enum { serialize, lane, fail };
pub const RuntimeStrategy = enum { @"delay-rebase", @"stop-merge" };

pub const InputRef = union(enum) {
    /// Zig null is an absent JSON value. Use `.{ .literal = .null }` for JSON null.
    literal: ?std.json.Value,
    ref: Ref,
    pending: []const u8,

    pub const Ref = struct {
        from: []const u8,
        path: []const []const u8 = &.{},
    };

    pub fn dependency(input: InputRef) ?[]const u8 {
        return switch (input) {
            .literal => null,
            .ref => |ref| ref.from,
            .pending => |from| from,
        };
    }
};

pub const KeyMaterial = struct {
    kind: Tier = .sealed,
    body: std.json.Value,
    inputs: []const InputRef = &.{},
    layers: []const []const u8 = &.{},
    capabilities: []const []const u8 = &.{},
    placement: ?std.json.Value = null,
    nondeterministic: bool = false,
};

pub const NodeEffects = struct {
    reads: []const file_set.Declaration = &.{},
    writes: []const file_set.Declaration = &.{},
    removes: ?[]const []const u8 = null,
    boundary_mode: file_set.BoundaryMode = .hard,
};

pub const ConflictAnnotation = struct {
    with: []const u8,
    paths: []const []const u8,
    strategy: ConflictStrategy,
    runtime: RuntimeStrategy,
};

pub const NodeDraft = struct {
    id: []const u8,
    material: KeyMaterial,
    effects: NodeEffects = .{},
    kind: NodeKind = .step,
    priority: i64 = 0,
    conflict_strategy: ConflictStrategy = .serialize,
    runtime_strategy: RuntimeStrategy = .@"delay-rebase",
};

pub const Source = struct { draft: NodeDraft, generation: u32 };

pub const PlanError = error{
    Cycle,
    UnknownDependency,
    DuplicateNode,
    OverlapForbidden,
    InvalidEffects,
    InvalidNode,
    InvalidPlan,
    GraphTooLarge,
};

pub const PlanErrorCode = enum {
    cycle,
    unknown_dependency,
    duplicate_node,
    overlap_forbidden,
    invalid_effects,
    invalid_node,
    invalid_plan,
    graph_too_large,

    pub const tag = "@smthrs/plan/PlanError";

    pub fn fromError(err: PlanError) PlanErrorCode {
        return switch (err) {
            error.Cycle => .cycle,
            error.UnknownDependency => .unknown_dependency,
            error.DuplicateNode => .duplicate_node,
            error.OverlapForbidden => .overlap_forbidden,
            error.InvalidEffects => .invalid_effects,
            error.InvalidNode => .invalid_node,
            error.InvalidPlan => .invalid_plan,
            error.GraphTooLarge => .graph_too_large,
        };
    }
};

pub const GraphBuildError = struct {
    code: Code,
    node: []const u8,
    path: []const []const u8 = &.{},
    message: []const u8,

    pub const tag = "@smthrs/plan/GraphBuildError";

    pub const Code = enum {
        planned_value_computed,
        invalid_all_member,
        invalid_join,
        invalid_continuation,
        recursion_requires_boundary,
        placement_requires_boundary,
        cyclic_payload,
        payload_too_deep,
        graph_too_deep,
        duplicate_node,
        invalid_priority,
        invalid_payload,
        unstable_callback,
        effect_outside_envelope,
        effect_mode_widening,
        effect_tier_widening,
        capability_outside_grant,
        write_conflict,
        missing_key_material,
        dependency_cycle,
        plan_too_large,
        payload_too_large,
        invalid_node,
    };

    pub fn isFatalDiagnostic(failure: GraphBuildError) bool {
        return failure.code != .capability_outside_grant;
    }
};
