//! Headless collaborative app-state decisions and event replay.
pub const plan_tree = @import("app_state/plan_tree.zig");
pub const PlanTree = plan_tree.Tree;
pub const PlanCommand = plan_tree.Command;
pub const PlanEvent = plan_tree.Event;
pub const PlanDecision = plan_tree.Decision;
pub const PlanRefusal = plan_tree.Refusal;

test {
    _ = @import("app_state/plan_tree_conformance.zig");
}
