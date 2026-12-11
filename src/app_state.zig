//! Headless collaborative app-state decisions and event replay.
pub const plan_tree = @import("app_state/plan_tree.zig");
pub const chat = @import("app_state/chat.zig");
pub const pins = @import("app_state/pins.zig");
pub const sync = @import("app_state/sync.zig");
pub const PlanTree = plan_tree.Tree;
pub const PlanCommand = plan_tree.Command;
pub const PlanEvent = plan_tree.Event;
pub const PlanDecision = plan_tree.Decision;
pub const PlanRefusal = plan_tree.Refusal;
pub const Chat = chat.Chat;
pub const ChatCommand = chat.Command;
pub const ChatEvent = chat.Event;
pub const ChatDecision = chat.Decision;
pub const ChatRefusal = chat.Refusal;
pub const Pins = pins.Pins;
pub const PinCommand = pins.Command;
pub const PinEvent = pins.Event;
pub const PinDecision = pins.Decision;

test {
    _ = chat;
    _ = pins;
    _ = sync;
    _ = @import("app_state/sync_conformance.zig");
    _ = @import("app_state/plan_tree_conformance.zig");
}
