//! Core flow metadata and Markdown compatibility surfaces.
pub const markdown = @import("core/markdown.zig");
pub const placement = @import("core/placement.zig");
pub const effects = @import("core/effects.zig");
pub const limits = @import("core/limits.zig");
pub const skill = @import("core/skill.zig");

pub const annotations = markdown.Annotations;
pub const flow = @import("flow.zig");
pub const plan = @import("plan.zig");
pub const canonical = @import("canonical.zig");
pub const crypto = @import("crypto.zig");

test {
    _ = markdown;
    _ = placement;
    _ = effects;
    _ = limits;
    _ = skill;
}
