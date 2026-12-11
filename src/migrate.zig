//! Deterministic Smithers 0.x discovery and migration planning.
const model = @import("migrate/model.zig");

pub const MigrateError = model.Error;
pub const error_code = model.code;
pub const error_tag = model.error_tag;
pub const inventory = model;
pub const detect = @import("migrate/detect.zig");
pub const commands = @import("migrate/commands.zig");
pub const decisions = @import("migrate/decisions.zig");
pub const planner = @import("migrate/plan.zig");
pub const receipts = @import("migrate/receipt.zig");

test {
    _ = @import("migrate/conformance.zig");
}
