//! Stable fault rows for the headless Harness failure vocabulary.
const faults = @import("../flow_fault.zig");

pub const harness_tag = "/harness/HarnessError";
pub const repeated_failure_tag = "/harness/CellTurn/RepeatedFailure";

pub fn register(registry: *faults.Registry) faults.Error!void {
    try registry.register(.{ .tag = harness_tag, .table = .{ .codes = &.{
        .{ .name = "assembly_failed", .class = .bug },
        .{ .name = "approval_unavailable", .class = .dependency },
        .{ .name = "incompatible_journal", .class = .bug },
        .{ .name = "render_failed", .class = .bug },
        .{ .name = "model_failed", .class = .dependency },
        .{ .name = "completion_unjudged", .class = .dependency },
        .{ .name = "engine_failed", .class = .infra },
        .{ .name = "read_only_cap", .class = .factory },
        .{ .name = "realm_exhausted", .class = .factory },
        .{ .name = "completion_incomplete", .class = .factory },
        .{ .name = "claim_unproven", .class = .factory },
        .{ .name = "suspended", .class = .wait },
    } } });
    try registry.register(.{ .tag = repeated_failure_tag, .table = .{ .whole = .factory } });
}
