//! Offline adjudication of scripted agent regressions and recorded turns.
pub const scenarios = @import("eval_agent/scenarios.zig");
pub const observation = @import("eval_agent/observation.zig");
pub const regression = @import("eval_agent/regression.zig");
pub const character = @import("eval_agent/character.zig");

pub const suite_name = scenarios.suite_name;
pub const committed_baseline = @embedFile("eval_agent/baseline.json");
pub const run = regression.run;
pub const check = regression.check;

test {
    _ = @import("eval_agent/conformance.zig");
}
