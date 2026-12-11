//! Deterministic test services for Smithers' native runtime and model ports.
pub const clock = @import("testing/clock.zig");
pub const scripted_model = @import("testing/scripted_model.zig");
pub const seeded_random = @import("testing/seeded_random.zig");
pub const turn_gate = @import("testing/turn_gate.zig");

pub const TestClock = clock.TestClock;
pub const SeededRandom = seeded_random.SeededRandom;
pub const ScriptedModel = scripted_model.ScriptedModel;
pub const TurnGate = turn_gate.TurnGate;
pub const GatedModel = turn_gate.GatedModel;
pub const UnscriptedModelError = scripted_model.UnscriptedModelError;

test {
    _ = @import("testing/conformance.zig");
    _ = seeded_random;
}
