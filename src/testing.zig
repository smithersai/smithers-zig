//! Deterministic test services for Smithers' native runtime and model ports.
pub const clock = @import("testing/clock.zig");
pub const divergence = @import("testing/divergence.zig");
pub const faults = @import("testing/faults.zig");
pub const journal_assertions = @import("testing/journal_assertions.zig");
pub const plan_assertions = @import("testing/plan_assertions.zig");
pub const plan_view = @import("testing/plan_view.zig");
pub const process_table = @import("testing/process_table.zig");
pub const recorded_model = @import("testing/recorded_model.zig");
pub const recording_model = @import("testing/recording_model.zig");
pub const score_suite = @import("testing/score_suite.zig");
pub const scripted_model = @import("testing/scripted_model.zig");
pub const seeded_random = @import("testing/seeded_random.zig");
pub const settled_clock = @import("testing/settled_clock.zig");
pub const settlement = @import("testing/settlement.zig");
pub const structural = @import("testing/structural.zig");
pub const test_layers = @import("testing/test_layers.zig");
pub const test_host = @import("testing/test_host.zig");
pub const test_process = @import("testing/test_process.zig");
pub const turn_gate = @import("testing/turn_gate.zig");

pub const TestHost = test_host.TestHost;
pub const SettledClock = settled_clock.SettledClock;
pub const TestClock = clock.TestClock;
pub const SeededRandom = seeded_random.SeededRandom;
pub const ScriptedModel = scripted_model.ScriptedModel;
pub const RecordedModel = recorded_model.RecordedModel;
pub const RecordingModel = recording_model.RecordingModel;
pub const Fixture = recorded_model.Fixture;
pub const TurnGate = turn_gate.TurnGate;
pub const GatedModel = turn_gate.GatedModel;
pub const UnscriptedModelError = scripted_model.UnscriptedModelError;

test {
    _ = @import("testing/conformance.zig");
    _ = divergence;
    _ = faults;
    _ = journal_assertions;
    _ = plan_assertions;
    _ = plan_view;
    _ = @import("testing/recorded_conformance.zig");
    _ = process_table;
    _ = recording_model;
    _ = score_suite;
    _ = seeded_random;
    _ = test_host;
    _ = settled_clock;
    _ = settlement;
    _ = structural;
    _ = test_layers;
    _ = test_process;
}
