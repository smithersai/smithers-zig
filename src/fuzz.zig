//! Seeded fuzz cases, source-compatible replay, and deterministic test scheduling.
const std = @import("std");

pub const Tape = @import("fuzz/tape.zig");
pub const Replay = @import("fuzz/replay.zig");
pub const FuzzSimulation = @import("fuzz/simulation.zig");
pub const Fuzz = @import("fuzz/case_runner.zig");
pub const Corpus = @import("fuzz/corpus.zig");
pub const CorpusDirectory = @import("fuzz/corpus_directory.zig");
pub const Campaign = @import("fuzz/campaign.zig");
pub const FuzzError = Fuzz.FuzzError;

test {
    std.testing.refAllDecls(@This());
    _ = @import("fuzz/conformance.zig");
    _ = @import("fuzz/reduction_conformance.zig");
    _ = @import("fuzz/campaign_conformance.zig");
    _ = CorpusDirectory;
}
