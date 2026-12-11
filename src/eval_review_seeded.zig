//! Offline seeded-review matching, scoring, and deterministic baseline gates.
const std = @import("std");
const model = @import("eval_review_seeded/model.zig");
const scoring = @import("eval_review_seeded/score.zig");

pub const Baselines = @import("eval_review_seeded/baseline.zig");
pub const Label = model.Label;
pub const Finding = model.Finding;
pub const FixtureFindings = model.FixtureFindings;
pub const FixtureOutcome = model.FixtureOutcome;
pub const RecordedReview = model.RecordedReview;
pub const Severity = model.Severity;
pub const Options = model.Options;
pub const Error = model.Error;
pub const CorpusScore = scoring.CorpusScore;
pub const FixtureScore = scoring.FixtureScore;
pub const MatchedFinding = scoring.MatchedFinding;
pub const MatchFindingsResult = scoring.Matching;
pub const Grade = scoring.Grade;
pub const scorer_id = scoring.ScorerId;
pub const scorer_version = scoring.ScorerVersion;
pub const target = scoring.Target;
pub const matchFindings = scoring.matchFindings;
pub const scoreCorpus = scoring.scoreCorpus;
pub const scoreCase = scoring.scoreCase;

test {
    std.testing.refAllDecls(@This());
    _ = @import("eval_review_seeded/conformance.zig");
}
