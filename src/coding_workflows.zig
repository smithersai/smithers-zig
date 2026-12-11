//! Pinned, offline coding workflow admission and durable check policy.
const model = @import("coding_workflows/model.zig");
const verification = @import("coding_workflows/verify.zig");
const policy = @import("coding_workflows/policy.zig");

pub const Error = verification.Error;
pub const CodingError = model.CodingError;
pub const Revision = model.Revision;
pub const StackBase = model.StackBase;
pub const Check = model.Check;
pub const Tier = model.Tier;
pub const Finding = model.Finding;
pub const Implementation = model.Implementation;
pub const Receipt = model.Receipt;
pub const AtomicPlan = model.AtomicPlan;
pub const Change = model.Change;
pub const Plan = model.Plan;
pub const WikiCitation = model.WikiCitation;
pub const MemoryRow = model.MemoryRow;
pub const ValidatedChange = model.ValidatedChange;
pub const Result = model.Result;
pub const VerifyInput = verification.VerifyInput;
pub const VerifyResult = verification.VerifyResult;
pub const VerifyOutcome = verification.VerifyOutcome;
pub const VerifyEvidence = verification.VerifyEvidence;
pub const VerifyReport = verification.Report;
pub const max_checks = verification.max_checks;
pub const verify = verification.verify;
pub const verifyImplementation = verification.verifyImplementation;
pub const verifyChecksRefusal = verification.verifyChecksRefusal;
pub const checkInputDigest = verification.checkInputDigest;
pub const receiptMatches = verification.receiptMatches;
pub const verifySummary = verification.verifySummary;
pub const FastOutcome = policy.FastOutcome;
pub const Assessment = policy.Assessment;
pub const HeadReader = policy.HeadReader;
pub const Fence = policy.Fence;
pub const validatePlan = policy.validatePlan;
pub const fastGate = policy.fastGate;
pub const assess = policy.assess;
pub const fenceVibeSource = policy.fenceVibeSource;

test {
    _ = @import("coding_workflows/conformance.zig");
}
