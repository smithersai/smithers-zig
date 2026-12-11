//! Offline SWE-bench result admission, evidence projection, and reporting.
const model = @import("eval_swebench/model.zig");

pub const Verdict = model.Verdict;
pub const Dataset = model.Dataset;
pub const EvaluatorReport = model.Report;
pub const Error = model.Error;
pub const Limits = model.Limits;
pub const validInstanceId = model.validInstanceId;
pub const matrix = @import("eval_swebench/matrix.zig");
pub const ledger = @import("eval_swebench/ledger.zig");
pub const score = @import("eval_swebench/score.zig");

test {
    _ = @import("eval_swebench/conformance.zig");
}
