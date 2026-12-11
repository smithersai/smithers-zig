//! Offline admission of Smithers workflow-authoring fixtures.
pub const grading = @import("eval_authoring/grading.zig");
pub const validator = @import("eval_authoring/validator.zig");
pub const workspace = @import("eval_authoring/workspace.zig");

pub const validateDataset = validator.validateDataset;
pub const grade = grading.grade;
pub const Finding = validator.Finding;
pub const Report = validator.Report;

test {
    _ = @import("eval_authoring/conformance.zig");
}
