// SPDX-License-Identifier: AGPL-3.0-or-later
//! Safe synthetic conformance for the native working-tree status C ABI.
const campaign = @import("fuzz/status_campaign.zig");

pub const default_seed = campaign.default_seed;
pub const default_cases = campaign.default_cases;
pub const max_cases = campaign.max_cases;
pub const Options = campaign.Options;
pub const Report = campaign.Report;
pub const Error = campaign.Error;
pub const run = campaign.run;

test {
    _ = @import("fuzz/status_conformance.zig");
}
