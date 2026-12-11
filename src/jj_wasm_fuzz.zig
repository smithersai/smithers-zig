//! Deterministic, in-process conformance for the native Jujutsu WASI protocol.
const corpus = @import("jj_wasm_fuzz/corpus.zig");
const campaign = @import("jj_wasm_fuzz/campaign.zig");

pub const default_seed = corpus.default_seed;
pub const default_cases = corpus.default_cases;
pub const max_cases = corpus.max_cases;
pub const Options = campaign.Options;
pub const Report = campaign.Report;
pub const Error = campaign.Error;
pub const run = campaign.run;

test {
    _ = @import("jj_wasm_fuzz/conformance.zig");
    _ = @import("jj_wasm_fuzz/render_conformance.zig");
}
