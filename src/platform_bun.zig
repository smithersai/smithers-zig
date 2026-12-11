//! Native replacements for filesystem services used by the Bun host.
const replacement = @import("platform_bun/replacement.zig");
pub const FileChanged = error{FileChanged};
pub const Replacement = replacement.Replacement;
pub const ReplacementError = replacement.Error;
pub const Entropy = replacement.Entropy;
pub const Observer = replacement.Observer;

test {
    _ = @import("platform_bun/conformance.zig");
}
