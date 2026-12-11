//! Headless services formerly hosted beside the Smithers documentation site.
pub const redirects = @import("site/redirects.zig");

test {
    _ = @import("site/redirect_conformance.zig");
}
