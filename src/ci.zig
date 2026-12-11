//! CI contracts and the dependency closure strategy for Zig build metadata.
pub const closure = @import("ci/closure.zig");
pub const graph = @import("ci/graph.zig");
pub const manifest = @import("ci/manifest.zig");
pub const zon = @import("ci/zon.zig");

pub const Closure = closure.Closure;
pub const ZigClosureError = closure.ZigClosureError;

test {
    _ = @import("ci/conformance.zig");
}
