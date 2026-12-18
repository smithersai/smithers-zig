//! Headless target declarations, label resolution and dependency planning.
pub const label = @import("targets/label.zig");
pub const home = @import("targets/home.zig");
pub const factory_catalog = @import("targets/factory_catalog.zig");
pub const generated_json = @import("targets/generated_json.zig");
const index = @import("targets/index.zig");

pub const PackageIndex = index.PackageIndex;
pub const Package = index.Package;
pub const Declaration = index.Declaration;
pub const IndexedTarget = index.IndexedTarget;
pub const Dependency = index.Dependency;
pub const Edge = index.Edge;
pub const EdgeKind = index.EdgeKind;
pub const Kind = index.Kind;
pub const Kinds = index.Kinds;
pub const Lifecycle = index.Lifecycle;
pub const SelectionOptions = index.SelectionOptions;
pub const Plan = index.Plan;
pub const PlannedNode = index.PlannedNode;
pub const PackageError = index.PackageError;
pub const GraphError = index.GraphError;
pub const Diagnostic = index.Diagnostic;

test {
    _ = @import("targets/conformance.zig");
    _ = home;
    _ = factory_catalog;
}
