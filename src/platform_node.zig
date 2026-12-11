//! Native host adapters for the Smithers platform-node contracts.
const local = @import("platform_node/filesystem.zig");

pub const LocalFileSystem = local.LocalFileSystem;
pub const FileSystemOptions = local.Options;
pub const LeafOpener = local.LeafOpener;
pub const pinnedDirectory = local.pinnedDirectory;
pub const pinnedFile = local.pinnedFile;

test {
    _ = @import("platform_node/conformance.zig");
}
