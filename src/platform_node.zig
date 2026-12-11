//! Native host adapters for the Smithers platform-node contracts.
const local = @import("platform_node/filesystem.zig");
const owner = @import("platform_node/owner_private.zig");
const publication = @import("platform_node/publication.zig");

pub const LocalFileSystem = local.LocalFileSystem;
pub const FileSystemOptions = local.Options;
pub const LeafOpener = local.LeafOpener;
pub const pinnedDirectory = local.pinnedDirectory;
pub const pinnedFile = local.pinnedFile;
pub const OwnerPrivate = owner.OwnerPrivate;
pub const Ownership = owner.Ownership;
pub const DirectorySync = publication.DirectorySync;
pub const PublicationEntropy = publication.Entropy;
pub const PublicationObserver = publication.Observer;
pub const PublicationError = publication.Error;

test {
    _ = @import("platform_node/conformance.zig");
    _ = @import("platform_node/owner_private_conformance.zig");
}
