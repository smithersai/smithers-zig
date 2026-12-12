//! Native host adapters for the Smithers platform-node contracts.
const local = @import("platform_node/filesystem.zig");
const owner = @import("platform_node/owner_private.zig");
const publication = @import("platform_node/publication.zig");
const private_append = @import("platform_node/private_append.zig");
const guarded = @import("platform_node/guarded.zig");
const metadata = @import("platform_node/metadata.zig");
const metadata_mutation = @import("platform_node/metadata_mutation.zig");
const removal = @import("platform_node/removal.zig");
const directory_read = @import("platform_node/directory_read.zig");
const trusted_process = @import("platform_node/trusted_process.zig");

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
pub const AppendError = private_append.Error;
pub const AppendOptions = private_append.Options;
pub const AppendOpener = private_append.Opener;
pub const AppendWrite = private_append.Write;
pub const FileOwnership = private_append.FileOwnership;
pub const GuardedFileSystem = guarded.GuardedFileSystem;
pub const FileSystemError = guarded.Error;
pub const FileInfo = metadata.Info;
pub const FileIdentity = metadata.Identity;
pub const MetadataProbe = metadata.Probe;
pub const Rename = guarded.Rename;
pub const FileMetadataMutator = metadata_mutation.Port;
pub const FileMetadataChange = metadata_mutation.Change;
pub const RemoveOptions = removal.Options;
pub const Remover = removal.Remover;
pub const ReadDirectoryOptions = directory_read.Options;
pub const DirectoryListing = directory_read.Listing;
pub const DirectoryEntries = directory_read.Entries;
pub const TrustedProcess = trusted_process.TrustedProcess;
pub const ProcessProgram = trusted_process.Program;
pub const ProcessPort = trusted_process.Port;
pub const ProcessError = trusted_process.Error;

test {
    _ = @import("platform_node/conformance.zig");
    _ = @import("platform_node/owner_private_conformance.zig");
    _ = @import("platform_node/owner_private_append_conformance.zig");
    _ = @import("platform_node/guarded_conformance.zig");
    _ = @import("platform_node/metadata_mutation_conformance.zig");
    _ = @import("platform_node/removal_conformance.zig");
    _ = @import("platform_node/directory_read_conformance.zig");
    _ = @import("platform_node/trusted_process_conformance.zig");
}
