//! Native replacements for filesystem services used by the Bun host.
const replacement = @import("platform_bun/replacement.zig");
const node = @import("platform_node.zig");
pub const FileChanged = error{FileChanged};
pub const Replacement = replacement.Replacement;
pub const ReplacementError = replacement.Error;
pub const Entropy = replacement.Entropy;
pub const Observer = replacement.Observer;
pub const GuardedFileSystem = node.GuardedFileSystem;
pub const RemoveOptions = node.RemoveOptions;
pub const ReadDirectoryOptions = node.ReadDirectoryOptions;
pub const DirectoryListing = node.DirectoryListing;
pub const DirectoryEntries = node.DirectoryEntries;

test {
    _ = @import("platform_bun/conformance.zig");
}
