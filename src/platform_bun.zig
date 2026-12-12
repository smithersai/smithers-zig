//! Native adapters for the Smithers platform-bun contracts.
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
pub const directory_watch = node.directory_watch;
pub const mutation_batch = node.mutation_batch;
pub const mutation_checkpoint = node.mutation_checkpoint;
pub const mutation_reconcile = node.mutation_reconcile;
pub const scoped_temp = node.scoped_temp;
pub const TrustedProcess = node.TrustedProcess;
pub const ProcessProgram = node.ProcessProgram;
pub const ProcessPort = node.ProcessPort;
pub const ProcessError = node.ProcessError;
pub const ProcessActivation = node.ProcessActivation;
pub const PreparedProcess = node.PreparedProcess;
pub const process_ledger = node.process_ledger;
pub const process_recovery = node.process_recovery;
pub const terminal = node.terminal;
pub const terminal_pty = node.terminal_pty;

test {
    _ = @import("platform_bun/conformance.zig");
}
