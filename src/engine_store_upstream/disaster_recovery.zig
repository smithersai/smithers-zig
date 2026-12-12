//! Smithers disaster recovery manifests and restored-owner fencing.
const model = @import("disaster_recovery_model.zig");
const fence_store = @import("disaster_recovery_fence.zig");
const bundle = @import("disaster_recovery_bundle.zig");

pub const BackupManifest = model.BackupManifest;
pub const AppliedMigration = model.AppliedMigration;
pub const ArtifactEntry = model.ArtifactEntry;
pub const Manifest = model.Manifest;
pub const Limits = model.Limits;
pub const DisasterRecoveryError = model.DisasterRecoveryError;
pub const Error = model.Error;
pub const error_tag = model.error_tag;

pub const database_file_name = model.database_file_name;
pub const manifest_file_name = model.manifest_file_name;
pub const objects_directory_name = model.objects_directory_name;
pub const restored_marker_file_name = model.restored_marker_file_name;
pub const default_max_file_size_bytes = model.default_max_file_size_bytes;

pub const FenceSummary = fence_store.Summary;
pub const fence = fence_store.fence;
pub const BackupOptions = bundle.Backup;
pub const RestoreOptions = bundle.Restore;
pub const RestoredStore = bundle.Restored;
pub const SnapshotHost = bundle.SnapshotHost;
pub const FenceHost = bundle.FenceHost;
pub const backup = bundle.backup;
pub const verify = bundle.verify;
pub const restore = bundle.restore;
pub const restoreAndFence = bundle.restoreAndFence;
pub const sqlite = @import("disaster_recovery_sqlite.zig");
pub const testing = @import("disaster_recovery_conformance.zig");

test {
    _ = @import("disaster_recovery_roots.zig");
}
