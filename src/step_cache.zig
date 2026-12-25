//! The content-addressed Smithers step cache.
const model = @import("step_cache/model.zig");
const failure = @import("step_cache/failure.zig");

pub const CacheStore = model.CacheStore;
pub const CacheStoreError = model.CacheStoreError;
pub const CacheStoreErrorCode = model.CacheStoreErrorCode;
pub const CacheEntry = model.CacheEntry;
pub const OwnedEntry = model.OwnedEntry;
pub const RecordedBy = model.RecordedBy;
pub const RecordedRef = model.RecordedRef;
pub const GetOptions = model.GetOptions;
pub const EvictOptions = model.EvictOptions;
pub const SweepOptions = model.SweepOptions;
pub const PutResult = model.PutResult;
pub const Clock = model.Clock;
pub const Reclaim = model.Reclaim;
pub const errorCode = model.errorCode;
pub const validateKey = model.validateKey;
pub const validateRecordedBy = model.validateRecordedBy;
pub const validateAge = model.validateAge;
pub const validateBound = model.validateBound;
pub const encodeCanonical = model.encodeCanonical;
pub const encodeEntryCanonical = model.encodeEntryCanonical;
pub const Failure = failure.Failure;
pub const Reporter = failure.Reporter;
pub const maximum_json_bytes = model.maximum_json_bytes;
pub const maximum_json_depth = model.maximum_json_depth;
pub const maximum_json_nodes = model.maximum_json_nodes;
pub const maximum_json_members = model.maximum_json_members;
pub const maximum_key_digest_length = model.maximum_key_digest_length;
pub const maximum_recorded_run_id_length = model.maximum_recorded_run_id_length;

pub const SnapshotStore = @import("step_cache/snapshot.zig");
pub const SqliteStore = @import("step_cache/sql.zig").SqliteStore;
pub const testing = @import("step_cache/sql_conformance.zig");
pub const CombinedCacheStore = @import("step_cache/combined.zig");
pub const RemoteCacheStore = @import("step_cache/remote.zig");
pub const NoopCacheStore = @import("step_cache/noop.zig");
pub const http = @import("step_cache/http.zig");
pub const metrics = @import("step_cache/metrics.zig");

test {
    _ = @import("step_cache/conformance.zig");
    _ = @import("step_cache/failure_conformance.zig");
    _ = @import("step_cache/http_conformance.zig");
    _ = @import("step_cache/remote_conformance.zig");
}
