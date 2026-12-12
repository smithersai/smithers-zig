//! Headless browser storage, coordination and SQLite WAL boundaries.
pub const wal = @import("platform_browser/wal.zig");
pub const pending_snapshot = @import("platform_browser/pending_snapshot.zig");
pub const storage_persistence = @import("platform_browser/storage_persistence.zig");
pub const web_lock = @import("platform_browser/web_lock.zig");
pub const tab_channel = @import("platform_browser/tab_channel.zig");
pub const shared_sqlite = @import("platform_browser/shared_sqlite.zig");
pub const shared_sqlite_tab = @import("platform_browser/shared_sqlite_tab.zig");
pub const sql_wire = @import("platform_browser/sql_wire.zig");
pub const shared_sqlite_leader = @import("platform_browser/shared_sqlite_leader.zig");
pub const shared_sqlite_guard = @import("platform_browser/shared_sqlite_guard.zig");
pub const shared_sqlite_runtime = @import("platform_browser/shared_sqlite_runtime.zig");

pub const testing = struct {
    pub const sqliteLeaderConformance = @import("platform_browser/shared_sqlite_leader_conformance.zig").sqliteConformance;
};

test {
    _ = @import("platform_browser/conformance.zig");
    _ = @import("platform_browser/shared_sqlite_conformance.zig");
    _ = @import("platform_browser/shared_sqlite_leader_conformance.zig");
    _ = @import("platform_browser/shared_sqlite_runtime_conformance.zig");
}
