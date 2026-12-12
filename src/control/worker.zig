//! Discovers committed reviewed runs and drives one fenced step per page entry.
const std = @import("std");
const claimed = @import("../claimed_runtime.zig");
const engine = @import("../engine.zig");
const runs = @import("../run_store.zig");
const control = @import("protocol.zig");
const drive = @import("drive.zig");
const read = @import("read.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const max_id_bytes = 4096;

pub const Error = read.CatalogError || error{ InvalidOptions, InvalidCatalog, InvalidClock };

pub const Observer = struct {
    context: ?*anyopaque,
    outcome: *const fn (?*anyopaque, Event) void,

    pub const Event = union(enum) {
        scan: error{ PersistenceFailed, InvalidCatalog, InvalidClock },
        run: struct { id: []const u8, result: RunResult },
    };

    pub const RunResult = union(enum) {
        observed: engine.Status,
        refused: std.meta.Tag(control.ControlError),
        read_failed: runs.RunStoreError,
    };
};

pub const Cursor = struct {
    position: ?Position = null,
    id: [max_id_bytes]u8 = undefined,

    const Position = struct { source: u1, sequence: u64, created_at: u64, length: usize };

    fn key(cursor: *const Cursor) ?control.Key {
        const position = cursor.position orelse return null;
        return .{
            .source = position.source,
            .sequence = position.sequence,
            .createdAt = position.created_at,
            .runId = cursor.id[0..position.length],
        };
    }

    fn update(cursor: *Cursor, next: ?control.Key) void {
        const value = next orelse {
            cursor.position = null;
            return;
        };
        @memcpy(cursor.id[0..value.runId.len], value.runId);
        cursor.position = .{
            .source = value.source,
            .sequence = value.sequence,
            .created_at = value.createdAt,
            .length = value.runId.len,
        };
    }
};

pub const Worker = struct {
    catalog: read.Catalog,
    driver: drive.Driver,
    claim: claimed.Claim,
    observer: Observer,
    approvals: ?@import("markdown_approval.zig").Driver = null,
    page_size: usize = 16,
    sweep_interval_ms: u32 = 250,

    /// Validates the entire page before performing work. The cursor wraps after
    /// the last page so parked and previously owned runs can be revisited.
    pub fn tick(worker: Worker, allocator: Allocator, io: Io, cursor: *Cursor) Error!bool {
        if (worker.page_size == 0 or worker.page_size > control.max_limit) return error.InvalidOptions;
        try io.checkCancel();
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        var prior = cursor.key();
        const page = try worker.catalog.scan(worker.catalog.context, arena, io, .{
            .after = prior,
            .order = null,
            .launcher = null,
            .since = null,
            .until = null,
            .limit = worker.page_size,
        });
        if (page.entries.len > worker.page_size or (page.has_more and page.entries.len == 0)) return error.InvalidCatalog;
        for (page.entries) |entry| {
            const key = entry.key;
            if (!key.valid() or key.runId.len > max_id_bytes or std.mem.indexOfScalar(u8, key.runId, 0) != null) return error.InvalidCatalog;
            if (prior) |previous| if (control.Key.compare(key, previous, null) != .gt) return error.InvalidCatalog;
            prior = key;
        }

        var store = worker.driver.runtime.run_store;
        store.allocator = allocator;
        store.io = io;
        const now = store.clock.now_ms(store.clock.context, io);
        if (now < 0 or now > control.max_safe_integer) return error.InvalidClock;
        for (page.entries) |entry| {
            try io.checkCancel();
            if (entry.key.source == 0) try worker.driveOne(allocator, io, store, entry.key, now);
        }
        cursor.update(if (page.has_more) prior else null);
        return page.has_more;
    }

    /// Runs inside the host's scope. Cancellation interrupts the timer or the
    /// active step. The next worker rediscovers committed work from the catalog.
    pub fn run(worker: Worker, allocator: Allocator, io: Io) Error!void {
        if (worker.sweep_interval_ms == 0) return error.InvalidOptions;
        var cursor: Cursor = .{};
        while (true) {
            if (worker.tick(allocator, io, &cursor)) |_| {} else |err| switch (err) {
                error.PersistenceFailed, error.InvalidCatalog, error.InvalidClock => |reason| worker.observer.outcome(worker.observer.context, .{ .scan = reason }),
                else => return err,
            }
            try Io.sleep(io, .fromMilliseconds(worker.sweep_interval_ms), .awake);
        }
    }

    fn driveOne(worker: Worker, allocator: Allocator, io: Io, store: runs.RunStore, key: control.Key, now: i64) (Allocator.Error || Io.Cancelable)!void {
        const id = key.runId;
        var record = store.get(id) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |host| return host,
            error.NotFoundRow => return,
            else => |reason| {
                worker.observer.outcome(worker.observer.context, .{ .run = .{ .id = id, .result = .{ .read_failed = reason } } });
                return;
            },
        };
        defer record.deinit();
        const row = record.row();
        const launch = row.launch orelse return;
        if (launch.review == null or launch.sequence != key.sequence or row.createdAtMs < 0 or @as(u64, @intCast(row.createdAtMs)) != key.createdAt) return;
        if (runs.terminal(row.snapshot.status) or row.rewindAuditId != null) return;
        if (row.cancelRequestedAtMs == null) {
            if (row.controlPaused) return;
            if (row.snapshot.status == .suspended) {
                const wait = row.waiting orelse return;
                if (worker.approvals) |*driver| if (std.mem.eql(u8, wait.reason, "approval")) {
                    _ = driver.maintain(allocator, io, id, null) catch |err| switch (err) {
                        error.OutOfMemory, error.Canceled => |host| return host,
                        else => {
                            worker.observer.outcome(worker.observer.context, .{ .run = .{ .id = id, .result = .{ .refused = .PersistenceError } } });
                            return;
                        },
                    };
                    return;
                };
                const when = wait.wakeAt orelse return;
                if (now < when) return;
            }
        }
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const result = try worker.driver.advance(allocator, scratch.allocator(), io, id, worker.claim);
        worker.observer.outcome(worker.observer.context, .{ .run = .{ .id = id, .result = switch (result) {
            .status => |status| .{ .observed = status },
            .fail => |fault| .{ .refused = std.meta.activeTag(fault) },
        } } });
    }
};
