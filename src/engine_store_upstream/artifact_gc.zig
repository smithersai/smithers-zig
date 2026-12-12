//! Explicit mark/sweep collection of host-local content-addressed artifacts.
const std = @import("std");
const db = @import("../database.zig");
const artifact = @import("../artifacts/store.zig");
const filesystem = @import("../artifacts/filesystem.zig");
const roots = @import("disaster_recovery_roots.zig");
const scan = @import("artifact_gc_mark.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Digest = artifact.Digest;
const max_safe_integer = (1 << 53) - 1;
pub const default_grace_ms = 14 * 24 * 60 * 60 * 1000;
pub const default_page_size = 500;
pub const error_tag = "@smthrs/engine-store/ArtifactGcError";
pub const ArtifactGcError = error{ InvalidOptions, MarkFailed, SweepFailed };
pub const Error = ArtifactGcError || Allocator.Error || Io.Cancelable;
pub const ArtifactGcErrorCode = enum { invalid_options, mark_failed, sweep_failed };
pub const testing = @import("artifact_gc_conformance.zig");

pub fn errorCode(err: ArtifactGcError) ArtifactGcErrorCode {
    return switch (err) {
        error.InvalidOptions => .invalid_options,
        error.MarkFailed => .mark_failed,
        error.SweepFailed => .sweep_failed,
    };
}

pub const Options = struct {
    grace_ms: ?f64 = null,
    pins: []const []const u8 = &.{},
    dry_run: bool = false,
};

/// A policy resolver runs once per collection, after sampling its time bound.
/// It can borrow immutable pins or allocate their storage in the supplied arena.
pub const PinSource = struct {
    context: ?*anyopaque,
    resolve: *const fn (?*anyopaque, Allocator, Io) (Allocator.Error || Io.Cancelable || error{PolicyUnavailable})![]const []const u8,
};

pub const Policy = struct {
    grace_ms: ?f64 = null,
    pins: ?PinSource = null,
};

pub const Report = struct {
    scanned_blobs: usize,
    live_digests: usize,
    swept_digests: []const Digest,
    reclaimed_bytes: u128,
    kept_by_grace: usize,
    dry_run: bool,
};

pub const OwnedReport = struct {
    allocator: Allocator,
    allocation: []Digest,
    value: Report,

    pub fn deinit(report: *OwnedReport) void {
        report.allocator.free(report.allocation);
        report.* = undefined;
    }
};

pub const Clock = struct {
    context: ?*anyopaque,
    now_ms: *const fn (?*anyopaque, Io) Io.Cancelable!i64,

    pub const real: Clock = .{ .context = null, .now_ms = wallTime };

    fn wallTime(_: ?*anyopaque, io: Io) Io.Cancelable!i64 {
        try io.checkCancel();
        return @intCast(@divFloor(Io.Clock.real.now(io).nanoseconds, std.time.ns_per_ms));
    }
};

pub const Failure = struct {
    phase: enum { policy_pins, step_cache, attempts, inventory, remove },
    cause: anyerror,
    digest: ?Digest = null,
};

pub const Observer = struct {
    context: ?*anyopaque,
    record: *const fn (?*anyopaque, Failure) void,
};

pub const Sweep = struct {
    context: *anyopaque,
    inventory: *const fn (*anyopaque, artifact.Runtime, Allocator) artifact.ArtifactStoreError![]Blob,
    remove: *const fn (*anyopaque, artifact.Runtime, Digest, Io.Timestamp) artifact.ArtifactStoreError!bool,

    pub const Blob = filesystem.FileStore.SweepCandidate;

    /// Both sweep methods use the same physical store as publication.
    pub fn fileSystem(files: *filesystem.FileStore) Sweep {
        return .{ .context = files, .inventory = listFiles, .remove = removeFile };
    }

    fn listFiles(ctx: *anyopaque, runtime: artifact.Runtime, allocator: Allocator) artifact.ArtifactStoreError![]Blob {
        const files: *filesystem.FileStore = @ptrCast(@alignCast(ctx));
        return files.list(runtime, allocator);
    }

    fn removeFile(ctx: *anyopaque, runtime: artifact.Runtime, address: Digest, before: Io.Timestamp) artifact.ArtifactStoreError!bool {
        const files: *filesystem.FileStore = @ptrCast(@alignCast(ctx));
        return try files.deleteIfOlder(runtime, address, before) == .removed;
    }
};

pub const Store = struct {
    writer: *db.DurableWriter,
    runtime: artifact.Runtime,
    sweep: Sweep,
    clock: Clock = .real,
    policy: Policy = .{},
    page_size: f64 = default_page_size,
    observer: ?Observer = null,

    /// Invoked explicitly by an authorized caller. All durable roots must
    /// decode before inventory starts. Locks in the physical sweep recheck age
    /// and keep old blobs when a concurrent backup holds its lease.
    pub fn gc(store: Store, allocator: Allocator, options: Options) Error!OwnedReport {
        const page_size = try safeInteger(store.page_size, 1);
        const grace = try safeInteger(options.grace_ms orelse store.policy.grace_ms orelse default_grace_ms, 0);
        const started_at = try store.clock.now_ms(store.clock.context, store.runtime.io);
        const before = inclusiveFence(started_at, grace);

        var live: Live = .{};
        defer live.deinit(allocator);
        for (options.pins) |pin| try live.add(allocator, pin);
        if (store.policy.pins) |pins| {
            var arena: std.heap.ArenaAllocator = .init(allocator);
            defer arena.deinit();
            const values = pins.resolve(pins.context, arena.allocator(), store.runtime.io) catch |err|
                return store.fail(.{ .phase = .policy_pins, .cause = err });
            for (values) |pin| try live.add(allocator, pin);
        }
        scan.mark(allocator, store.writer, &live.addresses, .step_cache, page_size) catch |err|
            return store.fail(.{ .phase = .step_cache, .cause = err });
        scan.mark(allocator, store.writer, &live.addresses, .attempts, page_size) catch |err|
            return store.fail(.{ .phase = .attempts, .cause = err });

        const blobs = store.sweep.inventory(store.sweep.context, store.runtime, allocator) catch |err|
            return store.fail(.{ .phase = .inventory, .cause = err });
        defer allocator.free(blobs);
        var eligible: usize = 0;
        for (blobs) |blob| {
            if (!live.addresses.contains(blob.address) and blob.last_modified.nanoseconds <= before.nanoseconds) eligible += 1;
        }
        // Allocate the report before any irreversible remove call.
        const digests = try allocator.alloc(Digest, eligible);
        errdefer allocator.free(digests);
        var swept: usize = 0;
        var bytes: u128 = 0;
        var kept: usize = 0;
        for (blobs) |blob| {
            try store.runtime.io.checkCancel();
            if (live.addresses.contains(blob.address)) continue;
            if (blob.last_modified.nanoseconds > before.nanoseconds) {
                kept += 1;
                continue;
            }
            const removed = options.dry_run or (store.sweep.remove(store.sweep.context, store.runtime, blob.address, before) catch |err|
                return store.fail(.{ .phase = .remove, .cause = err, .digest = blob.address }));
            if (!removed) {
                kept += 1;
                continue;
            }
            digests[swept] = blob.address;
            swept += 1;
            bytes += blob.size_bytes;
        }
        return .{
            .allocator = allocator,
            .allocation = digests,
            .value = .{
                .scanned_blobs = blobs.len,
                .live_digests = live.addresses.count() + @as(usize, live.other_pins.count()),
                .swept_digests = digests[0..swept],
                .reclaimed_bytes = bytes,
                .kept_by_grace = kept,
                .dry_run = options.dry_run,
            },
        };
    }

    fn fail(store: Store, failure: Failure) Error {
        return switch (failure.cause) {
            error.OutOfMemory => error.OutOfMemory,
            error.Canceled => error.Canceled,
            else => {
                if (store.observer) |handle| handle.record(handle.context, failure);
                return switch (failure.phase) {
                    .policy_pins, .step_cache, .attempts => error.MarkFailed,
                    .inventory, .remove => error.SweepFailed,
                };
            },
        };
    }
};

const Live = struct {
    addresses: roots.Addresses = .empty,
    other_pins: std.StringHashMapUnmanaged(void) = .empty,

    fn add(live: *Live, allocator: Allocator, pin: []const u8) Allocator.Error!void {
        const address = Digest.parse(pin) catch {
            if (live.other_pins.contains(pin)) return;
            const owned = try allocator.dupe(u8, pin);
            errdefer allocator.free(owned);
            try live.other_pins.putNoClobber(allocator, owned, {});
            return;
        };
        try live.addresses.put(allocator, address, {});
    }

    fn deinit(live: *Live, allocator: Allocator) void {
        var pins = live.other_pins.keyIterator();
        while (pins.next()) |pin| allocator.free(pin.*);
        live.other_pins.deinit(allocator);
        live.addresses.deinit(allocator);
    }
};

fn safeInteger(value: f64, minimum: f64) error{InvalidOptions}!i64 {
    if (!std.math.isFinite(value) or value < minimum or value > max_safe_integer or @trunc(value) != value)
        return error.InvalidOptions;
    return @intFromFloat(value);
}

/// The pinned sweep admits millisecond mtimes through cutoff minus one.
/// Expand that inclusive integer fence to the last eligible nanosecond.
fn inclusiveFence(started_at_ms: i64, grace_ms: i64) Io.Timestamp {
    const cutoff: i96 = @as(i96, started_at_ms) - grace_ms;
    const n = if (cutoff > 0) cutoff * std.time.ns_per_ms - 1 else (cutoff - 1) * std.time.ns_per_ms;
    return .fromNanoseconds(n);
}
