//! Explicit collection over a project's control, execution, and artifact stores.
const std = @import("std");
const db = @import("database.zig");
const retention = @import("engine_store_upstream/retention.zig");
const artifacts = @import("engine_store_upstream/artifact_gc.zig");
const snapshots = @import("engine_store_upstream/execution_snapshot_roots.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const default_retention = "30d";
pub const usage_error_tag = "@smthrs/cli/UsageError";
pub const Error = Allocator.Error || Io.Cancelable || error{UsageError};
const RetentionReport = retention.Owned(retention.Report);

pub const Failure = struct {
    database: []const u8,
    cause: anyerror,

    pub fn reason(failure: Failure) []const u8 {
        return switch (failure.cause) {
            error.InvalidLiveExecutionSnapshotState => "Invalid live execution snapshot state",
            error.InvalidLiveExecutionSnapshotIdentity => "Invalid live execution snapshot identity",
            else => @errorName(failure.cause),
        };
    }
};

pub const Sweep = struct {
    arena: std.heap.ArenaAllocator,
    older_than: []const u8,
    dry_run: bool,
    retained: [2]RetentionReport = undefined,
    retained_count: usize = 0,
    failed: [2]Failure = undefined,
    failed_count: usize = 0,
    artifacts: ?artifacts.OwnedReport = null,

    pub fn reports(result: *const Sweep) []const RetentionReport {
        return result.retained[0..result.retained_count];
    }

    pub fn failures(result: *const Sweep) []const Failure {
        return result.failed[0..result.failed_count];
    }

    pub fn deinit(result: *Sweep) void {
        for (result.retained[0..result.retained_count]) |*report| report.deinit();
        if (result.artifacts) |*report| report.deinit();
        result.arena.deinit();
        result.* = undefined;
    }

    fn reject(result: *Sweep, database: []const u8, cause: anyerror) Io.Cancelable!void {
        if (cause == error.Canceled) return error.Canceled;
        result.failed[result.failed_count] = .{ .database = database, .cause = cause };
        result.failed_count += 1;
    }
};

pub const Location = struct {
    name: []const u8,
    state: union(enum) { ready: retention.Store, unavailable: anyerror },
};

pub const ArtifactPass = struct {
    name: []const u8,
    context: ?*anyopaque,
    collect: *const fn (?*anyopaque, Allocator, Io, []const []const u8, bool) anyerror!?artifacts.OwnedReport,
};

pub const Options = struct {
    older_than: []const u8 = default_retention,
    dry_run: bool = false,
    yes: bool = false,
    now_ms: ?i64 = null,
};

pub const Project = struct {
    name: []const u8,
    control: ?Location = null,
    engine: ?Location = null,
    artifacts: ?ArtifactPass = null,
    clock: artifacts.Clock = .real,

    pub fn sweep(project: Project, allocator: Allocator, io: Io, options: Options) Error!Sweep {
        const window = duration(options.older_than) orelse return error.UsageError;
        if (!options.dry_run and !options.yes) return error.UsageError;
        const now = options.now_ms orelse try project.clock.now_ms(project.clock.context, io);
        const cutoff = now -| window;

        var result: Sweep = .{ .arena = .init(allocator), .older_than = undefined, .dry_run = options.dry_run };
        errdefer result.deinit();
        const arena = result.arena.allocator();
        result.older_than = try arena.dupe(u8, options.older_than);
        const name = try arena.dupe(u8, project.name);
        const artifact_name = if (project.artifacts) |pass| try arena.dupe(u8, pass.name) else "";

        var locations: [2]Location = undefined;
        var writers: [2]*db.DurableWriter = undefined;
        var count: usize = 0;
        for ([_]?Location{ project.control, project.engine }) |maybe| {
            var location = maybe orelse continue;
            location.name = try arena.dupe(u8, location.name);
            switch (location.state) {
                .unavailable => |cause| try result.reject(location.name, cause),
                .ready => |store| {
                    var probe = store.collect(allocator, .{ .older_than_ms = cutoff, .dry_run = true, .database = location.name }) catch |cause| {
                        try result.reject(location.name, cause);
                        continue;
                    };
                    probe.deinit();
                    writers[count] = store.writer;
                    locations[count] = location;
                    count += 1;
                },
            }
        }
        if (result.failed_count != 0) return result;
        if (count == 0) return result;

        var roots = snapshots.live(allocator, writers[0..count]) catch |cause| {
            try result.reject(name, cause);
            return result;
        };
        defer roots.deinit();
        for (locations[0..count]) |location| {
            const report = location.state.ready.collect(allocator, .{
                .older_than_ms = cutoff,
                .dry_run = options.dry_run,
                .database = location.name,
                .pins = roots.run_ids,
            }) catch |cause| {
                try result.reject(location.name, cause);
                continue;
            };
            result.retained[result.retained_count] = report;
            result.retained_count += 1;
        }
        if (result.failed_count != 0 or project.engine == null) return result;
        if (project.artifacts) |pass| {
            result.artifacts = artifactPass(allocator, io, pass, writers[0..count], options.dry_run) catch |cause| {
                try result.reject(artifact_name, cause);
                return result;
            };
        }
        return result;
    }
};

fn artifactPass(allocator: Allocator, io: Io, pass: ArtifactPass, writers: []const *db.DurableWriter, dry_run: bool) !?artifacts.OwnedReport {
    var remaining = try snapshots.live(allocator, writers);
    defer remaining.deinit();
    return pass.collect(pass.context, allocator, io, remaining.digests, dry_run);
}

pub fn duration(spelling: []const u8) ?i64 {
    const view = std.unicode.Utf8View.init(spelling) catch return null;
    var cursor = view.iterator();
    var digits_start: usize = 0;
    while (true) {
        digits_start = cursor.i;
        if (!whitespace(cursor.nextCodepoint() orelse return null)) break;
    }
    var end = digits_start;
    while (end < spelling.len and std.ascii.isDigit(spelling[end])) : (end += 1) {}
    if (end == digits_start) return null;
    const count = std.fmt.parseInt(u53, spelling[digits_start..end], 10) catch return null;
    if (count == 0) return null;

    cursor.i = end;
    const scale: u53 = while (cursor.nextCodepoint()) |point| {
        if (whitespace(point)) continue;
        break switch (point) {
            's' => std.time.ms_per_s,
            'm' => std.time.ms_per_min,
            'h' => std.time.ms_per_hour,
            'd' => std.time.ms_per_day,
            'w' => 7 * std.time.ms_per_day,
            else => return null,
        };
    } else return null;
    while (cursor.nextCodepoint()) |point| if (!whitespace(point)) return null;
    return std.math.mul(u53, count, scale) catch null;
}

fn whitespace(point: u21) bool {
    return switch (point) {
        9...13, ' ', 0xa0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => true,
        else => false,
    };
}

test "project retention parses positive whole safe milliseconds from Smithers duration spellings" {
    const expect = std.testing.expectEqual;
    try expect(@as(?i64, 2_592_000_000), duration(default_retention));
    try expect(@as(?i64, 5_400_000), duration("\u{feff}090\u{a0}m\u{2029}"));
    try expect(@as(?i64, 9_007_199_254_740_000), duration("9007199254740s"));
    for ([_][]const u8{ "", "0s", "-1s", "12h20m", "1.5w", "30D", "12 0m", "9007199254741s", "\xffs" }) |invalid| {
        try expect(@as(?i64, null), duration(invalid));
    }
}
