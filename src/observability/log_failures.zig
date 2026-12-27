//! Counts log lines at warn or above by record, code and area, and keeps the latest of them.
//!
//! Nothing it keeps is what someone wrote. A record is a line's message only
//! when the program declares it, a code is an identifier or a number read from
//! a declared annotation or a cause's tag, and every value set is capped.
const std = @import("std");
const canonical = @import("../canonical.zig");
const common = @import("common.zig");
const metric = @import("metric.zig");
const record = @import("record.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;

pub const metric_name = "flows_observability_log_failures";
pub const metric_description = "Log lines at Warn or above, by record, code and area";
/// The annotations read for a line's code by default, first usable first.
pub const default_code_fields = [_][]const u8{ "errorCode", "code", "outcome", "error.type", "status" };
pub const maximum_codes = 200;
pub const maximum_areas = 50;
pub const default_keep = 50;
const maximum_identifier = 64;
const other = "other";
const none = "none";

pub const Options = struct {
    /// The messages kept as a line's record. Any other message counts as `other`.
    records: []const []const u8 = &.{},
    /// Name only annotations whose values come from a fixed set: each value
    /// read becomes a metric label.
    codes: []const []const u8 = &default_code_fields,
    /// The annotation naming a line's area.
    area: []const u8 = "feature",
    /// How many of the latest lines `recent` returns.
    keep: usize = default_keep,
    minimum: record.Minimum = .{ .level = .info },
    /// The program's other loggers. Each receives every line, at any level.
    loggers: []const record.LogTarget = &.{},
};

pub const Level = enum { warn, @"error", fatal };

pub const Entry = struct {
    at_ms: i64,
    level: Level,
    record: []const u8,
    code: []const u8,
    area: []const u8,
    span: ?record.SpanIdentity = null,
};

pub const LogFailures = struct {
    allocator: Allocator,
    io: std.Io,
    clock: common.Clock,
    arena: std.heap.ArenaAllocator,
    options: Options,
    mutex: std.Io.Mutex = .init,
    codes: Bounded = .{ .limit = maximum_codes },
    areas: Bounded = .{ .limit = maximum_areas },
    counts: metric.Labelled(&.{ "level", "record", "code", "area" }) = .{},
    entries: std.ArrayList(Entry) = .empty,
    /// Index of the oldest entry once `keep` lines are held.
    oldest: usize = 0,

    /// Copies the options. The loggers they name must outlive this value.
    pub fn init(allocator: Allocator, io: std.Io, clock: common.Clock, options: Options) Allocator.Error!LogFailures {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const scratch = arena.allocator();
        var owned = options;
        owned.records = try copyNames(scratch, options.records);
        owned.codes = try copyNames(scratch, options.codes);
        owned.area = try scratch.dupe(u8, options.area);
        owned.loggers = try scratch.dupe(record.LogTarget, options.loggers);
        return .{ .allocator = allocator, .io = io, .clock = clock, .arena = arena, .options = owned };
    }

    /// Call after every caller of `log` has returned.
    pub fn deinit(failures: *LogFailures) void {
        failures.entries.deinit(failures.allocator);
        failures.counts.deinit(failures.allocator);
        failures.arena.deinit();
        failures.* = undefined;
    }

    /// Counts the line, then hands it to every other logger even when one of
    /// them, or the count, fails. Returns whether the line was counted.
    pub fn log(failures: *LogFailures, event: record.Log) anyerror!bool {
        const counted = failures.count(event);
        var refused: ?anyerror = null;
        for (failures.options.loggers) |logger| {
            _ = logger.log(logger.context, event) catch |err| {
                // A cancellation is delivered once, so it outranks another failure.
                if (refused == null or err == error.Canceled) refused = err;
            };
        }
        if (refused) |err| return err;
        return counted;
    }

    /// The latest counted lines, oldest first. The caller owns the slice; its
    /// text belongs to this value.
    pub fn recent(failures: *LogFailures, allocator: Allocator) Allocator.Error![]Entry {
        failures.mutex.lockUncancelable(failures.io);
        defer failures.mutex.unlock(failures.io);
        const held = failures.entries.items;
        const output = try allocator.alloc(Entry, held.len);
        const newer = held.len - failures.oldest;
        @memcpy(output[0..newer], held[failures.oldest..]);
        @memcpy(output[newer..], held[0..failures.oldest]);
        return output;
    }

    /// One counter point per series for a metric snapshot. The arena owns it.
    pub fn points(failures: *LogFailures, arena: Allocator) Allocator.Error![]const metric.Point {
        failures.mutex.lockUncancelable(failures.io);
        defer failures.mutex.unlock(failures.io);
        return failures.counts.points(arena, metric_name, metric_description);
    }

    fn count(failures: *LogFailures, event: record.Log) Allocator.Error!bool {
        const level: Level = switch (event.level) {
            .warn => .warn,
            .err => .@"error",
            .fatal => .fatal,
            .trace, .debug, .info => return false,
        };
        const options = &failures.options;
        if (!options.minimum.admits(event.level)) return false;
        var number: NumberText = undefined;
        const found = codeOf(options.codes, event, &number);
        const place = areaOf(options.area, event.annotations);
        const name = recordOf(options.records, event);

        failures.mutex.lockUncancelable(failures.io);
        defer failures.mutex.unlock(failures.io);
        // Reserve first so a failed allocation never counts a line it did not keep.
        const grows = failures.entries.items.len < options.keep;
        if (grows) try failures.entries.ensureUnusedCapacity(failures.allocator, 1);
        const arena = failures.arena.allocator();
        const code = if (found) |text| try failures.codes.admit(arena, text) else none;
        const area = if (place) |text| try failures.areas.admit(arena, text) else none;
        try failures.counts.add(failures.allocator, .{ @tagName(level), name, code, area }, 1);
        if (options.keep == 0) return true;
        const entry: Entry = .{
            .at_ms = failures.clock.nowMillis(failures.io),
            .level = level,
            .record = name,
            .code = code,
            .area = area,
            .span = event.span,
        };
        if (grows) {
            failures.entries.appendAssumeCapacity(entry);
        } else {
            failures.entries.items[failures.oldest] = entry;
            failures.oldest = (failures.oldest + 1) % options.keep;
        }
        return true;
    }
};

/// Keeps at most `limit` distinct values. Any later value reads `other`.
const Bounded = struct {
    seen: std.array_hash_map.String(void) = .empty,
    limit: usize,

    fn admit(set: *Bounded, arena: Allocator, value: []const u8) Allocator.Error![]const u8 {
        if (set.seen.getKey(value)) |known| return known;
        if (set.seen.count() >= set.limit) return other;
        try set.seen.ensureUnusedCapacity(arena, 1);
        const owned = try arena.dupe(u8, value);
        set.seen.putAssumeCapacityNoClobber(owned, {});
        return owned;
    }
};

const NumberText = [32]u8;

fn copyNames(arena: Allocator, names: []const []const u8) Allocator.Error![]const []const u8 {
    const output = try arena.alloc([]const u8, names.len);
    for (names, output) |name, *copy| copy.* = try arena.dupe(u8, name);
    return output;
}

/// The first log argument names the record. Causes are not arguments.
fn recordOf(records: []const []const u8, event: record.Log) []const u8 {
    const first = if (event.message_parts) |parts| (if (parts.len == 0) return other else parts[0]) else event.message;
    if (first != .string) return other;
    for (records) |name| if (std.mem.eql(u8, name, first.string)) return name;
    return other;
}

fn areaOf(field: []const u8, annotations: std.json.ObjectMap) ?[]const u8 {
    const value = annotations.get(field) orelse return null;
    return if (value == .string and isIdentifier(value.string)) value.string else null;
}

fn codeOf(fields: []const []const u8, event: record.Log, number: *NumberText) ?[]const u8 {
    for (fields) |field| {
        if (event.annotations.get(field)) |value| if (codeText(value, number)) |code| return code;
    }
    for (event.cause) |reason| {
        const value = switch (reason) {
            .fail, .die => |detail| detail,
            .interrupt => continue,
        };
        if (value != .object) continue;
        for ([_][]const u8{ "code", "_tag", "name" }) |field| {
            const detail = value.object.get(field) orelse continue;
            // A plain Error's name says nothing about what failed.
            if (detail == .string and std.mem.eql(u8, field, "name") and std.mem.eql(u8, detail.string, "Error")) continue;
            if (codeText(detail, number)) |code| return code;
        }
    }
    return null;
}

/// An identifier as written, or a finite number as JavaScript prints it.
fn codeText(value: Json, buffer: *NumberText) ?[]const u8 {
    const number: f64 = switch (value) {
        .string => |text| return if (isIdentifier(text)) text else null,
        .integer => |integer| @floatFromInt(integer),
        .float => |float| float,
        .number_string => |text| std.fmt.parseFloat(f64, text) catch return null,
        .null, .bool, .array, .object => return null,
    };
    var writer: std.Io.Writer = .fixed(buffer);
    canonical.writeNumber(&writer, number) catch return null;
    return writer.buffered();
}

fn isIdentifier(text: []const u8) bool {
    if (text.len == 0 or text.len > maximum_identifier) return false;
    for (text) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and std.mem.findScalar(u8, "_.:/@-", byte) == null) return false;
    }
    return true;
}

test {
    _ = @import("log_failures_conformance.zig");
}
