//! Bounded, transaction-scoped cache decisions and their pinned journal slots.
const std = @import("std");
const canonical = @import("../canonical.zig");
const db = @import("../database.zig");
const journal = @import("../journal/model.zig");
const native_journal = @import("../journal_upstream_store.zig");
const cache = @import("../step_cache/model.zig");
const fold = @import("step_cache_fold.zig");
const publisher = @import("step_cache_publish.zig");
const slots = @import("step_cache_publish_sql.zig");
const provenance = @import("provenance.zig");

const Allocator = std.mem.Allocator;
const JSON = std.json.Value;
const Tx = db.Transaction;
const Error = native_journal.TransactionError;

pub const Verdict = enum { admitted, expired };
pub const Age = union(enum) { absent, verdict: Verdict, incompatible };

pub const History = struct {
    store: native_journal.Store,
    services: native_journal.AppendServices,
    max_events: usize = 16_384,
    max_bytes: usize = 64 * 1024 * 1024,

    /// A no-TTL lookup checks any prior decision for the key, including an
    /// evicted head. A TTL lookup checks identity and verdict for its exact row.
    pub fn age(
        history: History,
        tx: *Tx,
        allocator: Allocator,
        scope: publisher.Scope,
        key: []const u8,
        ref: ?cache.RecordedRef,
        ttl: ?u53,
    ) Error!Age {
        if (ttl != null and ref == null) return .absent;
        const prefix = try std.fmt.allocPrint(allocator, "cache:{s}:ttl:", .{key});
        defer allocator.free(prefix);
        const source = if (ref) |value| try sourceId(allocator, value, "ttl") else null;
        defer if (source) |value| allocator.free(value);
        const lineage = try provenance.journalLineage(allocator, scope.execution);
        defer allocator.free(lineage);
        var remaining = history.max_events;
        var bytes = history.max_bytes;
        var reader = history.store;
        var after: ?u64 = null;
        var known: ?Verdict = null;
        while (remaining != 0) {
            if (bytes == 0) return error.ReadFailed;
            reader.max_page_bytes = @min(history.store.max_page_bytes, bytes);
            var page = try reader.entriesInTransaction(tx, allocator, .{
                .run_id = scope.execution,
                .after = after,
                .limit = @min(128, remaining),
            }, null);
            defer page.deinit();
            for (page.entries) |entry| {
                const width = entry.payload_json.len +| entry.meta_json.len +| entry.source_id.len +| entry.event_type.len +| entry.event_id.len +| entry.run_id.len;
                if (width > bytes) return error.ReadFailed;
                bytes -= width;
                const producer_match = std.mem.startsWith(u8, entry.source_id, prefix);
                var payload = try parse(allocator, entry.payload_json, history.store.max_entry_bytes);
                defer payload.deinit();
                const fields = if (payload.value == .object) payload.value.object else null;
                if (ttl == null) {
                    if (producer_match or if (fields) |object| stringIs(object.get("action"), "ttl") and stringIs(object.get("keyDigest"), key) else false) {
                        return .incompatible;
                    }
                    continue;
                }
                const coordinate = ref orelse return error.InvalidEvent;
                const exact_source = equal(entry.source_id, source orelse return error.InvalidEvent);
                const names_row = if (fields) |object| stringIs(object.get("action"), "ttl") and names(object, coordinate) else false;
                if (!exact_source and !names_row) continue;
                if (!exact_source or entry.source_seq != 0 or !equal(entry.event_type, fold.event_type) or !names_row) return .incompatible;
                const object = fields orelse return .incompatible;
                if (object.count() != 6 or integer(object.get("ttlMs")) != ttl) return .incompatible;
                var meta = try parse(allocator, entry.meta_json, history.store.max_entry_bytes);
                defer meta.deinit();
                // The direct lineage is authoritative. Imported ancestry
                // needs a separate retained-prefix proof before acceptance.
                if (meta.value != .object or meta.value.object.count() != 1 or
                    !stringIs(meta.value.object.get("lineageId"), lineage)) return .incompatible;
                const text = stringValue(object.get("verdict")) orelse return .incompatible;
                const verdict = std.meta.stringToEnum(Verdict, text) orelse return .incompatible;
                if (known != null) return .incompatible;
                known = verdict;
            }
            if (!page.has_more) return if (known) |value| .{ .verdict = value } else .absent;
            if (page.entries.len == 0) return error.ReadFailed;
            const last = page.entries[page.entries.len - 1].seq;
            if (last <= (after orelse 0) and after != null) return error.ReadFailed;
            after = last;
            remaining -= page.entries.len;
        }
        return error.ReadFailed;
    }

    pub fn recordAge(history: History, tx: *Tx, scratch: Allocator, scope: publisher.Scope, ref: cache.RecordedRef, ttl: u53, verdict: Verdict) Error!void {
        var payload = try reference(scratch, ref);
        try payload.object.put(scratch, "action", string("ttl"));
        try payload.object.put(scratch, "ttlMs", .{ .integer = ttl });
        try payload.object.put(scratch, "verdict", string(@tagName(verdict)));
        try history.emit(tx, scratch, scope, ref, "ttl", payload, false);
    }

    pub fn failure(history: History, tx: *Tx, scratch: Allocator, scope: publisher.Scope, ref: cache.RecordedRef, reason: []const u8) Error!void {
        var payload = try reference(scratch, ref);
        try payload.object.put(scratch, "action", string("replay_failed"));
        try payload.object.put(scratch, "reason", string(reason));
        try history.emit(tx, scratch, scope, ref, "replay_failed", payload, true);
    }

    pub fn hit(history: History, tx: *Tx, scratch: Allocator, scope: publisher.Scope, ref: cache.RecordedRef) Error!void {
        // Pinned hits lack an action member in the payload.
        try history.emit(tx, scratch, scope, ref, "hit", try reference(scratch, ref), false);
    }

    pub const Corruption = struct {
        path: []const u8,
        recorded_digest: [64]u8,
        measured_digest: union(enum) { sha256: [64]u8, invalid_base64 },
    };

    pub fn corruption(history: History, tx: *Tx, scratch: Allocator, scope: publisher.Scope, ref: cache.RecordedRef, bad: Corruption, strict: bool) Error!void {
        const measured: []const u8 = switch (bad.measured_digest) {
            .sha256 => |*digest| digest,
            .invalid_base64 => "invalid_base64",
        };
        const source = try std.fmt.allocPrint(scratch, "flows/engine-store/inconsistency:corruption:{s}:{s}:{s}:{s}:{s}:{d}", .{
            ref.key_digest, bad.path, &bad.recorded_digest, measured, ref.recorded_by.run_id, ref.recorded_by.event_seq,
        });
        var payload = try reference(scratch, ref);
        try payload.object.put(scratch, "verdict", string(if (strict) "fail" else "tolerate"));
        try payload.object.put(scratch, "path", string(bad.path));
        try payload.object.put(scratch, "recordedDigest", string(&bad.recorded_digest));
        try payload.object.put(scratch, "measuredDigest", string(measured));
        _ = try history.store.appendInTransaction(tx, scratch, .{
            .run_id = scope.execution,
            .source_id = source,
            .source_seq = 0,
            .event_type = "flows.engine.cache-corruption",
            .payload = payload,
            .meta = try lineageMeta(scratch, scope.execution),
        }, .{ .owned = scope.owner }, history.services);
    }

    fn emit(history: History, tx: *Tx, scratch: Allocator, scope: publisher.Scope, ref: cache.RecordedRef, action: []const u8, payload: JSON, converging: bool) Error!void {
        const source = try sourceId(scratch, ref, action);
        _ = history.store.appendInTransaction(tx, scratch, .{
            .run_id = scope.execution,
            .source_id = source,
            .source_seq = 0,
            .event_type = fold.event_type,
            .payload = payload,
            .meta = try lineageMeta(scratch, scope.execution),
        }, .{ .owned = scope.owner }, history.services) catch |err| {
            if (err != error.IdempotencyConflict or !converging) return err;
            if (try slots.sameSlot(tx, scratch, scope.execution, source, fold.event_type, action, ref, history.store.max_entry_bytes) == null) return err;
            return;
        };
    }
};

pub fn recordingMatches(allocator: Allocator, payload: []const u8, key: []const u8) Error!bool {
    var document = try parse(allocator, payload, 8 * 1024);
    defer document.deinit();
    if (document.value != .object) return false;
    const fields = document.value.object;
    return fields.count() == 2 and stringIs(fields.get("action"), "recorded") and stringIs(fields.get("keyDigest"), key);
}

fn names(fields: std.json.ObjectMap, ref: cache.RecordedRef) bool {
    return stringIs(fields.get("keyDigest"), ref.key_digest) and
        stringIs(fields.get("recordedRunId"), ref.recorded_by.run_id) and integer(fields.get("recordedEventSeq")) == (std.math.cast(u53, ref.recorded_by.event_seq) orelse return false);
}

fn sourceId(allocator: Allocator, ref: cache.RecordedRef, name: []const u8) Allocator.Error![]u8 {
    return std.fmt.allocPrint(allocator, "cache:{s}:{s}:{s}:{d}", .{ ref.key_digest, name, ref.recorded_by.run_id, ref.recorded_by.event_seq });
}

fn reference(allocator: Allocator, ref: cache.RecordedRef) Allocator.Error!JSON {
    return provenance.object(allocator, &.{
        .{ "keyDigest", string(ref.key_digest) },
        .{ "recordedRunId", string(ref.recorded_by.run_id) },
        .{ "recordedEventSeq", .{ .integer = @intCast(ref.recorded_by.event_seq) } },
    });
}

fn lineageMeta(allocator: Allocator, run: []const u8) Allocator.Error!JSON {
    return provenance.object(allocator, &.{.{ "lineageId", string(try provenance.journalLineage(allocator, run)) }});
}

fn parse(allocator: Allocator, bytes: []const u8, max_bytes: usize) Error!std.json.Parsed(JSON) {
    return canonical.parseLegacyDocument(allocator, bytes, .{ .max_bytes = max_bytes }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.DecodeFailed,
    };
}

fn integer(value: ?JSON) ?u53 {
    const present = value orelse return null;
    return switch (present) {
        .integer => std.math.cast(u53, present.integer),
        .float => |float| if (std.math.isFinite(float) and float >= 0 and float <= @as(f64, @floatFromInt(std.math.maxInt(u53))) and @trunc(float) == float) @intFromFloat(float) else null,
        .number_string => |text| integer(.{ .float = std.fmt.parseFloat(f64, text) catch return null }),
        else => null,
    };
}

fn stringIs(value: ?JSON, expected: []const u8) bool {
    return equal(stringValue(value) orelse return false, expected);
}

fn stringValue(value: ?JSON) ?[]const u8 {
    const present = value orelse return null;
    return if (present == .string) present.string else null;
}

fn string(value: []const u8) JSON {
    return .{ .string = value };
}

fn equal(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
