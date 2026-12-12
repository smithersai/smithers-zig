//! Versioned baseline records, canonical encoding, and legacy ownership inference.
const std = @import("std");
const common = @import("common.zig");
const model = @import("model.zig");
const Allocator = common.Allocator;
const Json = common.Json;

pub const version = 1;
pub const max_length = 16 * 1024 * 1024;
pub const Record = struct {
    suite: []const u8,
    case_name: []const u8,
    scorer: []const u8,
    scorer_name: ?[]const u8 = null,
    step_key: []const u8,
    score: f64,
};

pub const Baseline = struct { version: u8 = 1, suite: []const u8, records: []const Record };
pub const WriteError = Allocator.Error || error{InvalidBaseline};

pub fn Module(comptime canonical: type) type {
    return struct {
        pub fn load(allocator: Allocator, bytes: []const u8) Allocator.Error!common.Owned(Baseline) {
            var owned = try common.Owned(Baseline).init(allocator);
            errdefer owned.deinit();
            owned.result = try parse(owned.arena.allocator(), bytes);
            return owned;
        }

        pub fn make(allocator: Allocator, value: Baseline) Allocator.Error!common.Owned(Baseline) {
            var owned = try common.Owned(Baseline).init(allocator);
            errdefer owned.deinit();
            const arena = owned.arena.allocator();
            const data = try copy(arena, value);
            owned.result = if (data == .ok) try validateSize(arena, data.ok) else data;
            return owned;
        }

        pub fn fromRun(allocator: Allocator, run: model.RunResult) Allocator.Error!common.Owned(Baseline) {
            var records: std.ArrayList(Record) = .empty;
            defer records.deinit(allocator);
            for (run.observations) |observation| {
                const score = observation.value() orelse continue;
                try records.append(allocator, .{
                    .suite = run.suite,
                    .case_name = observation.case_name,
                    .scorer = observation.scorer,
                    .scorer_name = observation.scorer_name,
                    .step_key = observation.step_key,
                    .score = score,
                });
            }
            return make(allocator, .{ .suite = run.suite, .records = records.items });
        }

        /// The caller owns the canonical newline-terminated artifact.
        pub fn write(allocator: Allocator, baseline: Baseline) WriteError![]u8 {
            if (baseline.version != version or !common.validIdentity(baseline.suite)) return error.InvalidBaseline;
            for (baseline.records) |record| if (!validRecord(record)) return error.InvalidBaseline;
            var scratch = std.heap.ArenaAllocator.init(allocator);
            defer scratch.deinit();
            const arena = scratch.allocator();
            const order = try arena.alloc(Ranked, baseline.records.len);
            for (baseline.records, order) |record, *item| {
                const parts = [_][]const u8{ record.suite, record.case_name, record.scorer, record.step_key };
                item.* = .{
                    .key = try common.tupleKey(arena, &parts),
                    .value = record,
                };
            }
            std.mem.sort(Ranked, order, {}, less);
            var array = try std.json.Array.initCapacity(arena, order.len);
            for (order) |item| {
                array.appendAssumeCapacity(try recordJson(arena, item.value));
            }
            var object: std.json.ObjectMap = .empty;
            try object.put(arena, "version", .{ .integer = version });
            try object.put(arena, "suite", .{ .string = baseline.suite });
            try object.put(arena, "records", .{ .array = array });
            var out: std.Io.Writer.Allocating = .init(allocator);
            defer out.deinit();
            canonical.write(arena, &out.writer, .{ .object = object }) catch |err| switch (err) {
                error.OutOfMemory, error.WriteFailed => return error.OutOfMemory,
                else => return error.InvalidBaseline,
            };
            out.writer.writeByte('\n') catch return error.OutOfMemory;
            const len = common.utf16Len(out.written()) orelse return error.InvalidBaseline;
            if (len > max_length) return error.InvalidBaseline;
            return out.toOwnedSlice();
        }

        fn parse(arena: Allocator, bytes: []const u8) Allocator.Error!common.Result(Baseline) {
            const units = common.utf16Len(bytes) orelse return refuse("Baseline is not valid UTF-8", "text");
            if (units > max_length) return refuse("Baseline text exceeds the length limit", "text");
            const raw = std.json.parseFromSliceLeaky(Json, arena, bytes, .{
                .allocate = .alloc_always,
                .duplicate_field_behavior = .use_last,
            }) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return refuse("Baseline is not valid JSON", null),
            };
            if (raw != .object) return refuse("Baseline must be an object", null);
            const artifact_version = common.score(raw.object.get("version") orelse .null);
            if (artifact_version != 1) return refuse("Baseline version must be 1", "version");
            const owner = if (raw.object.get("suite")) |value| blk: {
                const text = common.string(value) orelse {
                    return refuse("Baseline field 'suite' must be a string", "suite");
                };
                if (!common.validIdentity(text)) return refuse("Baseline suite contains a control character", "suite");
                break :blk text;
            } else null;
            const records = raw.object.get("records") orelse {
                return refuse("Baseline records must be an array", "records");
            };
            if (records != .array) return refuse("Baseline records must be an array", "records");
            const values = try arena.alloc(Record, records.array.items.len);
            for (records.array.items, values, 0..) |record, *value, index| {
                const result = try decodeRecord(arena, record, index);
                if (result == .refused) return .{ .refused = result.refused };
                value.* = result.ok;
            }
            const suite = owner orelse blk: {
                if (values.len == 0) {
                    return refuse("Cannot infer baseline suite: legacy artifact has no records", "suite");
                }
                for (values[1..]) |value| {
                    if (!std.mem.eql(u8, value.suite, values[0].suite)) {
                        return refuse("Cannot infer baseline suite: legacy records name multiple suites", "suite");
                    }
                }
                break :blk values[0].suite;
            };
            return validateSize(arena, .{ .suite = suite, .records = values });
        }

        fn validateSize(arena: Allocator, value: Baseline) Allocator.Error!common.Result(Baseline) {
            const bytes = write(arena, value) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidBaseline => return refuse("Baseline exceeds the canonical output limit", "records"),
            };
            arena.free(bytes);
            return .{ .ok = value };
        }
    };
}

fn copy(arena: Allocator, value: Baseline) Allocator.Error!common.Result(Baseline) {
    if (value.version != version) return refuse("Baseline version must be 1", "version");
    if (!common.validIdentity(value.suite)) return refuse("Baseline suite contains a control character", "suite");
    const records = try arena.alloc(Record, value.records.len);
    for (value.records, records, 0..) |entry, *record, index| {
        const fields = [_][]const u8{ entry.suite, entry.case_name, entry.scorer, entry.step_key };
        const names = [_][]const u8{ "suite", "case", "scorer", "stepKey" };
        for (fields, names) |field, label| {
            if (!common.validIdentity(field)) return .{ .refused = try fieldError(arena, index, label) };
        }
        if (!common.validScore(entry.score)) return .{ .refused = try scoreError(arena, index) };
        if (entry.scorer_name) |name| {
            if (!common.validIdentity(name)) return .{ .refused = try fieldError(arena, index, "scorerName") };
        }
        record.* = .{
            .suite = try arena.dupe(u8, entry.suite),
            .case_name = try arena.dupe(u8, entry.case_name),
            .scorer = try arena.dupe(u8, entry.scorer),
            .scorer_name = if (entry.scorer_name) |name| try arena.dupe(u8, name) else null,
            .step_key = try arena.dupe(u8, entry.step_key),
            .score = if (entry.score == 0) 0 else entry.score,
        };
    }
    return .{ .ok = .{ .suite = try arena.dupe(u8, value.suite), .records = records } };
}

fn decodeRecord(arena: Allocator, value: Json, index: usize) Allocator.Error!common.Result(Record) {
    if (value != .object) {
        const path = try std.fmt.allocPrint(arena, "records[{d}]", .{index});
        return .{ .refused = common.errorAt(.invalid_baseline, "Baseline record must be an object", path) };
    }
    var values: [4][]const u8 = undefined;
    for ([_][]const u8{ "suite", "case", "scorer", "stepKey" }, &values) |field, *out| {
        const text = common.string(value.object.get(field) orelse .null) orelse {
            return .{ .refused = try fieldError(arena, index, field) };
        };
        if (!common.validIdentity(text)) return .{ .refused = try fieldError(arena, index, field) };
        out.* = text;
    }
    const score = common.score(value.object.get("score") orelse .null) orelse {
        return .{ .refused = try scoreError(arena, index) };
    };
    const name = if (value.object.get("scorerName")) |raw| blk: {
        const text = common.string(raw) orelse return .{ .refused = try fieldError(arena, index, "scorerName") };
        if (!common.validIdentity(text)) return .{ .refused = try fieldError(arena, index, "scorerName") };
        break :blk text;
    } else null;
    return .{ .ok = .{
        .suite = values[0],
        .case_name = values[1],
        .scorer = values[2],
        .step_key = values[3],
        .scorer_name = name,
        .score = if (score == 0) 0 else score,
    } };
}

fn fieldError(arena: Allocator, index: usize, key: []const u8) Allocator.Error!common.EvalError {
    const path = try std.fmt.allocPrint(arena, "records[{d}].{s}", .{ index, key });
    const template = "Baseline record '{s}' must be text without control characters";
    const message = try std.fmt.allocPrint(arena, template, .{key});
    return common.errorAt(.invalid_baseline, message, path);
}

fn scoreError(arena: Allocator, index: usize) Allocator.Error!common.EvalError {
    const path = try std.fmt.allocPrint(arena, "records[{d}].score", .{index});
    return common.errorAt(.invalid_baseline, "Baseline score must be a finite number in [0, 1]", path);
}

fn refuse(message: []const u8, path: ?[]const u8) common.Result(Baseline) {
    return .{ .refused = common.errorAt(.invalid_baseline, message, path) };
}

fn validRecord(record: Record) bool {
    if (!common.validScore(record.score) or !common.validIdentity(record.suite)) return false;
    if (!common.validIdentity(record.case_name) or !common.validIdentity(record.scorer) or
        !common.validIdentity(record.step_key)) return false;
    if (record.scorer_name) |name| return common.validIdentity(name);
    return true;
}

pub fn recordJson(arena: Allocator, record: Record) Allocator.Error!Json {
    var object: std.json.ObjectMap = .empty;
    try object.ensureTotalCapacity(arena, 6);
    object.putAssumeCapacity("suite", .{ .string = record.suite });
    object.putAssumeCapacity("case", .{ .string = record.case_name });
    object.putAssumeCapacity("scorer", .{ .string = record.scorer });
    if (record.scorer_name) |name| object.putAssumeCapacity("scorerName", .{ .string = name });
    object.putAssumeCapacity("stepKey", .{ .string = record.step_key });
    object.putAssumeCapacity("score", .{ .float = record.score });
    return .{ .object = object };
}

const Ranked = struct { key: []const u8, value: Record };

fn less(_: void, left: Ranked, right: Ranked) bool {
    switch (common.compareText(left.key, right.key)) {
        .lt => return true,
        .gt => return false,
        .eq => {},
    }
    if (left.value.score != right.value.score) return left.value.score < right.value.score;
    return switch (common.compareText(left.value.scorer_name orelse "", right.value.scorer_name orelse "")) {
        .lt => true,
        .gt => false,
        .eq => left.value.scorer_name == null and right.value.scorer_name != null,
    };
}
