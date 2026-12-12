//! Owned fixed suite and JSON Lines fixture admission.
const std = @import("std");
const common = @import("common.zig");
const model = @import("model.zig");
const clone = @import("../json_clone.zig");
const durable = @import("durable_data.zig");
const Allocator = common.Allocator;
const Json = common.Json;

pub const limits = struct {
    pub const concurrency = 1024;
    pub const cases = 10_000;
    pub const fixture_length = 8 * 1024 * 1024;
    pub const trials = 1000;
};

pub fn Module(comptime scorers: type) type {
    return struct {
        pub const encodeData = durable.encode;
        pub const decodeData = durable.decode;

        pub const Binding = struct {
            scorer: scorers.Scorer,
            applies_to: model.Target,
            sampling: scorers.Sampling = .all,
            ground_truth: ?Json = null,
            context: ?Json = null,

            pub fn expected(binding: Binding, case_: model.Case) ?Json {
                return case_.expected orelse binding.ground_truth;
            }
        };

        pub const Options = struct {
            name: []const u8,
            cases: []const model.Case,
            bindings: []const Binding = &.{},
            concurrency: usize,
            trials: usize = 1,
        };

        pub const JsonLinesOptions = struct {
            name: []const u8,
            bindings: []const Binding = &.{},
            concurrency: usize,
            trials: usize = 1,
        };

        pub const Suite = struct {
            name: []const u8,
            cases: []const model.Case,
            bindings: []const Binding,
            concurrency: usize,
            trials: usize,
        };

        pub fn make(allocator: Allocator, options: Options) Allocator.Error!common.Owned(Suite) {
            var owned = try common.Owned(Suite).init(allocator);
            errdefer owned.deinit();
            owned.result = try makeIn(owned.arena.allocator(), allocator, options);
            return owned;
        }

        pub fn fromJsonLines(
            allocator: Allocator,
            text: []const u8,
            options: JsonLinesOptions,
        ) Allocator.Error!common.Owned(Suite) {
            var owned = try common.Owned(Suite).init(allocator);
            errdefer owned.deinit();
            owned.result = try decodeLines(owned.arena.allocator(), allocator, text, options);
            return owned;
        }

        fn decodeLines(
            arena: Allocator,
            scratch: Allocator,
            body: []const u8,
            options: JsonLinesOptions,
        ) Allocator.Error!common.Result(Suite) {
            const len = common.utf16Len(body) orelse return invalid("JSON Lines fixture must contain UTF-8", "text");
            if (len > limits.fixture_length) return invalid("JSON Lines fixture exceeds the length limit", "text");
            var parse_arena = std.heap.ArenaAllocator.init(scratch);
            defer parse_arena.deinit();
            const parser = parse_arena.allocator();
            var cases: std.ArrayList(model.Case) = .empty;
            const text = if (std.mem.startsWith(u8, body, "\xef\xbb\xbf")) body[3..] else body;
            var lines = std.mem.splitScalar(u8, text, '\n');
            var line_no: usize = 0;
            while (lines.next()) |line| {
                line_no += 1;
                const trimmed = common.trim(line) orelse {
                    return invalid("JSON Lines fixture must contain UTF-8", "text");
                };
                if (trimmed.len == 0) continue;
                if (cases.items.len == limits.cases) return invalid("Suite must contain at most 10000 cases", "cases");
                const raw = std.json.parseFromSliceLeaky(Json, parser, trimmed, .{
                    .duplicate_field_behavior = .use_last,
                }) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return fixtureError(arena, "Invalid JSON", line_no),
                };
                const name = common.string(common.lookup(raw, "name") orelse .null) orelse {
                    return fixtureError(arena, "Invalid suite case", line_no);
                };
                const input = common.lookup(raw, "input") orelse {
                    return fixtureError(arena, "Invalid suite case", line_no);
                };
                try cases.append(parser, .{ .name = name, .input = input, .expected = common.lookup(raw, "expected") });
            }
            return makeIn(arena, scratch, .{
                .name = options.name,
                .cases = cases.items,
                .bindings = options.bindings,
                .concurrency = options.concurrency,
                .trials = options.trials,
            });
        }

        fn fixtureError(arena: Allocator, prefix: []const u8, at: usize) Allocator.Error!common.Result(Suite) {
            return invalid(
                try std.fmt.allocPrint(arena, "{s} on line {d}", .{ prefix, at }),
                try std.fmt.allocPrint(arena, "line[{d}]", .{at}),
            );
        }

        fn makeIn(arena: Allocator, scratch: Allocator, options: Options) Allocator.Error!common.Result(Suite) {
            if (try validate(arena, scratch, options)) |failure| return .{ .refused = failure };
            const cases = try arena.alloc(model.Case, options.cases.len);
            for (options.cases, cases, 0..) |entry, *out, index| {
                const input = clone.copy(arena, scratch, entry.input) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.InvalidData => return cloneError(arena, "cases", index, "input"),
                };
                const expected = copyOptional(arena, scratch, entry.expected) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.InvalidData => return cloneError(arena, "cases", index, "expected"),
                };
                out.* = .{ .name = try arena.dupe(u8, entry.name), .input = input, .expected = expected };
            }
            const bindings = try arena.alloc(Binding, options.bindings.len);
            for (options.bindings, bindings, 0..) |binding, *out, index| {
                const truth = copyOptional(arena, scratch, binding.ground_truth) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.InvalidData => return cloneError(arena, "bindings", index, "groundTruth"),
                };
                const context = copyOptional(arena, scratch, binding.context) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.InvalidData => return cloneError(arena, "bindings", index, "context"),
                };
                out.* = binding;
                out.context = context;
                out.ground_truth = truth;
                if (binding.sampling == .ratio) {
                    out.sampling.ratio.seed = try arena.dupe(u8, binding.sampling.ratio.seed);
                }
            }
            return .{ .ok = .{
                .name = try arena.dupe(u8, options.name),
                .cases = cases,
                .bindings = bindings,
                .concurrency = options.concurrency,
                .trials = options.trials,
            } };
        }

        fn validate(arena: Allocator, scratch: Allocator, options: Options) Allocator.Error!?common.EvalError {
            if (try nameError(arena, options.name, "Suite name", "name")) |failure| return failure;
            if (options.trials < 1 or options.trials > limits.trials) {
                return common.errorAt(.invalid_suite, "Suite trials must be an integer from 1 to 1000", "trials");
            }
            if (options.cases.len == 0) {
                return common.errorAt(.invalid_suite, "Suite must contain at least one case", "cases");
            }
            if (options.cases.len > limits.cases) {
                return common.errorAt(.invalid_suite, "Suite must contain at most 10000 cases", "cases");
            }
            if (options.concurrency == 0 or options.concurrency > limits.concurrency) {
                const message = "Suite concurrency must be an integer from 1 to 1024";
                return common.errorAt(.invalid_suite, message, "concurrency");
            }
            var seen: std.StringHashMapUnmanaged(void) = .empty;
            defer seen.deinit(scratch);
            for (options.cases, 0..) |entry, index| {
                const at = try std.fmt.allocPrint(arena, "cases[{d}].name", .{index});
                if (try nameError(arena, entry.name, "Suite case name", at)) |failure| return failure;
                const slot = try seen.getOrPut(scratch, entry.name);
                if (slot.found_existing) {
                    const message = try std.fmt.allocPrint(arena, "Duplicate suite case: {s}", .{entry.name});
                    return common.errorAt(.invalid_suite, message, at);
                }
            }
            return null;
        }

        fn nameError(
            arena: Allocator,
            name: []const u8,
            subject: []const u8,
            at: []const u8,
        ) Allocator.Error!?common.EvalError {
            const trimmed = common.trim(name) orelse {
                return common.errorAt(.invalid_suite, "Name must contain UTF-8", at);
            };
            if (trimmed.len == 0) {
                const message = try std.fmt.allocPrint(arena, "{s} must not be empty", .{subject});
                return common.errorAt(.invalid_suite, message, at);
            }
            if (!common.validIdentity(name)) {
                const message = try std.fmt.allocPrint(arena, "{s} must not contain control characters", .{subject});
                return common.errorAt(.invalid_suite, message, at);
            }
            return null;
        }

        fn cloneError(
            arena: Allocator,
            field: []const u8,
            index: usize,
            key: []const u8,
        ) Allocator.Error!common.Result(Suite) {
            const path = try std.fmt.allocPrint(arena, "{s}[{d}].{s}", .{ field, index, key });
            return invalid("Suite data must be structured-cloneable", path);
        }

        fn invalid(message: []const u8, at: []const u8) common.Result(Suite) {
            return .{ .refused = common.errorAt(.invalid_suite, message, at) };
        }
    };
}

fn copyOptional(arena: Allocator, scratch: Allocator, item: ?Json) clone.Error!?Json {
    const value = item orelse return null;
    return try clone.copy(arena, scratch, value);
}
