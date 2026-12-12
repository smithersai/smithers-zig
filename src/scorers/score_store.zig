//! Injected durable observations and their caller-owned result pages.
const std = @import("std");
const common = @import("common.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const max_reason_bytes = 1024;
pub const max_metadata_bytes = 65536;
pub const max_identity_bytes = 512;
pub const max_observations = 1000;
pub const Error = common.EvalError || error{ InvalidObservation, InvalidRequest, Constraint, Store };
pub const SqlScoreStore = @import("score_store_sql.zig").SqlScoreStore;
pub const testing = if (@import("builtin").is_test) @import("score_store_conformance.zig") else void;

pub fn errorCode(err: Error) ?common.Code {
    return switch (err) {
        error.InvalidObservation => .invalid_observation,
        error.InvalidRequest => .invalid_request,
        error.Constraint => .constraint,
        error.Store => .store,
        error.Canceled, error.OutOfMemory => null,
    };
}

pub const Observation = struct {
    target_step_key: []const u8,
    scorer_key: []const u8,
    at: i64,
    value: union(enum) {
        score: common.Result,
        inconclusive: struct { reason: []const u8, code: common.Code },
    },

    pub fn reason(observation: Observation) ?[]const u8 {
        return switch (observation.value) {
            .score => |scored| scored.reason,
            .inconclusive => |failed| failed.reason,
        };
    }

    pub fn validate(observation: Observation) Error!void {
        if (!validText(observation.target_step_key) or observation.target_step_key.len == 0 or
            !validText(observation.scorer_key) or observation.scorer_key.len == 0 or
            observation.at < 0 or observation.at > common.max_safe_integer) return error.InvalidObservation;
        if (observation.reason()) |text| if (!validText(text)) return error.InvalidObservation;
        switch (observation.value) {
            .score => |score| if (!common.validScore(score.score)) return error.InvalidObservation,
            .inconclusive => |failed| if (failed.reason.len == 0) return error.InvalidObservation,
        }
    }
};

pub fn validText(text: []const u8) bool {
    return std.unicode.utf8ValidateSlice(text) and std.mem.findScalar(u8, text, 0) == null;
}

pub const Selection = struct { target_step_key: []const u8, scorer_key: ?[]const u8 = null };
pub const Page = struct {
    limit: usize = max_observations,
    before: ?i64 = null,
    offset: u64 = 0,

    pub fn validate(page: Page) Error!void {
        if (page.limit == 0 or page.limit > max_observations or page.offset > common.max_safe_integer) return error.InvalidRequest;
        if (page.before) |before| if (before < 0 or before > common.max_safe_integer) return error.InvalidRequest;
    }
};

pub const DecodeFailure = struct {
    row_id: i64,
    code: enum { invalid_metadata, invalid_observation },
};

pub const Rows = struct {
    arena: std.heap.ArenaAllocator,
    items: []const Observation = &.{},

    pub fn deinit(rows: *Rows) void {
        rows.arena.deinit();
        rows.* = undefined;
    }
};

pub const Aggregate = struct { count: u64, mean: ?f64, min: ?f64, inconclusive: u64 };
pub const Pruned = struct { observations: u64 = 0, jobs: u64 = 0 };

pub const Store = struct {
    context: ?*const anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        record: *const fn (?*const anyopaque, Io, ?[]const u8, Observation) Error!bool,
        observations: *const fn (?*const anyopaque, Allocator, Io, Selection, Page, ?*?DecodeFailure) Error!Rows,
        aggregate: *const fn (?*const anyopaque, Io, Selection) Error!?Aggregate,
        prune: *const fn (?*const anyopaque, Io, i64) Error!Pruned,
    };

    pub fn record(store: Store, io: Io, observation: Observation) Error!void {
        _ = try store.vtable.record(store.context, io, null, observation);
    }

    pub fn recordOnce(store: Store, io: Io, identity: []const u8, observation: Observation) Error!bool {
        return store.vtable.record(store.context, io, identity, observation);
    }

    pub fn observations(store: Store, allocator: Allocator, io: Io, selection: Selection, page: Page, detail: ?*?DecodeFailure) Error!Rows {
        if (detail) |out| out.* = null;
        return store.vtable.observations(store.context, allocator, io, selection, page, detail);
    }

    pub fn aggregate(store: Store, io: Io, selection: Selection) Error!?Aggregate {
        return store.vtable.aggregate(store.context, io, selection);
    }

    pub fn prune(store: Store, io: Io, older_than: i64) Error!Pruned {
        return store.vtable.prune(store.context, io, older_than);
    }

    pub const noop: Store = .{
        .context = null,
        .vtable = &.{ .record = Noop.record, .observations = Noop.observations, .aggregate = Noop.aggregate, .prune = Noop.prune },
    };

    const Noop = struct {
        fn record(_: ?*const anyopaque, io: Io, _: ?[]const u8, _: Observation) Error!bool {
            try io.checkCancel();
            return true;
        }

        fn observations(_: ?*const anyopaque, allocator: Allocator, io: Io, _: Selection, _: Page, _: ?*?DecodeFailure) Error!Rows {
            try io.checkCancel();
            return .{ .arena = .init(allocator) };
        }

        fn aggregate(_: ?*const anyopaque, io: Io, _: Selection) Error!?Aggregate {
            try io.checkCancel();
            return null;
        }

        fn prune(_: ?*const anyopaque, io: Io, _: i64) Error!Pruned {
            try io.checkCancel();
            return .{};
        }
    };
};
