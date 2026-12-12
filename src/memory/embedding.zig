//! Checked single and batched memory embeddings over an injected provider.
const std = @import("std");
const text = @import("text.zig");
const model = @import("model.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = model.Error;
pub const service_tag = "flows/memory/Embedding";
pub const in_process_model = "flows-embedding/in-process-v1";
pub const in_process_dimensions = 64;
pub const OwnedEmbedding = model.Owned([]const f64);
pub const OwnedEmbeddings = model.Owned([]const []const f64);

pub const Service = struct {
    context: ?*anyopaque,
    model: ?[]const u8 = null,
    /// The provider lends ordered results until the next operation, or uses
    /// the supplied scratch allocator. The service returns detached vectors.
    provide: *const fn (?*anyopaque, Allocator, Io, []const []const u8) Error![]const []const f64,

    pub const in_process: Service = .{ .context = null, .model = in_process_model, .provide = processBatch };
    pub const unavailable: Service = .{ .context = null, .provide = refuse };

    pub fn embed(service: Service, allocator: Allocator, io: Io, input: []const u8) Error!OwnedEmbedding {
        const batch = try service.embedMany(allocator, io, &.{input});
        return .{ .arena = batch.arena, .value = batch.value[0] };
    }

    pub fn embedMany(service: Service, allocator: Allocator, io: Io, inputs: []const []const u8) Error!OwnedEmbeddings {
        const arena = try model.newArena(allocator);
        errdefer model.release(arena);
        if (inputs.len == 0) return .{ .arena = arena, .value = &.{} };
        try io.checkCancel();
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const supplied = try service.provide(service.context, scratch.allocator(), io, inputs);
        if (supplied.len != inputs.len or supplied[0].len == 0) return error.EmbeddingUnavailable;
        const owner = arena.allocator();
        const result = try owner.alloc([]const f64, supplied.len);
        const dims = supplied[0].len;
        for (supplied, result) |vector, *output| {
            try io.checkCancel();
            if (vector.len != dims) return error.EmbeddingUnavailable;
            const detached = try owner.alloc(f64, dims);
            for (vector, detached) |component, *target| {
                if (!std.math.isFinite(component)) return error.EmbeddingUnavailable;
                target.* = component;
            }
            output.* = detached;
        }
        return .{ .arena = arena, .value = result };
    }
};

fn refuse(_: ?*anyopaque, _: Allocator, _: Io, _: []const []const u8) Error![]const []const f64 {
    return error.EmbeddingUnavailable;
}

fn processBatch(_: ?*anyopaque, allocator: Allocator, io: Io, inputs: []const []const u8) Error![]const []const f64 {
    const vectors = try allocator.alloc([]const f64, inputs.len);
    for (inputs, vectors) |input, *output| {
        try io.checkCancel();
        const vector = try inProcessVector(allocator, input);
        output.* = try allocator.dupe(f64, &vector);
    }
    return vectors;
}

pub fn inProcessVector(allocator: Allocator, input: []const u8) Error![in_process_dimensions]f64 {
    const normalized = try text.normalized(allocator, input);
    defer allocator.free(normalized);
    var vector: [in_process_dimensions]f64 = @splat(0);
    var cursor = std.unicode.Utf8View.initUnchecked(normalized).iterator();
    var index: u32 = 0;
    while (cursor.nextCodepoint()) |point| : (index +%= 1) {
        const number: i32 = @bitCast((@as(u32, point) +% index) *% 16777619);
        const bucket = @abs(number) % in_process_dimensions;
        vector[bucket] += if (index % 2 == 0) @as(f64, 1) else -1;
    }
    var squared: f64 = 0;
    for (vector) |value| squared += value * value;
    if (squared == 0) return vector;
    const magnitude = @sqrt(squared);
    for (&vector) |*value| value.* /= magnitude;
    return vector;
}

test "embedding batch has no provider effects when empty and rejects ragged vectors" {
    const Probe = struct {
        calls: usize = 0,
        fn provide(context: ?*anyopaque, _: Allocator, _: Io, _: []const []const u8) Error![]const []const f64 {
            const probe: *@This() = @ptrCast(@alignCast(context.?));
            probe.calls += 1;
            return &.{ &.{ 1, 2 }, &.{3} };
        }
    };
    var probe: Probe = .{};
    const allocator = std.testing.allocator;
    const service: Service = .{ .context = &probe, .provide = Probe.provide };
    var empty = try service.embedMany(allocator, std.testing.io, &.{});
    defer empty.deinit();
    try std.testing.expectEqual(@as(usize, 0), empty.value.len);
    try std.testing.expectEqual(@as(usize, 0), probe.calls);
    try std.testing.expectError(error.EmbeddingUnavailable, service.embedMany(allocator, std.testing.io, &.{ "a", "b" }));
    try std.testing.expectEqual(@as(usize, 1), probe.calls);
}

test "in-process embeddings reuse the pinned compatibility and signed hash identity" {
    const allocator = std.testing.allocator;
    const first = try inProcessVector(allocator, "Ｆｆｉ ①");
    const second = try inProcessVector(allocator, "ffi 1");
    try std.testing.expectEqualSlices(f64, &first, &second);
    try std.testing.expectEqual(@as(f64, 1), (try inProcessVector(allocator, "a"))[51]);
    var single = try Service.in_process.embed(allocator, std.testing.io, "");
    defer single.deinit();
    try std.testing.expectEqual(@as(usize, in_process_dimensions), single.value.len);
    for (single.value) |component| try std.testing.expectEqual(@as(f64, 0), component);
}
