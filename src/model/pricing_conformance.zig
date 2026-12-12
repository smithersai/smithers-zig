const std = @import("std");
const pricing = @import("pricing.zig");
const route = @import("route.zig");

const million = 1_000_000;
const successor = 1_798_761_600_000;

test "rate lookup preserves seat overrides, bare snapshots, and dated card transitions" {
    const Fixture = struct {
        clock_reads: usize = 0,

        fn now(pointer: ?*anyopaque, _: std.Io) i64 {
            const fixture: *@This() = @ptrCast(@alignCast(pointer.?));
            fixture.clock_reads += 1;
            return successor;
        }

        fn sleep(_: ?*anyopaque, _: std.Io, _: u32) std.Io.Cancelable!void {}

        fn entropy(_: ?*anyopaque, _: std.Io) f64 {
            return 0.5;
        }

        fn rows(_: ?*const anyopaque, id: []const u8) ?pricing.Price {
            if (std.mem.eql(u8, id, "openai:gpt-5.6-sol"))
                return .{ .rates = .{ .input = 1, .cache_read = 0.1, .cache_write = 1, .output = 2 } };
            return pricing.table.get(id);
        }
    };
    var fixture: Fixture = .{};
    const service: pricing.Service = .{
        .clock = .{ .context = &fixture, .now = Fixture.now, .sleep = Fixture.sleep, .random = Fixture.entropy },
        .table = .{ .context = null, .find = Fixture.rows },
    };
    const old = service.lookup(std.testing.io, " gemini-3.8-flash ", successor - 1).?;
    try std.testing.expectEqual(@as(f64, 0.75), old.rates.input);
    try std.testing.expectEqual(@as(usize, 0), fixture.clock_reads);
    const next = service.lookup(std.testing.io, "google/gemini-3.8-flash", null).?;
    try std.testing.expectEqual(@as(f64, 1.5), next.rates.input);
    try std.testing.expectEqual(@as(f64, 7.5), next.rates.output);
    try std.testing.expectEqual(@as(usize, 1), fixture.clock_reads);
    try std.testing.expectEqual(@as(f64, 1), service.lookup(std.testing.io, "openai:gpt-5.6-sol", 0).?.rates.input);
    try std.testing.expectEqual(@as(f64, 4), service.lookup(std.testing.io, "gpt-5.6-sol", 0).?.rates.input);
    try std.testing.expectEqual(@as(f64, 1), service.lookup(std.testing.io, "anthropic/claude-haiku-4-5-20251001", 0).?.rates.input);
    try std.testing.expect(service.lookup(std.testing.io, "toString", null) == null);
    try std.testing.expectEqual(@as(usize, 1), fixture.clock_reads);
    try std.testing.expectEqual(@as(f64, 0), service.cost(std.testing.io, .{ .costUsd = 0 }, null, null).?.cost_usd);
    try std.testing.expectEqual(@as(usize, 1), fixture.clock_reads);
}

test "pricing values distinguish reported zero, cache charges, long context, and malformed usage" {
    const standard: pricing.Table = .standard;
    const opus = pricing.lookupAt(standard, "claude-opus-4-8", 0).?;
    const sol = pricing.lookupAt(standard, "gpt-5.6-sol", 0).?;
    const jev = pricing.lookupAt(standard, "typesafe-ai/jev", 0).?;
    try std.testing.expectEqual(@as(f64, 139), pricing.weigh(.{ .inputTokens = 10, .cachedInputTokens = 3, .cacheWriteTokens = 2, .outputTokens = 4 }, opus.rates));
    try std.testing.expectEqual(@as(f64, 6.255), pricing.costUsd(.{ .inputTokens = 1_001_000, .cacheWriteTokens = million, .outputTokens = 0 }, opus));
    try std.testing.expectEqual(@as(f64, 21.087996), pricing.costUsd(.{ .inputTokens = 271_999, .outputTokens = million }, sol));
    try std.testing.expectEqual(@as(f64, 32.176), pricing.costUsd(.{ .inputTokens = 272_000, .outputTokens = million }, sol));
    try std.testing.expectEqual(@as(f64, 0.2176), pricing.costUsd(.{ .inputTokens = 272_000, .cachedInputTokens = 272_000, .outputTokens = 0 }, sol));
    try std.testing.expectEqual(@as(f64, 0.042), pricing.costUsd(.{ .inputTokens = million, .outputTokens = million }, jev));
    try std.testing.expectEqual(@as(f64, 0.002688), pricing.costUsd(.{ .inputTokens = 64_000, .outputTokens = 3 }, jev));
    try std.testing.expectEqual(@as(f64, 2.48), pricing.costAt(standard, .{ .inputTokens = million, .outputTokens = million }, "alibaba/qwen3.8-27b", 0).?.cost_usd);
    const reported = pricing.costAt(standard, .{ .costUsd = 0 }, "unknown", 0).?;
    try std.testing.expectEqual(pricing.CostSource.reported, reported.source);
    try std.testing.expectEqual(@as(f64, 0), reported.cost_usd);
    const estimated = pricing.costAt(standard, .{ .inputTokens = million, .outputTokens = 0, .costUsd = -1 }, "claude-opus-4-8", 0).?;
    try std.testing.expectEqual(pricing.CostSource.estimated, estimated.source);
    try std.testing.expectEqual(@as(f64, 5), estimated.cost_usd);

    const malformed = [_]route.Usage{
        .{ .outputTokens = 1 },
        .{ .inputTokens = 1 },
        .{ .totalTokens = 10 },
        .{ .inputTokens = 1, .outputTokens = -1 },
        .{ .inputTokens = std.math.inf(f64), .outputTokens = 1 },
        .{ .inputTokens = 1, .outputTokens = 1, .cacheWriteTokens = std.math.nan(f64) },
        .{ .inputTokens = 4, .cachedInputTokens = 3, .cacheWriteTokens = 2, .outputTokens = 0 },
        .{ .inputTokens = std.math.floatMax(f64), .outputTokens = 0 },
    };
    for (malformed) |usage| {
        try std.testing.expect(std.math.isNan(pricing.costUsd(usage, opus)));
        try std.testing.expect(pricing.costAt(standard, usage, "claude-opus-4-8", 0) == null);
    }
    const overflow: pricing.Price = .{ .rates = .{ .input = 1, .cache_read = 0, .cache_write = 0, .output = 1 } };
    try std.testing.expect(std.math.isNan(pricing.costUsd(.{ .inputTokens = std.math.floatMax(f64), .outputTokens = 0 }, overflow)));

    try std.testing.expectEqual(@as(usize, 25), pricing.table.values().len);
    for (pricing.table.values()) |row| try std.testing.expect(row.rates.valid());
    const allocator = std.testing.allocator;
    const json = try std.json.Stringify.valueAlloc(allocator, estimated, .{});
    defer allocator.free(json);
    try std.testing.expectEqualStrings("{\"costUsd\":5,\"costSource\":\"estimated\"}", json);
}

test "an injected cyclic successor refuses only at its active instant" {
    const Fixture = struct {
        fn find(pointer: ?*const anyopaque, id: []const u8) ?pricing.Price {
            if (!std.mem.eql(u8, id, "cycle")) return null;
            const card: *const pricing.Price = @ptrCast(@alignCast(pointer.?));
            return card.*;
        }
    };
    var one = pricing.Price{ .rates = .{ .input = 1, .output = 1, .cache_write = 1, .cache_read = 1 } };
    const two = pricing.Price{ .rates = one.rates, .next = .{ .at_epoch_ms = 5, .card = &one } };
    one.next = .{ .at_epoch_ms = 2, .card = &two };
    const rows: pricing.Table = .{ .context = &one, .find = Fixture.find };
    try std.testing.expect(pricing.lookupAt(rows, "cycle", 4) != null);
    try std.testing.expect(pricing.lookupAt(rows, "cycle", 5) == null);
}
