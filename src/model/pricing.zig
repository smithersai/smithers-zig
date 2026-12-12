//! Pinned USD rate cards and accounting over provider-neutral token usage.
const std = @import("std");
const js_case = @import("../canonical/js_case.zig");
const catalog = @import("catalog.zig");
const route = @import("route.zig");
const retry = @import("retry.zig");
const pricing_data = @import("pricing_data.zig");

pub const Rates = struct {
    input: f64,
    cache_read: f64,
    cache_write: f64,
    output: f64,
    cache_write_1h: ?f64 = null,

    pub fn valid(rates: Rates) bool {
        return nonNegative(rates.input) and nonNegative(rates.cache_read) and nonNegative(rates.cache_write) and
            nonNegative(rates.output) and nonNegative(rates.cache_write_1h orelse 0);
    }
};

pub const Price = struct {
    rates: Rates,
    provider: ?[]const u8 = null,
    context: ?enum { flat, tiered } = null,
    long_context: ?LongContext = null,
    next: ?Successor = null,
};

pub const LongContext = struct { from_tokens: f64, rates: Rates };
pub const Successor = struct { at_epoch_ms: i64, card: *const Price };
pub const CostSource = enum { reported, estimated };
pub const Cost = struct {
    cost_usd: f64,
    source: CostSource,

    pub fn jsonStringify(value: Cost, writer: *std.json.Stringify) std.Io.Writer.Error!void {
        try writer.write(.{ .costUsd = value.cost_usd, .costSource = value.source });
    }
};

pub const Table = struct {
    context: ?*const anyopaque,
    find: *const fn (?*const anyopaque, []const u8) ?Price,

    pub const standard: Table = .{ .context = null, .find = pinnedPrice };

    fn pinnedPrice(_: ?*const anyopaque, key: []const u8) ?Price {
        return pricing_data.table.get(key);
    }
};

pub const Service = struct {
    clock: retry.Clock,
    table: Table = .standard,

    pub fn lookup(service: Service, io: std.Io, model_id: []const u8, at_epoch_ms: ?i64) ?Price {
        const initial = findPrice(service.table, model_id) orelse return null;
        return effective(initial, at_epoch_ms orelse service.clock.now(service.clock.context, io));
    }

    pub fn cost(service: Service, io: std.Io, usage: route.Usage, model_id: ?[]const u8, at_epoch_ms: ?i64) ?Cost {
        if (reported(usage)) |charge| return charge;
        return estimate(usage, service.lookup(io, model_id orelse return null, at_epoch_ms) orelse return null);
    }
};

pub const table = pricing_data.table;

pub fn lookupAt(rows: Table, model_id: []const u8, at_epoch_ms: i64) ?Price {
    return effective(findPrice(rows, model_id) orelse return null, at_epoch_ms);
}

fn findPrice(rows: Table, model_id: []const u8) ?Price {
    const trimmed = js_case.trim(model_id) catch return null;
    const bare_start = if (std.mem.findLastAny(u8, trimmed, "/:")) |delimiter| delimiter + 1 else 0;
    const bare = trimmed[bare_start..];
    const family = catalog.withoutSnapshot(bare);
    for ([_][]const u8{ trimmed, bare, family }) |candidate| {
        if (rows.find(rows.context, candidate)) |price| return price;
    }
    return null;
}

fn successor(price: Price, at: i64) ?*const Price {
    const next = price.next orelse return null;
    return if (at >= next.at_epoch_ms) next.card else null;
}

fn effective(initial: Price, at: i64) ?Price {
    var price = initial;
    var ahead = successor(initial, at);
    while (successor(price, at)) |next| {
        price = next.*;
        ahead = if (ahead) |card| successor(card.*, at) else null;
        ahead = if (ahead) |card| successor(card.*, at) else null;
        // Caller-owned tables cannot make resolving a cyclic successor hang.
        if (ahead == next) return null;
    }
    return price;
}

/// Returns micro-dollars. Invalid, missing or overflowing usage yields NaN,
/// matching the distinction between an unpriceable call and a free one.
pub fn weigh(usage: route.Usage, rates: Rates) f64 {
    const nan = std.math.nan(f64);
    const input = usage.inputTokens orelse return nan;
    const output = usage.outputTokens orelse return nan;
    const read = usage.cachedInputTokens orelse 0;
    const write = usage.cacheWriteTokens orelse 0;
    for ([_]f64{ input, output, read, write }) |count| {
        if (!nonNegative(count)) return nan;
    }
    const uncached = input - read - write;
    if (uncached < 0) return nan;
    const value = uncached * rates.input + read * rates.cache_read + write * rates.cache_write + output * rates.output;
    return if (std.math.isFinite(value)) value else nan;
}

pub fn costUsd(usage: route.Usage, price: Price) f64 {
    const rates = if (price.long_context) |tier|
        if ((usage.inputTokens orelse 0) >= tier.from_tokens) tier.rates else price.rates
    else
        price.rates;
    const nanos = weigh(usage, rates) / 1_000_000 * 1e9;
    if (!std.math.isFinite(nanos)) return std.math.nan(f64);
    const floor = @floor(nanos);
    const rounded = if (nanos - floor >= 0.5) @ceil(nanos) else floor;
    return rounded / 1e9;
}

pub fn costAt(rows: Table, usage: route.Usage, model_id: ?[]const u8, at_epoch_ms: i64) ?Cost {
    if (reported(usage)) |charge| return charge;
    return estimate(usage, lookupAt(rows, model_id orelse return null, at_epoch_ms) orelse return null);
}

fn reported(usage: route.Usage) ?Cost {
    const charge = usage.costUsd orelse return null;
    return if (nonNegative(charge)) .{ .cost_usd = charge, .source = .reported } else null;
}

fn estimate(usage: route.Usage, price: Price) ?Cost {
    const charge = costUsd(usage, price);
    return if (std.math.isFinite(charge)) .{ .cost_usd = charge, .source = .estimated } else null;
}

fn nonNegative(value: f64) bool {
    return std.math.isFinite(value) and value >= 0;
}

test {
    _ = @import("pricing_conformance.zig");
}
