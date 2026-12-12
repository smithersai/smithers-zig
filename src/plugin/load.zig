//! Reads detached candidates, preserves namespace custody, and folds in dependency order.
const std = @import("std");
const manifest = @import("manifest.zig");
const model = @import("contribution.zig");
const order = @import("load_order.zig");
const admit = @import("load_admit.zig");
const shapes = @import("manifest_schema.zig");
const range = @import("../registry/pack_range.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
pub const maximum_candidates = 1_024;
pub const span_name = "Plugins.load";
pub const metric_name = "smithers_plugin_loads";
pub const Error = Allocator.Error || Io.Cancelable;

pub const Observer = struct {
    context: ?*anyopaque,
    summarize: *const fn (?*anyopaque, Io, Summary) void,
};
pub const Summary = struct {
    candidates: usize,
    loaded: usize,
    refused: usize,
    reasons: std.EnumArray(model.Reason, usize),
};

const Decoded = struct {
    candidate: model.Candidate,
    raw: Json,
    id: []const u8,
};
const Refusals = std.ArrayList(model.Refusal);
const Tiers = std.EnumArray(model.Tier, usize);

/// Plugin refusals are data. Allocation failure and cancellation propagate.
pub fn load(allocator: Allocator, io: Io, host: model.HostFacts, candidates: []const model.Candidate, observer: ?Observer) Error!model.Loaded {
    const owner = try allocator.create(std.heap.ArenaAllocator);
    owner.* = .init(allocator);
    errdefer {
        owner.deinit();
        allocator.destroy(owner);
    }
    var temporary: std.heap.ArenaAllocator = .init(allocator);
    defer temporary.deinit();
    const scratch = temporary.allocator();
    const arena = owner.allocator();
    var refused: Refusals = .empty;
    const decoded = try decode(arena, scratch, io, host, candidates, &refused);
    const unique_ids = try filterConflicts(arena, scratch, decoded, false, &refused);
    const eligible = try filterConflicts(arena, scratch, unique_ids, true, &refused);
    const nodes = try scratch.alloc(order.Node, eligible.len);

    var state: admit.State = .{};
    for (host.slash) |name| try state.slash.put(scratch, name, {});
    for (eligible, nodes) |plugin, *node| {
        node.* = .{ .id = plugin.id, .tier = plugin.candidate.tier, .dependencies = dependencies(plugin.raw).keys() };
        for (plugin.candidate.flows) |flow| try state.owners.put(scratch, flow.tag, plugin.id);
    }
    const sequence = try order.sort(scratch, nodes);
    for (sequence.waiting) |waiting| {
        const id = eligible[waiting.index].id;
        try refused.append(arena, refusal(id, if (waiting.cyclic) .cycle else .missing_dependency, "requires.plugins", if (waiting.cyclic)
            "the plugin's dependencies form a cycle"
        else
            "a dependency is in a cycle"));
    }
    for (sequence.sorted) |index| {
        try io.checkCancel();
        const plugin = eligible[index];
        if (try verifyDependencies(arena, state, plugin)) |failure| {
            try refused.append(arena, failure);
            continue;
        }
        if (try admit.apply(allocator, arena, scratch, io, host, plugin.candidate, plugin.raw, &state)) |failure| {
            var tagged = failure;
            tagged.plugin = plugin.id;
            try refused.append(arena, tagged);
        }
    }
    std.mem.sort(model.Refusal, refused.items, {}, struct {
        fn less(_: void, left: model.Refusal, right: model.Refusal) bool {
            return std.mem.order(u8, left.plugin orelse "", right.plugin orelse "") == .lt;
        }
    }.less);
    if (observer) |port| {
        var reasons = std.EnumArray(model.Reason, usize).initFill(0);
        for (refused.items) |entry| reasons.getPtr(entry.reason).* += 1;
        port.summarize(port.context, io, .{
            .candidates = candidates.len,
            .loaded = state.plugins.items.len,
            .refused = refused.items.len,
            .reasons = reasons,
        });
    }
    return .{ .arena = owner, .contributions = state.finish(), .refused = refused.items };
}

fn decode(arena: Allocator, scratch: Allocator, io: Io, host: model.HostFacts, candidates: []const model.Candidate, refused: *Refusals) Error![]const Decoded {
    var remaining = Tiers.initFill(0);
    for (candidates) |candidate| remaining.getPtr(candidate.tier).* += 1;
    var available: usize = maximum_candidates;
    for (&remaining.values) |*tier| {
        tier.* = @min(tier.*, available);
        available -= tier.*;
    }
    var held: std.StringHashMapUnmanaged(model.Tier) = .{};
    var decoded: std.ArrayList(Decoded) = .empty;
    for (candidates) |candidate| {
        try io.checkCancel();
        const quota = remaining.getPtr(candidate.tier);
        if (quota.* == 0) {
            const id = try readableId(arena, candidate.manifest);
            try hold(scratch, &held, id, candidate.tier);
            try refused.append(arena, .{ .plugin = id, .detail = "one load considers at most 1024 plugins" });
            continue;
        }
        quota.* -= 1;
        const admitted = try manifest.decode(arena, arena, io, candidate.manifest);
        if (admitted == .refused) {
            const id = try readableId(arena, candidate.manifest);
            try hold(scratch, &held, id, candidate.tier);
            var failure = admitted.refused;
            failure.plugin = id;
            try refused.append(arena, failure);
            continue;
        }
        const raw = admitted.ok.value();
        const id = raw.object.get("id").?.string;
        const api_range = raw.object.get("requires").?.object.get("api").?.string;
        if (try incompatible(arena, id, api_range, host.api, "requires.api", "plugin API")) |failure| {
            try hold(scratch, &held, id, candidate.tier);
            try refused.append(arena, failure);
            continue;
        }
        try decoded.append(scratch, .{ .candidate = candidate, .raw = raw, .id = id });
    }

    var namespaced: std.ArrayList(Decoded) = .empty;
    for (decoded.items) |plugin| {
        if (plugin.candidate.tier == .@"built-in") {
            try namespaced.append(scratch, plugin);
            continue;
        }
        for (plugin.candidate.flows) |flow| {
            if (model.ownNamespace(plugin.id, flow.tag)) continue;
            const detail = try std.fmt.allocPrint(arena, "an owned flow tag must start with {s}/", .{plugin.id});
            try refused.append(arena, refusal(plugin.id, .invalid, "flows", detail));
            break;
        } else try namespaced.append(scratch, plugin);
    }

    var retained: std.ArrayList(Decoded) = .empty;
    for (namespaced.items) |plugin| {
        if (held.get(plugin.id)) |holder| {
            if (@backingInt(holder) <= @backingInt(plugin.candidate.tier)) {
                try refused.append(arena, refusal(plugin.id, .conflict, "id", try std.fmt.allocPrint(
                    arena,
                    "{s} plugin {s} shares its id with a refused {s} plugin",
                    .{ @tagName(plugin.candidate.tier), plugin.id, @tagName(holder) },
                )));
                continue;
            }
        }
        try retained.append(scratch, plugin);
    }
    return retained.items;
}

fn readableId(arena: Allocator, input: Json) Allocator.Error!?[]const u8 {
    if (input != .object) return null;
    const id = input.object.get("id") orelse return null;
    if (id != .string or !shapes.matches(.plugin, id.string)) return null;
    return try arena.dupe(u8, id.string);
}

fn hold(arena: Allocator, held: *std.StringHashMapUnmanaged(model.Tier), id: ?[]const u8, tier: model.Tier) Allocator.Error!void {
    const name = id orelse return;
    const entry = try held.getOrPut(arena, name);
    if (!entry.found_existing or @backingInt(tier) < @backingInt(entry.value_ptr.*)) entry.value_ptr.* = tier;
}

fn filterConflicts(arena: Allocator, scratch: Allocator, plugins: []const Decoded, flows: bool, refused: *Refusals) Allocator.Error![]const Decoded {
    const Group = std.ArrayList(usize);
    var groups: std.StringArrayHashMapUnmanaged(Group) = .{};
    for (plugins, 0..) |plugin, index| {
        if (flows) {
            for (plugin.candidate.flows) |flow| {
                const group = try groups.getOrPut(scratch, flow.tag);
                if (!group.found_existing) group.value_ptr.* = .empty;
                const items = group.value_ptr.items;
                if (items.len != 0 and items[items.len - 1] == index) continue;
                try group.value_ptr.append(scratch, index);
            }
        } else {
            const group = try groups.getOrPut(scratch, plugin.id);
            if (!group.found_existing) group.value_ptr.* = .empty;
            try group.value_ptr.append(scratch, index);
        }
    }
    const rejected = try scratch.alloc(bool, plugins.len);
    @memset(rejected, false);
    for (groups.keys(), groups.values()) |key, group| {
        if (group.items.len < 2) continue;
        std.mem.sort(usize, group.items, plugins, struct {
            fn less(all: []const Decoded, left: usize, right: usize) bool {
                return @backingInt(all[left].candidate.tier) < @backingInt(all[right].candidate.tier);
            }
        }.less);
        const first = group.items[0];
        const second = group.items[1];
        const tied = plugins[first].candidate.tier == plugins[second].candidate.tier;
        for (group.items[if (tied) @as(usize, 0) else 1..]) |index| {
            if (rejected[index]) continue;
            rejected[index] = true;
            const plugin = plugins[index];
            const other = plugins[if (index == first) second else first];
            const detail = try std.fmt.allocPrint(arena, "{s} plugin {s} and {s} plugin {s} share {s}", .{
                @tagName(plugin.candidate.tier), plugin.id, @tagName(other.candidate.tier), other.id, key,
            });
            try refused.append(arena, refusal(plugin.id, .conflict, if (flows) "flows" else "id", detail));
        }
    }
    var retained: std.ArrayList(Decoded) = .empty;
    for (plugins, rejected) |plugin, excluded| {
        if (!excluded) try retained.append(scratch, plugin);
    }
    return retained.items;
}

fn verifyDependencies(arena: Allocator, state: admit.State, plugin: Decoded) Allocator.Error!?model.Refusal {
    const requires = dependencies(plugin.raw);
    for (requires.keys()) |dep| {
        if (state.versions.contains(dep)) continue;
        return refusal(plugin.id, .missing_dependency, try std.fmt.allocPrint(arena, "requires.plugins.{s}", .{dep}), try std.fmt.allocPrint(arena, "{s} is not active", .{dep}));
    }
    for (requires.keys(), requires.values()) |dep, declared| {
        const path = try std.fmt.allocPrint(arena, "requires.plugins.{s}", .{dep});
        if (try incompatible(arena, plugin.id, declared.string, state.versions.get(dep).?, path, dep)) |failure|
            return failure;
    }
    return null;
}

fn dependencies(raw: Json) std.json.ObjectMap {
    const requires = raw.object.get("requires").?.object;
    return if (requires.get("plugins")) |plugins| plugins.object else .{};
}

fn incompatible(arena: Allocator, id: []const u8, declared: []const u8, version: []const u8, path: []const u8, what: []const u8) Allocator.Error!?model.Refusal {
    return switch (range.match(declared, version)) {
        .compatible => null,
        .unreadable => refusal(id, .range_unreadable, path, try std.fmt.allocPrint(arena, "the {s} range is unreadable", .{what})),
        .incompatible => refusal(id, .incompatible, path, try std.fmt.allocPrint(arena, "the {s} version is outside the range", .{what})),
    };
}

fn refusal(id: []const u8, reason: model.Reason, at: []const u8, detail: []const u8) model.Refusal {
    return .{ .plugin = id, .reason = reason, .path = at, .detail = detail };
}

test "plugin loader retains invalid higher tier IDs, separates dependency cycles and keeps plugins detached" {
    const input = try std.json.parseFromSlice(Json, std.testing.allocator,
        \\[
        \\ {"apiVersion":1,"id":"queue","version":"1.1.0","title":"Queue","description":"Plugin fixture","requires":{"api":"^1.0"},"capabilities":[]},
        \\ {"apiVersion":1,"id":"queue","version":"bad","title":"Queue","description":"Plugin fixture","requires":{"api":"^1.0"},"capabilities":[]},
        \\ {"apiVersion":1,"id":"cycle-b","version":"1.0.0","title":"B","description":"Plugin fixture","requires":{"api":"*","plugins":{"cycle-c":"*"}},"capabilities":[]},
        \\ {"apiVersion":1,"id":"cycle-c","version":"1.0.0","title":"C","description":"Plugin fixture","requires":{"api":"*","plugins":{"cycle-b":"*"}},"capabilities":[]},
        \\ {"apiVersion":1,"id":"behind","version":"1.0.0","title":"D","description":"Plugin fixture","requires":{"api":"*","plugins":{"cycle-b":"*"}},"capabilities":[]},
        \\ {"apiVersion":1,"id":"projects","version":"1.0.0","title":"Projects","description":"Plugin fixture","requires":{"api":"*"},"capabilities":[]}
        \\]
    , .{});
    const Fixture = struct {
        pub fn allow(_: ?*anyopaque, _: model.Tier, _: []const u8) bool {
            return true;
        }
    };
    const entries = input.value.array.items;
    var loaded = try load(std.testing.allocator, std.testing.io, .{
        .api = manifest.plugin_api,
        .points = .full,
        .tier_cap = .{ .context = null, .allows = Fixture.allow },
    }, &.{
        .{ .tier = .repository, .manifest = entries[0] }, .{ .tier = .@"built-in", .manifest = entries[1] },
        .{ .tier = .repository, .manifest = entries[2] }, .{ .tier = .personal, .manifest = entries[3] },
        .{ .tier = .personal, .manifest = entries[4] },   .{ .tier = .@"built-in", .manifest = entries[5] },
    }, null);
    defer loaded.deinit();
    input.deinit();
    try std.testing.expectEqual(@as(usize, 1), loaded.contributions.plugins.len);
    try std.testing.expectEqualStrings("projects", loaded.contributions.plugins[0].id);
    try std.testing.expectEqual(@as(usize, 5), loaded.refused.len);
    const expected = [_]struct { id: []const u8, reason: model.Reason }{
        .{ .id = "behind", .reason = .missing_dependency }, .{ .id = "cycle-b", .reason = .cycle },
        .{ .id = "cycle-c", .reason = .cycle },             .{ .id = "queue", .reason = .invalid },
        .{ .id = "queue", .reason = .conflict },
    };
    for (loaded.refused, expected) |actual, row| {
        try std.testing.expectEqualStrings(row.id, actual.plugin.?);
        try std.testing.expectEqual(row.reason, actual.reason);
    }
}

test "plugin loader validates scoped event binding against host schemas and refuses weaker command roles" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const input = try std.json.parseFromSlice(Json, allocator,
        \\{
        \\ "manifest":{"apiVersion":1,"id":"queue","version":"1.0.0","title":"Queue","description":"Plugin fixture","requires":{"api":"^1.0"},"capabilities":["runs:read"],"uses":["core/action"],"contributes":{
        \\   "views":[{"id":"queue/browse","title":"Browse","scope":"repository","path":"","sizes":["side"],"minimum":"member","reads":["core/waits"],"render":{"kind":"blocks","blocks":[]},"events":[{"name":"pick","flow":"core/action","payload":{"type":"object","properties":{"index":{"type":"integer","minimum":0,"maximum":8}}},"args":{"name":"$item.options[$event.index]"}}]}],
        \\   "keybindings":[{"key":"digit","when":"view == queue/browse","event":"pick","fields":{"index":"$key.index"}}]
        \\ }},
        \\ "weaker":{"apiVersion":1,"id":"other","version":"1.0.0","title":"Other","description":"Plugin fixture","requires":{"api":"*"},"capabilities":["runs:read"],"uses":["core/action"],"contributes":{
        \\   "commands":[{"id":"other/pick","flow":"core/action","title":"Run","minimum":"guest","args":{"name":"selected"}}]
        \\ }},
        \\ "row":{"properties":{"options":{"type":"array","items":{"type":"string"}}}},
        \\ "payload":{"type":"object","properties":{"name":{"type":"string"}},"required":["name"]}
        \\}
    , .{});
    defer input.deinit();
    const Fixture = struct {
        fn allow(_: ?*anyopaque, _: model.Tier, cap: []const u8) bool {
            return std.mem.eql(u8, cap, "runs:read");
        }
    };
    var budget: @import("json_schema.zig").Budget = .{};
    var row = (try @import("json_schema.zig").resolve(allocator, scratch, io, input.value.object.get("row").?, .{}, "row", &budget)).ok;
    defer row.deinit();
    var payload = (try @import("json_schema.zig").resolve(allocator, scratch, io, input.value.object.get("payload").?, .{}, "payload", &budget)).ok;
    defer payload.deinit();
    var host: model.HostFacts = .{
        .api = manifest.plugin_api,
        .points = .full,
        .tier_cap = .{ .context = null, .allows = Fixture.allow },
    };
    try host.queries.put(scratch, "core/waits", row.schema());
    try host.catalog.put(scratch, "core/action", .{
        .capabilities = &.{"runs:read"},
        .minimum = .member,
        .system = true,
        .payload = payload.schema(),
    });
    var loaded = try load(allocator, io, host, &.{
        .{ .tier = .repository, .manifest = input.value.object.get("manifest").? },
        .{ .tier = .repository, .manifest = input.value.object.get("weaker").? },
    }, null);
    defer loaded.deinit();
    try std.testing.expectEqual(@as(usize, 1), loaded.contributions.plugins.len);
    try std.testing.expectEqual(@as(usize, 1), loaded.contributions.views.len);
    try std.testing.expectEqualStrings("core/action", loaded.contributions.views[0].events[0].action.flow.tag);
    try std.testing.expectEqualStrings("queue/browse", loaded.contributions.keybindings[0].action.event.view);
    try std.testing.expectEqual(@as(usize, 1), loaded.refused.len);
    try std.testing.expectEqual(.minimum_below_flow, loaded.refused[0].reason);
    try std.testing.expectEqualStrings("contributes.commands[0].minimum", loaded.refused[0].path.?);
}
