//! Native contribution data and the host facts required to admit it.
const std = @import("std");
const manifest = @import("manifest.zig");
const schema = @import("json_schema.zig");
const keys = @import("keys.zig");
const when = @import("when.zig");

const Json = std.json.Value;
pub const Refusal = manifest.Refusal;
pub const Reason = manifest.Reason;
pub const Tier = enum { @"built-in", repository, personal };
pub const Minimum = enum { anyone, guest, member, maintainer, admin };
pub const Point = enum { views, slots, commands, keybindings, flows };

pub fn ownNamespace(id: []const u8, tag: []const u8) bool {
    return tag.len > id.len and tag[id.len] == '/' and std.mem.startsWith(u8, tag, id);
}

pub const FlowFacts = struct {
    capabilities: []const []const u8 = &.{},
    minimum: Minimum,
    person_only: bool = false,
    system: bool = false,
    payload: ?schema.Schema = null,
};

pub const OwnedFlow = struct { tag: []const u8, model_invocable: bool, facts: FlowFacts };
pub const Candidate = struct { tier: Tier, manifest: Json, flows: []const OwnedFlow = &.{} };
pub const Catalog = std.StringHashMapUnmanaged(FlowFacts);
pub const Queries = std.StringHashMapUnmanaged(schema.Schema);
pub const TierCapabilities = struct {
    context: ?*anyopaque,
    allows: *const fn (?*anyopaque, Tier, []const u8) bool,
};

pub const HostFacts = struct {
    api: []const u8,
    points: std.EnumSet(Point),
    catalog: Catalog = .{},
    queries: Queries = .{},
    tier_cap: TierCapabilities,
    slash: []const []const u8 = &.{},
};

pub const Active = struct {
    id: []const u8,
    version: []const u8,
    title: []const u8,
    tier: Tier,
    capabilities: []const []const u8,
    uses: []const []const u8,
    owns: []const []const u8,
};

pub const Event = struct {
    name: []const u8,
    action: union(enum) {
        local,
        flow: struct {
            tag: []const u8,
            args: Json,
            payload: ?schema.Schema,
            person_only: bool,
        },
    },
};

pub const View = struct { plugin: []const u8, tier: Tier, raw: Json, events: []const Event };
pub const Slot = struct { plugin: []const u8, tier: Tier, raw: Json, events: []const Event };
pub const Command = struct { plugin: []const u8, tier: Tier, raw: Json };
pub const Keybinding = struct {
    plugin: []const u8,
    tier: Tier,
    key: []const u8,
    strokes: keys.Keys,
    condition: when.When,
    action: union(enum) {
        command: []const u8,
        event: struct {
            view: []const u8,
            name: []const u8,
            fields: Json,
            person_only: bool,
        },
    },
};

pub const Contributions = struct {
    plugins: []const Active,
    views: []const View,
    slots: []const Slot,
    commands: []const Command,
    keybindings: []const Keybinding,
};

pub const Loaded = struct {
    arena: *std.heap.ArenaAllocator,
    contributions: Contributions,
    refused: []const Refusal,

    pub fn deinit(loaded: *Loaded) void {
        const allocator = loaded.arena.child_allocator;
        loaded.arena.deinit();
        allocator.destroy(loaded.arena);
        loaded.* = undefined;
    }
};
