//! Headless event bindings and the FACTORY manifest projection.
const std = @import("std");
const common = @import("common.zig");
const fields = @import("cron_fields.zig");
const schedule = @import("schedule.zig");
const Allocator = std.mem.Allocator;
const Json = std.json.Value;

pub const Push = struct { branches: ?[]const []const u8 = null, tags: ?[]const []const u8 = null };
pub const PullRequest = struct { branches: ?[]const []const u8 = null, actions: ?[]const []const u8 = null };
pub const CronEvent = struct {
    cron: []const u8,
    timezone: ?[]const u8 = null,
    overlap: ?schedule.Overlap = null,
    catch_up: ?schedule.CatchUp = null,
    max_catch_up: ?usize = null,
};
pub const On = union(enum) { push: Push, pull_request: PullRequest, manual, cron: CronEvent };

pub const Binding = struct {
    flow: []const u8,
    on: On,
    title: ?[]const u8 = null,

    pub const tag = "TriggerBinding";

    /// The schema validates the authored event filters before projection.
    pub fn bind(flow: []const u8, on: On, title: ?[]const u8) common.Admission(Binding) {
        if (!validText(flow, std.math.maxInt(usize))) return refuse("flow", "Expected a flow tag");
        if (title) |label| if (!validText(label, 80)) return refuse("title", "Expected a title of 1 to 80 characters");
        switch (on) {
            .push => |push| {
                if (!validList(push.branches, 255)) return refuse("on.branches", "Expected at most 32 branch globs");
                if (!validList(push.tags, 255)) return refuse("on.tags", "Expected at most 32 tag globs");
            },
            .pull_request => |pr| {
                if (!validList(pr.branches, 255)) return refuse("on.branches", "Expected at most 32 branch globs");
                if (!validList(pr.actions, std.math.maxInt(usize))) {
                    return refuse("on.actions", "Expected at most 32 actions");
                }
            },
            .manual => {},
            .cron => |cron| {
                if (!fiveFields(cron.cron)) return refuse("on.cron", "Expected five space-separated cron fields");
                if (cron.timezone) |zone| if (!validText(zone, std.math.maxInt(usize))) {
                    return refuse("on.timezone", "Expected a non-empty time zone");
                };
                if ((cron.max_catch_up orelse 0) > schedule.max_catch_up_limit) {
                    return refuse("on.maxCatchUp", "Expected an integer from 0 through 1000");
                }
            },
        }
        return .{ .admitted = .{ .flow = flow, .on = on, .title = title } };
    }

    /// Allocates the record containers in an arena and borrows the authored strings.
    pub fn manifestRow(binding: Binding, arena: Allocator, id: []const u8) common.Error!Json {
        var row: std.json.ObjectMap = .empty;
        const event: []const u8 = switch (binding.on) {
            .push => "github.push",
            .pull_request => "github.pull_request",
            .manual => "manual",
            .cron => "cron",
        };
        try row.put(arena, "on", .{ .string = event });
        try row.put(arena, "flow", .{ .string = binding.flow });
        try row.put(arena, "title", .{ .string = binding.title orelse id });
        switch (binding.on) {
            .push => |push| {
                try putList(&row, arena, "branches", push.branches);
                try putList(&row, arena, "tags", push.tags);
            },
            .pull_request => |pr| {
                try putList(&row, arena, "branches", pr.branches);
                try putList(&row, arena, "actions", pr.actions);
            },
            .manual => {},
            .cron => |cron| {
                try row.put(arena, "cron", .{ .string = cron.cron });
                if (cron.timezone) |zone| try row.put(arena, "timezone", .{ .string = zone });
                if (cron.overlap) |overlap| try row.put(arena, "overlap", .{ .string = @tagName(overlap) });
                if (cron.catch_up) |policy| try row.put(arena, "catchUp", .{ .string = @tagName(policy) });
                if (cron.max_catch_up) |max| {
                    if (max > schedule.max_catch_up_limit) return error.InvalidOptions;
                    try row.put(arena, "maxCatchUp", .{ .integer = @intCast(max) });
                }
            },
        }
        return .{ .object = row };
    }
};

fn refuse(path: []const u8, message: []const u8) common.Admission(Binding) {
    return .{ .refused = .{ .code = .invalid_trigger, .path = path, .message = message } };
}

fn putList(
    row: *std.json.ObjectMap,
    arena: Allocator,
    name: []const u8,
    items: ?[]const []const u8,
) Allocator.Error!void {
    const values = items orelse return;
    var out = try std.json.Array.initCapacity(arena, values.len);
    for (values) |item| out.appendAssumeCapacity(.{ .string = item });
    try row.put(arena, name, .{ .array = out });
}

fn validList(items: ?[]const []const u8, max: usize) bool {
    const list = items orelse return true;
    if (list.len > 32) return false;
    for (list) |item| if (!validText(item, max)) return false;
    return true;
}

fn validText(text: []const u8, max: usize) bool {
    if (text.len == 0 or text.len > max *| 3) return false;
    var cursor = (std.unicode.Utf8View.init(text) catch return false).iterator();
    var count: usize = 0;
    while (cursor.nextCodepoint()) |point| {
        count += if (point > 0xffff) @as(usize, 2) else 1;
        if (count > max) return false;
    }
    return true;
}

fn fiveFields(text: []const u8) bool {
    var cursor = (std.unicode.Utf8View.init(text) catch return false).iterator();
    var pieces: usize = 0;
    var have_text = false;
    while (cursor.nextCodepoint()) |point| {
        if (fields.whitespace(point)) {
            if (point != ' ' or !have_text or pieces == 4) return false;
            pieces += 1;
            have_text = false;
        } else {
            have_text = true;
        }
    }
    return have_text and pieces == 4;
}

test "manifest keeps the authored event fields and omits absent policies" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const binding = Binding.bind("gate", .{ .cron = .{ .cron = "23 3 * * *", .catch_up = .one } }, null);
    const row = (try binding.admitted.manifestRow(arena.allocator(), "nightly")).object;
    try std.testing.expectEqualStrings("cron", row.get("on").?.string);
    try std.testing.expectEqualStrings("nightly", row.get("title").?.string);
    try std.testing.expectEqualStrings("one", row.get("catchUp").?.string);
    try std.testing.expect(!row.contains("maxCatchUp"));
    try std.testing.expect(!row.contains("overlap"));
    const invalid = Binding.bind("gate", .{ .cron = .{ .cron = "0 23 3 * * *" } }, null);
    try std.testing.expectEqualStrings("on.cron", invalid.refused.path.?);
    const bad_push = Binding.bind("gate", .{ .push = .{ .branches = &.{""} } }, null);
    try std.testing.expectEqualStrings("on.branches", bad_push.refused.path.?);
}
